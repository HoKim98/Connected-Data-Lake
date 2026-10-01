//! Kernelwise artifact directory written from the compiled plan and manifest.

use std::{collections::BTreeMap, fs::File, io::Write, path::Path};

use polytime_machine_npu::model_binary::{
    EdfArchiveSource, JsonValue, write_edf_bundle_file_streaming,
};
use serde_json::{Map, Value, json};

use crate::{
    bundle::FxbBundle,
    checkpoint::CheckpointCatalog,
    manifest::{Activation, KernelInterface, KernelPort, KernelRole, KernelStage, KernelwiseOptions,
        KernelwisePlan, ModelConfig, PortSource},
};

pub struct ExportedArtifact {
    pub edf_count: usize,
    pub parameter_count: usize,
}

/// One task graph per bucket key: tensors with equal sources share an ID
/// inside it, and a tokenwise output feeds the next tokenwise stage directly.
#[derive(Default)]
struct TensorTable {
    tensors: Map<String, Value>,
    shared: BTreeMap<(String, String), String>,
    runtime_inputs: Vec<String>,
    parameters: BTreeMap<String, usize>,
}

impl TensorTable {
    fn fresh(&mut self, value: Value) -> String {
        let id = format!("task_tensor_{}", self.tensors.len());
        self.tensors.insert(id.clone(), value);
        id
    }

    fn shared(&mut self, graph: &str, key: String, value: impl FnOnce(&mut Self) -> Value)
        -> (String, bool)
    {
        if let Some(id) = self.shared.get(&(graph.to_owned(), key.clone())) {
            return (id.clone(), false);
        }
        let value = value(self);
        let id = self.fresh(value);
        self.shared.insert((graph.to_owned(), key), id.clone());
        (id, true)
    }
}

fn shape_value(port: &KernelPort) -> Value {
    json!({"shape": port.shape, "dtype": port.artifact_dtype(), "origin": null})
}

/// Stage-tensor wiring of one kernelwise stage.
struct StageWiring {
    role: KernelRole,
    layer: u64,
    from_previous: Vec<(Activation, usize)>,
    outputs: Vec<usize>,
}

/// `stage_0` first, attention and mid stages alternating per layer, and the
/// last stage; stage tensors number every stage output in stage order.
fn wiring(layers: u64) -> Vec<StageWiring> {
    let mut next = 0_usize;
    let mut take = |count: usize| { let range = (next..next + count).collect::<Vec<_>>(); next += count; range };
    let mut stages = vec![StageWiring { role: KernelRole::First, layer: 0,
        from_previous: vec![], outputs: take(4) }];
    for layer in 0..layers {
        let tokenwise = &stages.last().unwrap().outputs;
        let (query, key, value, hidden) = (tokenwise[0], tokenwise[1], tokenwise[2], tokenwise[3]);
        let attention = take(1);
        let weighted = attention[0];
        stages.push(StageWiring { role: KernelRole::Prefill, layer,
            from_previous: vec![(Activation::Query, query), (Activation::Key, key),
                (Activation::Value, value)], outputs: attention });
        let last = layer + 1 == layers;
        stages.push(StageWiring { role: if last { KernelRole::Last } else { KernelRole::Mid }, layer,
            from_previous: vec![(Activation::WeightedValue, weighted), (Activation::Hidden, hidden)],
            outputs: take(if last { 1 } else { 4 }) });
    }
    stages
}

fn blob_id(uuid: &str, ordinal: usize) -> String {
    let mut stem = uuid.chars().filter(char::is_ascii_hexdigit)
        .map(|digit| digit.to_ascii_lowercase()).take(24).collect::<String>();
    while stem.len() < 24 { stem.push('0'); }
    format!("{stem}{ordinal:08x}")
}

fn json_value(value: &JsonValue) -> Value {
    match value {
        JsonValue::Null => Value::Null,
        JsonValue::Bool(value) => Value::Bool(*value),
        JsonValue::Unsigned(value) => Value::from(*value),
        JsonValue::Integer(value) => Value::from(*value),
        JsonValue::Decimal(value) => Value::from(*value),
        JsonValue::String(value) => Value::String(value.clone()),
        JsonValue::Array(values) => Value::Array(values.iter().map(json_value).collect()),
        JsonValue::Object(values) => Value::Object(values.iter()
            .map(|(key, value)| (key.clone(), json_value(value))).collect()),
    }
}

/// Seconds since the Unix epoch of `YYYY-MM-DDTHH:MM:SS...`.
fn epoch_seconds(stamp: &str) -> Option<i64> {
    let number = |range: std::ops::Range<usize>| stamp.get(range)?.parse::<i64>().ok();
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let shifted = if month <= 2 { year - 1 } else { year };
    let era = shifted.div_euclid(400);
    let year_of_era = shifted - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146097 + day_of_era - 719468;
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

/// Write `artifact.json` and `binary_bundle.zip` for the kernelwise
/// artifact loader. The pipeline graph, tensor bindings and bucket lists come
/// from the plan of `output_directory/config.json` (written by the checkpoint
/// export) and the checkpoint catalog; every EDF comes from `bundle`.
pub fn export_kernelwise_artifact(
    bundle: &FxbBundle, catalog: &CheckpointCatalog, layout: &Value,
    _layout_directory: &Path, output_directory: &Path,
) -> Result<ExportedArtifact, String> {
    let options = layout.get("artifact").ok_or("artifact export requires artifact options")?;
    if options.get("template").is_some_and(|template| template != "native") {
        return Err(String::from(
            "artifact export writes its graph from the compiled kernelwise plan; artifact.template accepts \"native\""));
    }
    let template = layout.get("kernelwise").ok_or("artifact export requires the kernelwise deployment")?;
    let config = ModelConfig::read(output_directory)?;
    if KernelInterface::from_json(template)? != KernelInterface::Artifact {
        return Err(String::from(
            "artifact export writes the artifact interface; the fxb interface serves its model.fxb through --fxb"));
    }
    let plan = KernelwisePlan::new(config.clone(), catalog, KernelwiseOptions::from_json(template)?)?;
    let manifest = bundle.manifest();
    if plan.stages.len() != bundle.edfs().len() {
        return Err(format!("artifact plan has {} stages for {} EDFs", plan.stages.len(), bundle.edfs().len()));
    }
    let mut members = Vec::with_capacity(plan.stages.len());
    let mut blobs = Vec::with_capacity(plan.stages.len());
    for (ordinal, (stage, edf)) in plan.stages.iter().zip(bundle.edfs()).enumerate() {
        let mut member = edf.clone();
        let path = match &mut member {
            EdfArchiveSource::Inline(image) => &mut image.path,
            EdfArchiveSource::File(image) => &mut image.path,
        };
        let listed = manifest.kernels.get(stage.role.manifest_role()).is_some_and(|variants|
            variants.iter().any(|variant| &variant.file == path && variant.bucket == stage.bucket.to_json()));
        if !listed {
            return Err(format!("artifact stage {ordinal} requires manifest {} {:?} at {path}",
                stage.role.manifest_role(), stage.bucket));
        }
        let id = blob_id(&manifest.uuid, ordinal);
        *path = format!("{id}.edf");
        members.push(member);
        blobs.push(id);
    }
    let tasks_of = |roles: &[KernelRole]| plan.stages.iter().zip(&blobs)
        .filter(|(stage, _)| roles.contains(&stage.role)).collect::<Vec<(&KernelStage, &String)>>();

    let mut table = TensorTable::default();
    let mut stages = Map::new();
    let mut pipeline_outputs = Vec::new();
    // Producer task tensor of each stage tensor, per bucket graph.
    let mut produced = BTreeMap::<(usize, String), String>::new();
    for (index, wiring) in wiring(plan.layers).iter().enumerate() {
        let roles = if wiring.role.attention() { vec![KernelRole::Prefill, KernelRole::Decode] }
            else { vec![wiring.role] };
        let mut tasks = Map::new();
        let mut to_stage = Map::new();
        for (stage, blob) in tasks_of(&roles) {
            let graph = stage.bucket.task_key();
            let mut inputs = Vec::with_capacity(stage.inputs.len());
            for port in &stage.inputs {
                let id = match &port.source {
                    PortSource::Parameter(_) => {
                        let name = port.parameter(wiring.layer).unwrap();
                        let tensor = catalog.get(&name).ok_or_else(|| format!("artifact checkpoint tensor {name}"))?;
                        if tensor.shape != port.shape {
                            return Err(format!("artifact parameter {name} requires {:?}", port.shape));
                        }
                        let (id, _) = table.shared(&graph, format!("parameter {name}"), |table| {
                            let count = table.parameters.len();
                            let constant = *table.parameters.entry(name.clone()).or_insert(count);
                            json!({"shape": port.shape, "dtype": port.artifact_dtype(), "origin": null,
                                "value": {"param_file": "param_file_0", "name": name,
                                    "name_in_graph": format!("_param_constant{constant}_r0")}})
                        });
                        id
                    }
                    PortSource::Runtime { origin, layer, indices } => {
                        let indices = layer.then_some(wiring.layer).into_iter()
                            .chain(indices.iter().copied()).collect::<Vec<_>>();
                        let (id, created) = table.shared(&graph, format!("runtime {origin} {indices:?}"),
                            |_| json!({"shape": port.shape, "dtype": port.artifact_dtype(),
                                "origin": {"name": origin, "indices": indices}}));
                        if created { table.runtime_inputs.push(id.clone()); }
                        id
                    }
                    PortSource::Activation(activation) => {
                        let &(_, stage_tensor) = wiring.from_previous.iter()
                            .find(|(value, _)| value == activation)
                            .ok_or_else(|| format!("{} input {} requires a previous stage", stage.role.key(), port.name))?;
                        let id = produced.get(&(stage_tensor, graph.clone())).cloned()
                            .unwrap_or_else(|| table.fresh(shape_value(port)));
                        to_stage.insert(id.clone(), Value::String(format!("stage_tensor_{stage_tensor}")));
                        id
                    }
                };
                inputs.push(Value::String(id));
            }
            let mut outputs = Vec::with_capacity(stage.outputs.len());
            for (port, &stage_tensor) in stage.outputs.iter().zip(&wiring.outputs) {
                let id = match &port.source {
                    PortSource::Runtime { origin, indices, .. } => {
                        let id = table.fresh(json!({"shape": port.shape, "dtype": port.artifact_dtype(),
                            "origin": {"name": origin, "indices": indices}}));
                        pipeline_outputs.push(Value::String(id.clone()));
                        id
                    }
                    _ => table.fresh(shape_value(port)),
                };
                produced.insert((stage_tensor, graph.clone()), id.clone());
                outputs.push(Value::String(id));
            }
            let metadata = if stage.role.attention() { json!({"mask_dim": 3}) } else { json!({}) };
            tasks.insert(graph, json!({"kind": "edf", "inputs": inputs, "outputs": outputs,
                "data_blob": blob, "metadata": metadata}));
        }
        let names = |tensors: &mut dyn Iterator<Item = usize>| tensors
            .map(|tensor| Value::String(format!("stage_tensor_{tensor}"))).collect::<Vec<_>>();
        let mut stage = json!({
            "kind": if wiring.role.attention() { "attention" } else { "tokenwise" },
            "symbols": if wiring.role.attention() { json!(["batch_size", "q_len", "kv_len"]) }
                else { json!(["q_len"]) },
            "inputs_from_prev_stages": names(&mut wiring.from_previous.iter().map(|(_, tensor)| *tensor)),
            "outputs": names(&mut wiring.outputs.iter().copied()),
            "device": "0", "task_input_to_stage_input": to_stage, "metadata": {}, "tasks": tasks,
        });
        if wiring.role.attention() { stage["seq_dim"] = json!(0); }
        stages.insert(format!("stage_{index}"), stage);
    }

    let values = config.values();
    let text = |key: &str| values.get(key).and_then(Value::as_str);
    let architecture = values.get("architectures").and_then(Value::as_array)
        .and_then(|names| names.first()).and_then(Value::as_str)
        .ok_or("model config requires architectures")?;
    let model_type = text("model_type").ok_or("model config requires model_type")?;
    let dtype = match text("dtype").or(text("torch_dtype")).unwrap_or("bfloat16") {
        "bfloat16" => "bf16", "float16" => "fp16", "float32" => "fp32", other => other,
    };
    let bucket = |stage: &KernelStage| json_value(&stage.bucket.to_json());
    let tokenwise_buckets = plan.stages.iter().filter(|stage| stage.role == KernelRole::First)
        .map(|stage| bucket(stage)["tokenwise"].clone()).collect::<Vec<_>>();
    let attention_buckets = plan.stages.iter().filter(|stage| stage.role.attention())
        .map(|stage| bucket(stage)["attention"].clone()).collect::<Vec<_>>();
    let hub_repo_id = manifest.model.get("hub_repo_id").map(json_value)
        .unwrap_or_else(|| Value::String(architecture.into()));
    let artifact = json!({
        "version": {"major": 3, "minor": 0},
        "metadata": {
            "artifact_id": manifest.uuid,
            "name": hub_repo_id,
            "timestamp": epoch_seconds(&manifest.created_at).unwrap_or(0),
            "furiosa_llm_version": manifest.furiosa_llm.revision,
            "furiosa_compiler_version": format!("polytime-fxb/{}", env!("CARGO_PKG_VERSION")),
            "includes_composable_ir": false,
        },
        "model": {
            "model_metadata": {
                "model_type": model_type, "task": "generate",
                "llm_config": {"optimization_config": {"attention_type": "PAGED_ATTENTION"},
                    "quantization_config": {"weight": dtype, "activation": dtype, "kv_cache": dtype}},
                "hf_configs": values, "model_weight_path": null, "trust_remote_code": null,
                "use_binary_seq_class": false,
            },
            "parallel_config": options.get("parallel_config").cloned().unwrap_or(
                json!({"tensor_parallel_size": 4, "pipeline_parallel_size": 1})),
            "pipeline_metadata_list": [{"attention_buckets": attention_buckets,
                "tokenwise_buckets": tokenwise_buckets, "composition_type": "kernelwise"}],
            "max_prompt_len": null,
            "pipelines": [{
                "name": format!("furiosa.models.language.architecture.{model_type}.{architecture}"),
                "devices": options.get("devices").cloned().unwrap_or(json!({"0": "npu:0:0-3"})),
                "version": "v0.2.0",
                "param_files": {"param_file_0": {"path": "model.safetensors", "format": "safetensors"}},
                "inputs": table.runtime_inputs,
                "outputs": pipeline_outputs,
                "blobs": blobs.iter().map(|id| (id.clone(), Value::Null)).collect::<Map<_, _>>(),
                "composable_blobs": {},
                "tensors": table.tensors,
                "stages": stages,
            }],
        },
        "generator_config": {"num_speculative_tokens": null},
    });
    let bundle_path = output_directory.join("binary_bundle.zip");
    write_edf_bundle_file_streaming(&bundle_path, &manifest.created_at, &members)
        .map_err(|error| format!("artifact EDF bundle: {error}"))?;
    let artifact_path = output_directory.join("artifact.json");
    let mut output = File::create(&artifact_path)
        .map_err(|error| format!("{}: {error}", artifact_path.display()))?;
    serde_json::to_writer_pretty(&mut output, &artifact)
        .map_err(|error| format!("artifact metadata writer: {error}"))?;
    output.write_all(b"\n").map_err(|error| error.to_string())?;
    Ok(ExportedArtifact { edf_count: members.len(), parameter_count: table.parameters.len() })
}
