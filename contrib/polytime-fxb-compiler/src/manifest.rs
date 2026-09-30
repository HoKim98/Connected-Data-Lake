//! FXB manifest fields from model configuration and generated scheduler entries.

use std::{collections::BTreeMap, fs, path::Path};

use polytime_machine_npu::model_binary::{
    FxbManifest, FxbVersion, JsonValue, KernelVariant, ParallelConfig,
};


/// Loader identity and topology supplied by the serving environment. Model
/// dimensions always come from the model's own `config.json`.
#[derive(Clone, Debug)]
pub struct ManifestIdentity {
    pub uuid: String,
    pub created_at: String,
    pub engine_version: FxbVersion,
    pub compiler_revision: String,
    pub hub_repo_id: String,
    pub parallel_config: ParallelConfig,
    pub extras: BTreeMap<String, JsonValue>,
}

/// Read serving-loader identity from an explicit deployment description.
/// This metadata selects the loader ABI and topology; it never chooses a
/// source function, model operator, or generated device instruction.
pub fn read_manifest_identity(path: impl AsRef<Path>)
    -> Result<ManifestIdentity, String> {
    let path = path.as_ref();
    let bytes = fs::read(path)
        .map_err(|error|format!("loader identity {}: {error}",path.display()))?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error|format!("loader identity {}: {error}",path.display()))?;
    let object = value.as_object()
        .ok_or("loader identity requires a JSON object")?;
    let string = |key: &str| -> Result<String,String> {
        object.get(key).and_then(serde_json::Value::as_str)
            .filter(|value|!value.is_empty())
            .map(str::to_owned)
            .ok_or_else(||format!("loader identity requires nonempty {key}"))
    };
    let version = object.get("engine_version")
        .and_then(serde_json::Value::as_object)
        .ok_or("loader identity requires engine_version object")?;
    let engine_string = |key: &str| -> Result<String,String> {
        version.get(key).and_then(serde_json::Value::as_str)
            .filter(|value|!value.is_empty())
            .map(str::to_owned)
            .ok_or_else(||format!("loader identity engine_version requires {key}"))
    };
    let parallel = object.get("parallel_config")
        .and_then(serde_json::Value::as_object)
        .ok_or("loader identity requires parallel_config object")?;
    let parallel_size = |key: &str| -> Result<u32,String> {
        parallel.get(key).and_then(serde_json::Value::as_u64)
            .and_then(|value|u32::try_from(value).ok())
            .filter(|value|*value>0)
            .ok_or_else(||format!("loader identity requires positive {key}"))
    };
    let extras = object.get("extras").and_then(serde_json::Value::as_object)
        .map(|values| values.iter().map(|(name,value)|
            Ok((name.clone(),json_value(value,0)?)))
            .collect::<Result<BTreeMap<_,_>,String>>())
        .transpose()?.unwrap_or_default();
    Ok(ManifestIdentity {
        uuid:string("uuid")?,created_at:string("created_at")?,
        engine_version:FxbVersion {
            version:engine_string("version")?,
            revision:engine_string("revision")?,
        },
        compiler_revision:string("compiler_revision")?,
        hub_repo_id:string("hub_repo_id")?,
        parallel_config:ParallelConfig {
            tensor_parallel_size:parallel_size("tensor_parallel_size")?,
            pipeline_parallel_size:parallel_size("pipeline_parallel_size")?,
        },
        extras,
    })
}

#[derive(Clone, Debug)]
pub struct SchedulerVariant {
    pub role: String,
    pub bucket: JsonValue,
}

#[derive(Clone, Debug)]
pub struct ManifestVariant {
    pub scheduler: SchedulerVariant,
    pub edf_path: String,
}

#[derive(Clone, Debug)]
pub struct ManifestPlan {
    pub manifest: FxbManifest,
    pub variants: Vec<ManifestVariant>,
}

/// Construct the v3 FXB model and complete scheduler table. Role names enter
/// through the schedule; no source function name selects a role.
pub fn plan_manifest(
    model_directory: impl AsRef<Path>,
    variants: &[SchedulerVariant],
    identity: &ManifestIdentity,
) -> Result<ManifestPlan, String> {
    let config_path = model_directory.as_ref().join("config.json");
    let config_bytes = fs::read(&config_path)
        .map_err(|error| format!("model config {}: {error}", config_path.display()))?;
    let config: serde_json::Value = serde_json::from_slice(&config_bytes)
        .map_err(|error| format!("model config {}: {error}", config_path.display()))?;
    let config = config.as_object().ok_or("model config root requires an object")?;
    let model = model_metadata(config, &identity.hub_repo_id)?;

    let mut kernels = BTreeMap::<String, Vec<KernelVariant>>::new();
    let mut assignments = Vec::with_capacity(variants.len());
    for (index, variant) in variants.iter().enumerate() {
        let edf_path = format!("edfs/polytime-{index:05}.edf");
        kernels.entry(variant.role.clone()).or_default().push(KernelVariant {
            bucket: variant.bucket.clone(), file: edf_path.clone(),
        });
        assignments.push(ManifestVariant { scheduler: variant.clone(), edf_path });
    }
    let manifest = FxbManifest {
        uuid: identity.uuid.clone(),
        created_at: identity.created_at.clone(),
        furiosa_llm: identity.engine_version.clone(),
        furiosa_compiler: FxbVersion {
            version: env!("CARGO_PKG_VERSION").into(),
            revision: identity.compiler_revision.clone(),
        },
        model,
        parallel_config: identity.parallel_config.clone(),
        extras: identity.extras.clone(),
        kernels,
    };
    manifest.to_json_bytes()
        .map_err(|error| format!("FXB v3 manifest: {error}"))?;
    Ok(ManifestPlan { manifest, variants: assignments })
}

fn positive_u64(config: &serde_json::Map<String, serde_json::Value>,
    key: &str) -> Result<u64, String> {
    config.get(key).and_then(serde_json::Value::as_u64)
        .filter(|value| *value > 0)
        .ok_or_else(|| format!("model config requires positive {key}"))
}

/// Select the v3 loader's semantic model fields from a Hugging Face config.
/// The allowlist is an ABI field list shared by dense, MoE, and quantized
/// models; presence follows the source config rather than a model name.
fn model_metadata(
    config: &serde_json::Map<String, serde_json::Value>,
    hub_repo_id: &str,
) -> Result<BTreeMap<String, JsonValue>, String> {
    let architectures = config.get("architectures")
        .and_then(serde_json::Value::as_array)
        .ok_or("model config requires architectures")?;
    let [architecture] = architectures.as_slice() else {
        return Err(String::from("model config requires one architecture"));
    };
    let architecture = architecture.as_str().filter(|name| !name.is_empty())
        .ok_or("model architecture is empty")?;
    for field in ["hidden_size", "intermediate_size", "max_position_embeddings",
        "num_attention_heads", "num_hidden_layers", "num_key_value_heads",
        "vocab_size"]
    {
        positive_u64(config, field)?;
    }
    let rms_norm_eps = config.get("rms_norm_eps")
        .and_then(serde_json::Value::as_f64)
        .filter(|value| value.is_finite() && *value > 0.0)
        .ok_or("model config requires positive rms_norm_eps")?;
    let mut model = BTreeMap::new();
    model.insert(String::from("architecture"), JsonValue::String(architecture.into()));
    model.insert(String::from("hub_repo_id"), JsonValue::String(hub_repo_id.into()));
    for field in ["hidden_size", "intermediate_size", "max_position_embeddings",
        "num_attention_heads", "num_hidden_layers", "num_key_value_heads",
        "vocab_size", "head_dim", "num_local_experts", "num_experts_per_tok",
        "sliding_window", "rope_scaling",
        "rope_parameters"]
    {
        if let Some(value) = config.get(field) {
            model.insert(field.into(), json_value(value, 0)?);
        }
    }
    model.insert(String::from("rms_norm_eps"), JsonValue::Decimal(rms_norm_eps));
    if config.get("tie_word_embeddings").and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        model.insert(String::from("tie_word_embeddings"), JsonValue::Bool(true));
    }
    if let Some(theta) = config.get("rope_parameters")
        .and_then(serde_json::Value::as_object)
        .and_then(|rope| rope.get("rope_theta"))
    {
        model.insert(String::from("rope_theta"), json_value(theta, 0)?);
    }
    if let Some(quant) = config.get("quantization_config")
        .and_then(serde_json::Value::as_object)
        .and_then(|quant| quant.get("quant_method"))
    {
        model.insert(String::from("quant_method"), json_value(quant, 0)?);
    }
    Ok(model)
}

fn json_value(value: &serde_json::Value, depth: usize) -> Result<JsonValue, String> {
    if depth > 32 { return Err(String::from("model config metadata nesting exceeds 32")); }
    Ok(match value {
        serde_json::Value::Null => JsonValue::Null,
        serde_json::Value::Bool(value) => JsonValue::Bool(*value),
        serde_json::Value::Number(value) => {
            if let Some(value) = value.as_u64() { JsonValue::Unsigned(value) }
            else if let Some(value) = value.as_i64() { JsonValue::Integer(value) }
            else { JsonValue::Decimal(value.as_f64()
                .filter(|value| value.is_finite())
                .ok_or("model metadata number is invalid")?) }
        }
        serde_json::Value::String(value) => JsonValue::String(value.clone()),
        serde_json::Value::Array(values) => JsonValue::Array(values.iter()
            .map(|value| json_value(value, depth + 1))
            .collect::<Result<Vec<_>, _>>()?),
        serde_json::Value::Object(values) => JsonValue::Object(values.iter()
            .map(|(name, value)| Ok((name.clone(), json_value(value, depth + 1)?)))
            .collect::<Result<BTreeMap<_, _>, String>>()?),
    })
}
