//! FXB manifest fields from model configuration and generated scheduler entries.

use std::{collections::BTreeMap, fs, path::Path};

use polytime_machine_npu::model_binary::{
    FxbManifest, FxbVersion, JsonValue, KernelVariant, ParallelConfig,
};

use crate::checkpoint::CheckpointCatalog;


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
    // A gateway FXB derived from a PolyASM image alone names no model config;
    // its manifest then carries no model metadata.
    let model = if config_path.is_file() {
        let config_bytes = fs::read(&config_path)
            .map_err(|error| format!("model config {}: {error}", config_path.display()))?;
        let config: serde_json::Value = serde_json::from_slice(&config_bytes)
            .map_err(|error| format!("model config {}: {error}", config_path.display()))?;
        let config = config.as_object().ok_or("model config root requires an object")?;
        model_metadata(config, &identity.hub_repo_id)?
    } else { BTreeMap::new() };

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

/// Hugging Face `config.json` values with the derived attention head width.
#[derive(Clone, Debug)]
pub struct ModelConfig {
    values: serde_json::Map<String, serde_json::Value>,
}

impl ModelConfig {
    pub fn read(model_directory: impl AsRef<Path>) -> Result<Self, String> {
        let path = model_directory.as_ref().join("config.json");
        let bytes = fs::read(&path)
            .map_err(|error| format!("model config {}: {error}", path.display()))?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|error| format!("model config {}: {error}", path.display()))?;
        let values = value.as_object().cloned()
            .ok_or("model config root requires an object")?;
        Ok(Self { values })
    }

    pub fn values(&self) -> &serde_json::Map<String, serde_json::Value> { &self.values }

    pub fn positive(&self, key: &str) -> Result<u64, String> {
        if key == "head_dim" && !self.values.contains_key(key) {
            let hidden = positive_u64(&self.values, "hidden_size")?;
            let heads = positive_u64(&self.values, "num_attention_heads")?;
            return (hidden % heads == 0).then_some(hidden / heads)
                .ok_or_else(|| String::from("model config hidden_size requires whole attention heads"));
        }
        positive_u64(&self.values, key)
    }

    /// Every numeric configuration field plus `head_dim`.
    pub fn symbols(&self) -> Result<BTreeMap<String, f64>, String> {
        let mut symbols = self.values.iter().filter_map(|(key, value)|
            value.as_f64().map(|number| (key.clone(), number))).collect::<BTreeMap<_, _>>();
        symbols.insert(String::from("head_dim"), self.positive("head_dim")? as f64);
        Ok(symbols)
    }
}

/// Kernelwise serving roles of a dense decoder. Tokenwise stages carry one
/// layer boundary each; attention stages carry one layer's cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KernelRole { First, Mid, Last, Prefill, Decode }

impl KernelRole {
    pub const ALL: [Self; 5] = [Self::First, Self::Mid, Self::Last, Self::Prefill, Self::Decode];

    /// Deployment template key.
    pub fn key(self) -> &'static str {
        match self {
            Self::First => "first_tokenwise",
            Self::Mid => "mid_tokenwise",
            Self::Last => "last_tokenwise_with_lm_head",
            Self::Prefill => "prefill_attention",
            Self::Decode => "decode_attention",
        }
    }

    /// Serving-loader role in `manifest.kernels`.
    pub fn manifest_role(self) -> &'static str {
        match self {
            Self::Prefill | Self::Decode => "full_attention",
            role => role.key(),
        }
    }

    pub fn attention(self) -> bool { matches!(self, Self::Prefill | Self::Decode) }
}

/// Activation passed from one kernelwise stage to the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Activation { Query, Key, Value, Hidden, WeightedValue }

/// Where the serving loader obtains one public port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortSource {
    /// Checkpoint tensor. `{layer}` is the stage layer, `{next}` the following one.
    Parameter(String),
    /// Scheduler tensor named by its artifact origin. `layer` prefixes the
    /// stage layer to `indices`.
    Runtime { origin: &'static str, layer: bool, indices: Vec<u64> },
    Activation(Activation),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelPort {
    pub name: &'static str,
    /// EDF element type (`Bfloat16`, `RawInt32`, `Bool`).
    pub dtype: &'static str,
    pub shape: Vec<u64>,
    pub mutable: bool,
    pub source: PortSource,
}

impl KernelPort {
    fn new(name: &'static str, dtype: &'static str, shape: Vec<u64>, source: PortSource) -> Self {
        Self { name, dtype, shape, mutable: false, source }
    }

    /// Stage-local checkpoint name, or the scheduler origin with its indices.
    pub fn parameter(&self, layer: u64) -> Option<String> {
        match &self.source {
            PortSource::Parameter(name) => Some(name.replace("{layer}", &layer.to_string())
                .replace("{next}", &(layer + 1).to_string())),
            _ => None,
        }
    }

    /// Artifact tensor dtype spelling.
    pub fn artifact_dtype(&self) -> &'static str {
        match self.dtype { "Bfloat16" => "bf16", "RawInt32" => "i32", "Bool" => "bool",
            "Float32" => "f32", other => other }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KernelBucket {
    Tokenwise { input_size: u64 },
    Attention { batch_size: u64, attention_size: u64, kv_cache_size: u64 },
}

impl KernelBucket {
    pub fn to_json(self) -> JsonValue {
        let entry = |key: &str, value: u64| (String::from(key), JsonValue::Unsigned(value));
        match self {
            Self::Tokenwise { input_size } => JsonValue::Object(BTreeMap::from([(
                String::from("tokenwise"), JsonValue::Object(BTreeMap::from([
                    entry("input_size", input_size)])))])),
            Self::Attention { batch_size, attention_size, kv_cache_size } =>
                JsonValue::Object(BTreeMap::from([(String::from("attention"),
                    JsonValue::Object(BTreeMap::from([entry("batch_size", batch_size),
                        entry("attention_size", attention_size),
                        entry("kv_cache_size", kv_cache_size)])))])),
        }
    }

    /// Artifact task key: `T`, or `B,Q,A` with Q = A - K.
    pub fn task_key(self) -> String {
        match self {
            Self::Tokenwise { input_size } => input_size.to_string(),
            Self::Attention { batch_size, attention_size, kv_cache_size } =>
                format!("{batch_size},{},{attention_size}", attention_size - kv_cache_size),
        }
    }

    /// Bucket symbols: `T` rows, `B` batch, `Q` query length, `A` attention
    /// length and `K` cached length.
    pub fn symbols(self) -> [(&'static str, u64); 5] {
        match self {
            Self::Tokenwise { input_size } =>
                [("T", input_size), ("B", 1), ("Q", input_size), ("A", input_size), ("K", 0)],
            Self::Attention { batch_size, attention_size, kv_cache_size } => {
                let query = attention_size - kv_cache_size;
                [("T", batch_size * query), ("B", batch_size), ("Q", query),
                    ("A", attention_size), ("K", kv_cache_size)]
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelStage {
    pub role: KernelRole,
    pub bucket: KernelBucket,
    pub inputs: Vec<KernelPort>,
    pub outputs: Vec<KernelPort>,
}

/// Bucket sets the kernelwise serving scheduler selects from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelwiseOptions {
    pub tokenwise_sizes: Vec<u64>,
    pub attention_sizes: Vec<u64>,
    pub prefill_batch: u64,
    pub decode_batch: u64,
    /// Cache blocks beyond `B * A / cache_block_size`.
    pub cache_margin_blocks: u64,
    pub cache_block_size: u64,
}

impl Default for KernelwiseOptions {
    fn default() -> Self {
        Self { tokenwise_sizes: vec![128, 1024, 2048, 3072, 4096],
            attention_sizes: vec![1024, 2048, 3072, 4096], prefill_batch: 1,
            decode_batch: 128, cache_margin_blocks: 100, cache_block_size: 1 }
    }
}

impl KernelwiseOptions {
    /// Decode batch buckets: `decode_batch` first, then each smaller
    /// tokenwise size. A decode step over B sequences runs its tokenwise
    /// stages at T = B rows, so every tokenwise size below the decode batch
    /// pairs with a decode bucket of that batch, and a step serves its
    /// sequences without padding rows.
    pub fn decode_batches(&self) -> Vec<u64> {
        let mut batches = vec![self.decode_batch];
        for &size in &self.tokenwise_sizes {
            if size < self.decode_batch && !batches.contains(&size) { batches.push(size); }
        }
        batches
    }

    /// Attention buckets `(role, B, A, K)`: prefill at `prefill_batch`
    /// with K = 0 per attention size, then decode per decode batch with
    /// K = A - 1.
    pub fn attention_buckets(&self) -> Vec<(KernelRole, u64, u64, u64)> {
        let mut buckets = self.attention_sizes.iter()
            .map(|&attention| (KernelRole::Prefill, self.prefill_batch, attention, 0))
            .collect::<Vec<_>>();
        for batch in self.decode_batches() {
            buckets.extend(self.attention_sizes.iter()
                .map(|&attention| (KernelRole::Decode, batch, attention, attention - 1)));
        }
        buckets
    }

    pub fn from_json(value: &serde_json::Value) -> Result<Self, String> {
        let mut options = Self::default();
        let list = |key: &str, target: &mut Vec<u64>| -> Result<(), String> {
            let Some(values) = value.get(key) else { return Ok(()) };
            *target = values.as_array().ok_or_else(|| format!("kernelwise {key} requires an array"))?
                .iter().map(|size| size.as_u64().filter(|size| *size > 0)
                    .ok_or_else(|| format!("kernelwise {key} requires positive integers")))
                .collect::<Result<_, _>>()?;
            Ok(())
        };
        list("tokenwise_sizes", &mut options.tokenwise_sizes)?;
        list("attention_sizes", &mut options.attention_sizes)?;
        for (key, target) in [("prefill_batch", &mut options.prefill_batch),
            ("decode_batch", &mut options.decode_batch),
            ("cache_margin_blocks", &mut options.cache_margin_blocks),
            ("cache_block_size", &mut options.cache_block_size)]
        {
            if let Some(number) = value.get(key) {
                *target = number.as_u64().filter(|number| *number > 0 || key == "cache_margin_blocks")
                    .ok_or_else(|| format!("kernelwise {key} requires a positive integer"))?;
            }
        }
        Ok(options)
    }
}

/// Serving-loader ABI that the kernelwise EDF ports follow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KernelInterface {
    /// `artifact.json` pipeline: tokenwise stages emit Q, K and V rows and
    /// attention stages write the cache through per-tensor write mappings.
    #[default]
    Artifact,
    /// `--fxb` kernel table: tokenwise stages write K and V rows into the
    /// cache through one `kv_scatter_index`, and attention stages read every
    /// attended position through one `kv_gather_index`. Port order follows
    /// the loader's dense-decoder operand layout: checkpoint weights in the
    /// loader's weight order, projection biases outside the ports.
    Fxb,
}

impl KernelInterface {
    /// The layout's `kernelwise.interface`: `"artifact"` (default) or `"fxb"`.
    pub fn from_json(template: &serde_json::Value) -> Result<Self, String> {
        match template.get("interface") {
            None => Ok(Self::Artifact),
            Some(value) => match value.as_str() {
                Some("artifact") => Ok(Self::Artifact),
                Some("fxb") => Ok(Self::Fxb),
                _ => Err(format!("kernelwise interface {value} names \"artifact\" or \"fxb\"")),
            },
        }
    }
}

/// Complete kernelwise EDF schedule of one dense decoder, derived from
/// `config.json` and the checkpoint tensor names. Stage order is EDF order.
#[derive(Clone, Debug)]
pub struct KernelwisePlan {
    pub config: ModelConfig,
    pub options: KernelwiseOptions,
    pub interface: KernelInterface,
    pub layers: u64,
    pub stages: Vec<KernelStage>,
}

impl KernelwisePlan {
    /// The `artifact.json` interface plan.
    pub fn new(config: ModelConfig, catalog: &CheckpointCatalog, options: KernelwiseOptions)
        -> Result<Self, String>
    {
        Self::with_interface(config, catalog, options, KernelInterface::Artifact)
    }

    pub fn with_interface(config: ModelConfig, catalog: &CheckpointCatalog,
        options: KernelwiseOptions, interface: KernelInterface) -> Result<Self, String>
    {
        let hidden = config.positive("hidden_size")?;
        let intermediate = config.positive("intermediate_size")?;
        let heads = config.positive("num_attention_heads")?;
        let kv_heads = config.positive("num_key_value_heads")?;
        let head = config.positive("head_dim")?;
        let vocabulary = config.positive("vocab_size")?;
        let positions = config.positive("max_position_embeddings")?;
        let layers = config.positive("num_hidden_layers")?;
        let (query, key) = (heads * head, kv_heads * head);
        let has = |name: &str| catalog.get(name).is_some();
        let first_of = |names: &[&str]| names.iter().copied().find(|name| has(name))
            .map(str::to_owned).ok_or_else(|| format!("checkpoint requires one of {names:?}"));
        let embedding = first_of(&["model.embed_tokens.weight", "lm_head.weight"])?;
        let head_weight = first_of(&["lm_head.weight", "model.embed_tokens.weight"])?;
        let rope = catalog.iter().map(|(name, _)| name)
            .filter(|name| name.ends_with("rotary_emb.cos_sin_cache"))
            .min_by_key(|name| (name.len(), name.to_string()))
            .map(str::to_owned)
            .ok_or("checkpoint requires a rotary_emb.cos_sin_cache table")?;
        let layer = |suffix: &str, relative: &str| format!("model.layers.{{{relative}}}.{suffix}");
        let bias = has("model.layers.0.self_attn.q_proj.bias");
        let bf16 = "Bfloat16";
        let parameter = |name: &'static str, shape: Vec<u64>, source: String|
            KernelPort::new(name, bf16, shape, PortSource::Parameter(source));
        let activation = |name: &'static str, shape: Vec<u64>, value: Activation|
            KernelPort::new(name, bf16, shape, PortSource::Activation(value));
        let runtime = |name: &'static str, dtype: &'static str, shape: Vec<u64>,
            origin: &'static str, layer: bool, indices: Vec<u64>|
            KernelPort::new(name, dtype, shape, PortSource::Runtime { origin, layer, indices });
        let rope_shape = vec![positions, head / 2, 2, 2];
        let attention_inputs = |relative: &str, rows: u64| {
            let mut ports = vec![
                parameter("norm_weight", vec![hidden], layer("input_layernorm.weight", relative)),
                parameter("attn_Q_proj_weight", vec![query, hidden], layer("self_attn.q_proj.weight", relative))];
            if bias {
                ports.push(parameter("attn_Q_proj_bias", vec![query], layer("self_attn.q_proj.bias", relative)));
            }
            ports.push(parameter("attn_K_proj_weight", vec![key, hidden], layer("self_attn.k_proj.weight", relative)));
            if bias && relative == "next" {
                ports.push(parameter("attn_K_proj_bias", vec![key], layer("self_attn.k_proj.bias", relative)));
            }
            ports.push(parameter("attn_V_proj_weight", vec![key, hidden], layer("self_attn.v_proj.weight", relative)));
            if bias && relative == "next" {
                ports.push(parameter("attn_V_proj_bias", vec![key], layer("self_attn.v_proj.bias", relative)));
            }
            ports.push(parameter("rope_table", rope_shape.clone(), rope.clone()));
            ports.push(runtime("position_ids", "RawInt32", vec![rows], "position_ids", false, vec![]));
            ports
        };
        let attention_outputs = |rows: u64| vec![
            activation("attn_Q", vec![rows, query], Activation::Query),
            activation("attn_K", vec![rows, key], Activation::Key),
            activation("attn_V", vec![rows, key], Activation::Value),
            activation("hidden_states", vec![rows, hidden], Activation::Hidden)];
        let feed_forward = |rows: u64| vec![
            activation("weighted_v", vec![rows, query], Activation::WeightedValue),
            parameter("attn_O_proj_weight", vec![hidden, query], layer("self_attn.o_proj.weight", "layer")),
            activation("hidden_states", vec![rows, hidden], Activation::Hidden),
            parameter("norm_weight", vec![hidden], layer("post_attention_layernorm.weight", "layer")),
            parameter("mlp_gate_proj_weight", vec![intermediate, hidden], layer("mlp.gate_proj.weight", "layer")),
            parameter("mlp_up_proj_weight", vec![intermediate, hidden], layer("mlp.up_proj.weight", "layer")),
            parameter("mlp_down_proj_weight", vec![hidden, intermediate], layer("mlp.down_proj.weight", "layer"))];
        let mut stages = Vec::new();
        if interface == KernelInterface::Fxb {
            // One cache shape for every kernel: the largest decode bucket's
            // slots plus the margin.
            let block = options.cache_block_size;
            let blocks = options.attention_sizes.iter()
                .map(|&attention| (options.decode_batch.max(options.prefill_batch) * attention)
                    .div_ceil(block))
                .max().unwrap_or(0) + options.cache_margin_blocks;
            let cache = |name: &'static str, index: u64, mutable: bool| KernelPort { mutable,
                ..runtime(name, bf16, vec![blocks, block, kv_heads, head], "kv_caches", true, vec![index]) };
            // The loader's operand layout carries Q/K/V weights without
            // their biases; a stage takes biases from its own constants.
            let projections = |relative: &str, rows: u64| {
                let mut ports = Vec::new();
                for (weight, width, name) in [("attn_q_proj_weight", query, "q_proj"),
                    ("attn_k_proj_weight", key, "k_proj"), ("attn_v_proj_weight", key, "v_proj")]
                {
                    ports.push(parameter(weight, vec![width, hidden],
                        layer(&format!("self_attn.{name}.weight"), relative)));
                }
                ports.push(parameter("rope_table", rope_shape.clone(), rope.clone()));
                ports.push(runtime("position_ids", "RawInt32", vec![rows], "position_ids", false, vec![]));
                ports.push(runtime("kv_scatter_index", "RawInt32", vec![1, rows],
                    "attention_metadata__full_cache_write_block_mapping", false, vec![]));
                ports.extend([cache("k_cache", 0, true), cache("v_cache", 1, true)]);
                ports.push(parameter("input_norm_weight", vec![hidden], layer("input_layernorm.weight", relative)));
                ports
            };
            let post_attention = |rows: u64| vec![
                activation("weighted_v", vec![rows, query], Activation::WeightedValue),
                activation("hidden_states", vec![rows, hidden], Activation::Hidden),
                parameter("attn_o_proj_weight", vec![hidden, query], layer("self_attn.o_proj.weight", "layer")),
                parameter("post_attention_norm_weight", vec![hidden], layer("post_attention_layernorm.weight", "layer")),
                parameter("mlp_gate_weight", vec![intermediate, hidden], layer("mlp.gate_proj.weight", "layer")),
                parameter("mlp_up_weight", vec![intermediate, hidden], layer("mlp.up_proj.weight", "layer")),
                parameter("mlp_down_weight", vec![hidden, intermediate], layer("mlp.down_proj.weight", "layer"))];
            for role in [KernelRole::First, KernelRole::Mid, KernelRole::Last] {
                for &rows in &options.tokenwise_sizes {
                    let query_flat = activation("query_flat", vec![rows, query], Activation::Query);
                    let (inputs, outputs) = match role {
                        KernelRole::First => {
                            let mut inputs = vec![
                                parameter("embedding_table", vec![vocabulary, hidden], embedding.clone()),
                                runtime("input_ids", "RawInt32", vec![rows], "input_ids", false, vec![])];
                            inputs.extend(projections("layer", rows));
                            (inputs, vec![query_flat,
                                activation("hidden_states", vec![rows, hidden], Activation::Hidden)])
                        }
                        KernelRole::Mid => {
                            let mut inputs = post_attention(rows);
                            inputs.extend(projections("next", rows));
                            (inputs, vec![query_flat,
                                activation("hidden_states_out", vec![rows, hidden], Activation::Hidden)])
                        }
                        _ => {
                            let mut inputs = post_attention(rows);
                            inputs.push(parameter("final_norm_weight", vec![hidden], String::from("model.norm.weight")));
                            inputs.push(parameter("lm_head_weight", vec![vocabulary, hidden], head_weight.clone()));
                            (inputs, vec![runtime("logits", bf16, vec![rows, vocabulary],
                                "logits", false, vec![])])
                        }
                    };
                    stages.push(KernelStage { role, bucket: KernelBucket::Tokenwise { input_size: rows },
                        inputs, outputs });
                }
            }
            for (role, batch, attention, cached) in options.attention_buckets() {
                let rows = batch * (attention - cached);
                stages.push(KernelStage { role, bucket: KernelBucket::Attention {
                    batch_size: batch, attention_size: attention, kv_cache_size: cached },
                    inputs: vec![
                        activation("query", vec![rows, query], Activation::Query),
                        runtime("kv_gather_index", "RawInt32", vec![batch, attention],
                            "attention_metadata__full_cache_load_block_mapping", false, vec![]),
                        cache("k_cache", 0, false), cache("v_cache", 1, false),
                        runtime("attention_mask", "Bool", vec![batch, attention - cached, attention],
                            "attention_masks_mask", false, vec![])],
                    outputs: vec![activation("output", vec![rows, query], Activation::WeightedValue)] });
            }
        }
        for role in [KernelRole::First, KernelRole::Mid, KernelRole::Last]
            .into_iter().filter(|_| interface == KernelInterface::Artifact)
        {
            for &rows in &options.tokenwise_sizes {
                let (inputs, outputs) = match role {
                    KernelRole::First => {
                        let mut inputs = vec![
                            parameter("embedding_table", vec![vocabulary, hidden], embedding.clone()),
                            runtime("input_ids", "RawInt32", vec![rows], "input_ids", false, vec![])];
                        inputs.extend(attention_inputs("layer", rows));
                        (inputs, attention_outputs(rows))
                    }
                    KernelRole::Mid => {
                        let mut inputs = feed_forward(rows);
                        inputs.extend(attention_inputs("next", rows));
                        (inputs, attention_outputs(rows))
                    }
                    _ => {
                        let mut inputs = feed_forward(rows);
                        inputs.push(parameter("norm_weight", vec![hidden], String::from("model.norm.weight")));
                        inputs.push(parameter("embedding_table", vec![vocabulary, hidden], head_weight.clone()));
                        (inputs, vec![runtime("output_logits", bf16, vec![rows, vocabulary],
                            "logits", false, vec![])])
                    }
                };
                stages.push(KernelStage { role, bucket: KernelBucket::Tokenwise { input_size: rows },
                    inputs, outputs });
            }
        }
        for (role, batch, attention, cached) in options.attention_buckets()
            .into_iter().filter(|_| interface == KernelInterface::Artifact)
        {
            let query_length = attention - cached;
            let rows = batch * query_length;
            let blocks = (batch * attention).div_ceil(options.cache_block_size)
                + options.cache_margin_blocks;
            let cache = |name: &'static str, index: u64| KernelPort { mutable: true,
                ..runtime(name, bf16, vec![blocks, options.cache_block_size, kv_heads, head],
                    "kv_caches", true, vec![index]) };
            let write = |name: &'static str, index: u64| runtime(name, "RawInt32",
                vec![batch, query_length],
                "attention_metadata__full_cache_write_block_mapping", false, vec![index]);
            let read = |name: &'static str, index: u64| runtime(name, "RawInt32",
                vec![batch, cached],
                "attention_metadata__full_cache_load_block_mapping", false, vec![index]);
            let mut inputs = vec![
                activation("attn_Q", vec![rows, query], Activation::Query),
                activation("attn_K", vec![rows, key], Activation::Key),
                activation("attn_V", vec![rows, key], Activation::Value)];
            if role == KernelRole::Prefill {
                inputs.extend([write("k_scatter_index", 0), cache("k_cache", 0),
                    write("v_scatter_index", 1), cache("v_cache", 1)]);
            } else {
                inputs.extend([read("k_gather_index", 0), cache("k_cache", 0),
                    read("v_gather_index", 1), cache("v_cache", 1),
                    write("k_scatter_index", 0), write("v_scatter_index", 1)]);
            }
            inputs.push(runtime("attention_mask", "Bool", vec![batch, query_length, attention],
                "attention_masks_mask", false, vec![]));
            stages.push(KernelStage { role, bucket: KernelBucket::Attention {
                batch_size: batch, attention_size: attention, kv_cache_size: cached },
                inputs, outputs: vec![activation("weighted_v", vec![rows, query],
                    Activation::WeightedValue)] });
        }
        for stage in &stages {
            for port in stage.inputs.iter() {
                for layer_index in [0, layers.saturating_sub(2)] {
                    let Some(name) = port.parameter(layer_index) else { continue };
                    let tensor = catalog.get(&name)
                        .ok_or_else(|| format!("{} port {} requires checkpoint {name}",
                            stage.role.key(), port.name))?;
                    if tensor.shape != port.shape {
                        return Err(format!("{} port {} requires {name} shape {:?}; checkpoint has {:?}",
                            stage.role.key(), port.name, port.shape, tensor.shape));
                    }
                }
            }
        }
        Ok(Self { config, options, interface, layers, stages })
    }

    /// FXB scheduler variants in EDF order.
    pub fn scheduler_variants(&self) -> Vec<SchedulerVariant> {
        self.stages.iter().map(|stage| SchedulerVariant {
            role: stage.role.manifest_role().into(), bucket: stage.bucket.to_json(),
        }).collect()
    }
}
