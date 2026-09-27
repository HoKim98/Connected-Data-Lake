//! Public tensor ports and bucket schedules for the serving loader.

use std::{collections::BTreeMap, fs, path::Path};

use polytime_machine_npu::model_binary::{
    AxisTag, DistributedShape, EdfSignature, JsonValue, TaggedAxis, TensorSignature,
};

use crate::manifest::SchedulerVariant;

#[derive(Clone, Debug)]
pub struct ModelDimensions {
    pub hidden: u64,
    pub intermediate: u64,
    pub heads: u64,
    pub kv_heads: u64,
    pub head_width: u64,
    pub layers: u64,
    pub vocabulary: u64,
    pub positions: u64,
}

impl ModelDimensions {
    pub fn read(model_directory: impl AsRef<Path>) -> Result<Self, String> {
        let path = model_directory.as_ref().join("config.json");
        let bytes = fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let config: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        let field = |name: &str| config.get(name).and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("model config field {name}"));
        let hidden = field("hidden_size")?;
        let heads = field("num_attention_heads")?;
        let head_width = config.get("head_dim").and_then(serde_json::Value::as_u64)
            .or_else(|| hidden.checked_div(heads)).ok_or("attention head width")?;
        Ok(Self {
            hidden, intermediate: field("intermediate_size")?, heads,
            kv_heads: field("num_key_value_heads")?, head_width,
            layers: field("num_hidden_layers")?, vocabulary: field("vocab_size")?,
            positions: field("max_position_embeddings")?,
        })
    }

    pub fn query_width(&self) -> u64 { self.heads * self.head_width }
    pub fn kv_width(&self) -> u64 { self.kv_heads * self.head_width }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElementType { Bfloat16, Float32, RawInt32, Bool }

impl ElementType {
    pub fn name(self) -> &'static str {
        match self {
            Self::Bfloat16 => "Bfloat16", Self::Float32 => "Float32",
            Self::RawInt32 => "RawInt32", Self::Bool => "Bool",
        }
    }

    pub fn bytes(self) -> u64 {
        match self { Self::Bfloat16 => 2, Self::Float32 | Self::RawInt32 => 4, Self::Bool => 1 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortAccess { Input, InOut, Output }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicTensor {
    pub name: &'static str,
    pub shape: Vec<u64>,
    pub element_type: ElementType,
    pub access: PortAccess,
}

impl PublicTensor {
    pub fn size_in_bytes(&self) -> u64 {
        self.shape.iter().product::<u64>() * self.element_type.bytes()
    }

    pub fn original_axes(&self) -> Vec<TaggedAxis> {
        self.shape.iter().enumerate().map(|(index, &size)| TaggedAxis {
            tag: AxisTag::LabelStride { label: index.to_string(), stride: 1 }, size,
        }).collect()
    }

    /// Device lowering supplies its physical layout, including padding and sharding.
    pub fn signature(&self, layout: &DistributedShape) -> TensorSignature {
        TensorSignature::distributed(layout, &self.original_axes(), self.element_type.name().into())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServingRole { FirstTokenwise, MidTokenwise, LastTokenwise, FullAttention, RandomSample }

impl ServingRole {
    pub fn name(self) -> &'static str {
        match self {
            Self::FirstTokenwise => "first_tokenwise",
            Self::MidTokenwise => "mid_tokenwise",
            Self::LastTokenwise => "last_tokenwise_with_lm_head",
            Self::FullAttention => "full_attention",
            Self::RandomSample => "random_sample",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttentionBucket {
    pub batch_size: u64,
    /// Total attended sequence length, including the cached prefix.
    pub attention_size: u64,
    pub kv_cache_size: u64,
}

impl AttentionBucket {
    pub fn query_size(self) -> u64 { self.attention_size - self.kv_cache_size }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServingBucket { Tokenwise(u64), Attention(AttentionBucket), Sampler(u64) }

impl ServingBucket {
    pub fn json(self) -> JsonValue {
        let (kind, fields): (&str, Vec<(&str, u64)>) = match self {
            Self::Tokenwise(size) => ("tokenwise", vec![("input_size", size)]),
            Self::Sampler(size) => ("sampler", vec![("input_size", size)]),
            Self::Attention(bucket) => ("attention", vec![
                ("batch_size", bucket.batch_size), ("attention_size", bucket.attention_size),
                ("kv_cache_size", bucket.kv_cache_size),
            ]),
        };
        JsonValue::Object(BTreeMap::from([(kind.into(), JsonValue::Object(fields.into_iter()
            .map(|(key, value)| (key.into(), JsonValue::Unsigned(value))).collect()))]))
    }
}

/// Cache allocation and sampler storage are serving deployment inputs.
#[derive(Clone, Copy, Debug)]
pub struct ServingStorage {
    pub cache_blocks: u64,
    pub cache_block_size: u64,
    pub logits_rows: u64,
}

/// Optional public parameter ports follow the lowered source operations.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenseParameters {
    pub query_bias: bool,
    pub key_bias: bool,
    pub value_bias: bool,
    pub output_bias: bool,
    pub up_bias: bool,
    pub gate_bias: bool,
    pub down_bias: bool,
    pub query_norm: bool,
    pub key_norm: bool,
    pub attention_sinks: bool,
}

#[derive(Clone, Debug)]
pub struct ServingKernel {
    pub role: ServingRole,
    pub bucket: ServingBucket,
    pub inputs: Vec<PublicTensor>,
    pub outputs: Vec<PublicTensor>,
}

impl ServingKernel {
    pub fn scheduler_variant(&self) -> SchedulerVariant {
        SchedulerVariant { role: self.role.name().into(), bucket: self.bucket.json() }
    }

    pub fn signature(
        &self, input_layouts: &[DistributedShape], output_layouts: &[DistributedShape],
    ) -> EdfSignature {
        EdfSignature {
            inputs: self.inputs.iter().zip(input_layouts).map(|(tensor, layout)|
                (tensor.signature(layout), tensor.access == PortAccess::InOut)).collect(),
            outputs: self.outputs.iter().zip(output_layouts)
                .map(|(tensor, layout)| tensor.signature(layout)).collect(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ServingInvocation {
    pub role: ServingRole,
    pub layer: u64,
    pub next_layer: Option<u64>,
}

/// Reusable kernel roles execute against the scheduler's per-layer parameter ports.
pub fn dense_invocations(dimensions: &ModelDimensions) -> Vec<ServingInvocation> {
    let mut calls = vec![ServingInvocation {
        role: ServingRole::FirstTokenwise, layer: 0, next_layer: None,
    }];
    for layer in 0..dimensions.layers {
        calls.push(ServingInvocation { role: ServingRole::FullAttention, layer, next_layer: None });
        calls.push(ServingInvocation {
            role: if layer + 1 < dimensions.layers { ServingRole::MidTokenwise }
                else { ServingRole::LastTokenwise },
            layer, next_layer: (layer + 1 < dimensions.layers).then_some(layer + 1),
        });
    }
    calls
}

fn port(name: &'static str, shape: &[u64], element_type: ElementType) -> PublicTensor {
    PublicTensor { name, shape: shape.to_vec(), element_type, access: PortAccess::Input }
}

fn bf16(name: &'static str, shape: &[u64]) -> PublicTensor {
    port(name, shape, ElementType::Bfloat16)
}

fn output(name: &'static str, shape: &[u64], element_type: ElementType) -> PublicTensor {
    PublicTensor { access: PortAccess::Output, ..port(name, shape, element_type) }
}

fn cache_ports(dim: &ModelDimensions, storage: ServingStorage, access: PortAccess)
    -> [PublicTensor; 2] {
    let shape = [storage.cache_blocks, storage.cache_block_size, dim.kv_heads, dim.head_width];
    [PublicTensor { access, ..bf16("k_cache", &shape) },
     PublicTensor { access, ..bf16("v_cache", &shape) }]
}

fn projection_ports(inputs: &mut Vec<PublicTensor>, dim: &ModelDimensions,
    parameters: DenseParameters) {
    for (weight, bias, width, has_bias) in [
        ("attn_q_proj_weight", "attn_q_proj_bias", dim.query_width(), parameters.query_bias),
        ("attn_k_proj_weight", "attn_k_proj_bias", dim.kv_width(), parameters.key_bias),
        ("attn_v_proj_weight", "attn_v_proj_bias", dim.kv_width(), parameters.value_bias),
    ] {
        inputs.push(bf16(weight, &[width, dim.hidden]));
        if has_bias { inputs.push(bf16(bias, &[width])); }
    }
    if parameters.query_norm { inputs.push(bf16("q_norm_weight", &[dim.head_width])); }
    if parameters.key_norm { inputs.push(bf16("k_norm_weight", &[dim.head_width])); }
}

fn pre_attention_ports(inputs: &mut Vec<PublicTensor>, dim: &ModelDimensions,
    storage: ServingStorage, parameters: DenseParameters, tokens: u64) {
    projection_ports(inputs, dim, parameters);
    inputs.push(bf16("rope_table", &[dim.positions, dim.head_width / 2, 2, 2]));
    inputs.push(port("position_ids", &[tokens], ElementType::RawInt32));
    inputs.push(port("kv_scatter_index", &[1, tokens], ElementType::RawInt32));
    inputs.extend(cache_ports(dim, storage, PortAccess::InOut));
    inputs.push(bf16("input_norm_weight", &[dim.hidden]));
}

fn post_attention_ports(dim: &ModelDimensions, parameters: DenseParameters,
    tokens: u64) -> Vec<PublicTensor> {
    let mut inputs = vec![bf16("weighted_v", &[tokens, dim.query_width()]),
        bf16("hidden_states", &[tokens, dim.hidden]),
        bf16("attn_o_proj_weight", &[dim.hidden, dim.query_width()])];
    if parameters.output_bias { inputs.push(bf16("attn_o_proj_bias", &[dim.hidden])); }
    inputs.push(bf16("post_attention_norm_weight", &[dim.hidden]));
    for (weight, bias, rows, cols, has_bias) in [
        ("mlp_up_weight", "mlp_up_bias", dim.intermediate, dim.hidden, parameters.up_bias),
        ("mlp_gate_weight", "mlp_gate_bias", dim.intermediate, dim.hidden, parameters.gate_bias),
        ("mlp_down_weight", "mlp_down_bias", dim.hidden, dim.intermediate, parameters.down_bias),
    ] {
        inputs.push(bf16(weight, &[rows, cols]));
        if has_bias { inputs.push(bf16(bias, &[rows])); }
    }
    inputs
}

pub fn first_tokenwise(dim: &ModelDimensions, storage: ServingStorage,
    parameters: DenseParameters, tokens: u64) -> ServingKernel {
    let mut inputs = vec![bf16("embedding_table", &[dim.vocabulary, dim.hidden]),
        port("input_ids", &[tokens], ElementType::RawInt32)];
    pre_attention_ports(&mut inputs, dim, storage, parameters, tokens);
    ServingKernel { role: ServingRole::FirstTokenwise, bucket: ServingBucket::Tokenwise(tokens),
        inputs, outputs: vec![output("query_flat", &[tokens, dim.query_width()], ElementType::Bfloat16),
            output("hidden_states", &[tokens, dim.hidden], ElementType::Bfloat16)] }
}

pub fn mid_tokenwise(dim: &ModelDimensions, storage: ServingStorage,
    parameters: DenseParameters, tokens: u64) -> ServingKernel {
    let mut inputs = post_attention_ports(dim, parameters, tokens);
    pre_attention_ports(&mut inputs, dim, storage, parameters, tokens);
    ServingKernel { role: ServingRole::MidTokenwise, bucket: ServingBucket::Tokenwise(tokens),
        inputs, outputs: vec![output("query_flat", &[tokens, dim.query_width()], ElementType::Bfloat16),
            output("hidden_states_out", &[tokens, dim.hidden], ElementType::Bfloat16)] }
}

pub fn last_tokenwise(dim: &ModelDimensions, parameters: DenseParameters, tokens: u64)
    -> ServingKernel {
    let mut inputs = post_attention_ports(dim, parameters, tokens);
    inputs.push(bf16("final_norm_weight", &[dim.hidden]));
    inputs.push(bf16("lm_head_weight", &[dim.vocabulary, dim.hidden]));
    ServingKernel { role: ServingRole::LastTokenwise, bucket: ServingBucket::Tokenwise(tokens),
        inputs, outputs: vec![output("logits", &[tokens, dim.vocabulary], ElementType::Bfloat16)] }
}

pub fn full_attention(dim: &ModelDimensions, storage: ServingStorage,
    parameters: DenseParameters, bucket: AttentionBucket) -> ServingKernel {
    let queries = bucket.query_size();
    let tokens = bucket.batch_size * queries;
    let mut inputs = vec![bf16("query", &[tokens, dim.query_width()]),
        port("kv_gather_index", &[bucket.batch_size, bucket.attention_size], ElementType::RawInt32)];
    inputs.extend(cache_ports(dim, storage, PortAccess::Input));
    inputs.push(port("attention_mask", &[bucket.batch_size, queries, bucket.attention_size],
        ElementType::Bool));
    if parameters.attention_sinks { inputs.push(bf16("sinks", &[dim.heads])); }
    ServingKernel { role: ServingRole::FullAttention, bucket: ServingBucket::Attention(bucket),
        inputs, outputs: vec![output("output", &[tokens, dim.query_width()], ElementType::Bfloat16)] }
}

pub fn random_sample(dim: &ModelDimensions, storage: ServingStorage, samples: u64)
    -> ServingKernel {
    ServingKernel { role: ServingRole::RandomSample, bucket: ServingBucket::Sampler(samples),
        inputs: vec![bf16("logits", &[storage.logits_rows, dim.vocabulary]),
            port("logit_indices", &[samples], ElementType::RawInt32),
            port("noise", &[samples], ElementType::Float32),
            bf16("penalty", &[samples, dim.vocabulary]),
            port("structured_mask", &[samples, dim.vocabulary], ElementType::Bool),
            port("apply_min_length", &[samples], ElementType::RawInt32),
            port("temperature", &[samples], ElementType::Float32),
            port("top_k", &[samples], ElementType::RawInt32),
            port("top_p", &[samples], ElementType::Float32),
            port("min_p", &[samples], ElementType::Float32)],
        outputs: vec![output("result", &[samples], ElementType::RawInt32),
            output("log_probs", &[samples, dim.vocabulary], ElementType::Float32)] }
}

pub fn dense_schedule(dim: &ModelDimensions, storage: ServingStorage,
    parameters: DenseParameters, tokenwise_sizes: &[u64], attention: &[AttentionBucket],
    sampler_sizes: &[u64]) -> Vec<ServingKernel> {
    let mut kernels = Vec::new();
    for &tokens in tokenwise_sizes {
        kernels.push(first_tokenwise(dim, storage, parameters, tokens));
        kernels.push(mid_tokenwise(dim, storage, parameters, tokens));
        kernels.push(last_tokenwise(dim, parameters, tokens));
    }
    for &bucket in attention { kernels.push(full_attention(dim, storage, parameters, bucket)); }
    for &samples in sampler_sizes { kernels.push(random_sample(dim, storage, samples)); }
    kernels
}
