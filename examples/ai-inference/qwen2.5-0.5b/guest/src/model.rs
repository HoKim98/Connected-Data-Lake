//! Qwen2.5 decoder bound to the published single-file BF16 checkpoint.

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use core::{ptr, sync::atomic::{AtomicPtr, AtomicU8, Ordering}};
use dynmodel::{index::Index, safetensors::Safetensors};
#[cfg(feature = "wide-window")]
use crate::wide::project;
#[cfg(feature = "hybrid-functional")]
use crate::hybrid::project;
use wasm_direct_core::{fs::{File, FileOptions}, math::{attention::{Bfloat16, KeyValue, SplitKvCache}, decoder::Math, elementary::Portable, neural::silu, transformer::rms_norm, weights::{Dtype, Weights}}, path::PathBuf};

use crate::tokenizer::OfficialTokenizer;

#[path = "stage_model.rs"]
mod stages;

const DIRECTORY: &str = "/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct";
const WEIGHTS_FILE: &str = "params-Qwen2.5-0.5B-Instruct-qwen2-24L-W16A16KV16-shard_size=5000000000-468ddb3c2472c3443ecb71e0f86cd692c5ac3b1ba5fed525c8585fa6004f8db1.safetensors/model.safetensors";
const WEIGHTS_BYTES: u64 = 996_486_584;
pub const WIDTH: usize = 896;
const HIDDEN: usize = 4864;
#[cfg(feature = "fused-projections")]
const QKV_ROWS: usize = WIDTH + 2 * K_HEADS * HEAD;
#[cfg(feature = "fused-projections")]
const GATE_UP_ROWS: usize = 2 * HIDDEN;
const Q_HEADS: usize = 14;
const K_HEADS: usize = 2;
const HEAD: usize = 64;
const LAYERS: usize = 24;
const VOCAB: usize = 151_936;
const CONTEXT: usize = 32768;
const EPSILON: f32 = 1e-6;
type TensorIndex = Index<'static, 300, 4>;
type Weight = Weights<'static, Dtype>;
type Cache = SplitKvCache<K_HEADS, HEAD, Bfloat16, Vec<[[Bfloat16; HEAD]; K_HEADS]>>;

fn contracted(weights: &[f32], inputs: &[f32], output: &mut [f32]) -> Option<()> {
    let columns = inputs.len();
    if weights.len() != output.len().checked_mul(columns)? { return None; }
    for (row, result) in output.iter_mut().enumerate() {
        for (column, &value) in inputs.iter().enumerate() {
            *result += weights[row * columns + column] * value;
        }
    }
    Some(())
}

#[cfg(not(any(feature = "wide-window", feature = "hybrid-functional")))]
fn project(weights: &Weight, input: &[f32], bias: Option<&[f32]>,
    output: &mut [f32]) -> Option<()> {
    if weights.len() != output.len().checked_mul(input.len())?
        || bias.is_some_and(|values| values.len() != output.len()) { return None; }
    for (row, result) in output.iter_mut().enumerate() {
        let mut sum = 0.0;
        for (column, &value) in input.iter().enumerate() {
            sum += weights.get(row * input.len() + column)? * value;
        }
        *result = sum + bias.map_or(0.0, |values| values[row]);
    }
    Some(())
}

fn bf16_activation(values: &mut [f32]) -> Option<()> {
    for value in values {
        if !value.is_finite() { return None; }
        let bits = value.to_bits();
        let rounded = bits.wrapping_add(0x7fff + ((bits >> 16) & 1)) & 0xffff_0000;
        let exponent = rounded & 0x7f80_0000;
        if exponent == 0x7f80_0000 { return None; }
        *value = f32::from_bits(if exponent == 0 { rounded & 0x8000_0000 } else { rounded });
    }
    Some(())
}

/// One row of a resident BF16 matrix in the published left-to-right order.
fn bf16_row(bytes: &[u8], input: &[f32], row: usize) -> f32 {
    let columns = input.len();
    let first = row * columns * 2;
    let mut sum = 0.0_f32;
    for (column, activation) in input.iter().enumerate() {
        let at = first + column * 2;
        let weight = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        sum += f32::from_bits(u32::from(weight) << 16) * *activation;
    }
    sum
}

fn project_bf16(
    weight: &Weight,
    input: &[f32],
    bias: Option<&[f32]>,
    output: &mut [f32],
) -> Option<()> {
    let bytes = weight.bf16_bytes()?;
    if bytes.len() != output.len().checked_mul(input.len())?.checked_mul(2)?
        || bias.is_some_and(|values| values.len() != output.len())
    {
        return None;
    }
    for (row, result) in output.iter_mut().enumerate() {
        let mut sum = bf16_row(bytes, input, row);
        #[cfg(feature = "bf16-output")]
        bf16_activation(core::slice::from_mut(&mut sum))?;
        *result = sum + bias.map_or(0.0, |values| values[row]);
    }
    Some(())
}

/// Range-reduced degree-eleven exponential for the nonpositive SiLU branch.
/// The reduced argument lies within half a natural-logarithm of two, so its
/// omitted Taylor tail is below 1e-14 near one, far below one f32 ulp.
#[cfg(feature = "fast-silu")]
fn fast_exp_nonpositive(value: f32) -> f32 {
    const COEFFICIENTS: [f64; 12] = [
        1.0, 1.0, 0.5, 1.0 / 6.0, 1.0 / 24.0, 1.0 / 120.0,
        1.0 / 720.0, 1.0 / 5040.0, 1.0 / 40320.0,
        1.0 / 362880.0, 1.0 / 3628800.0, 1.0 / 39916800.0,
    ];
    if value.is_nan() { return value; }
    if value <= -105.0 { return 0.0; }
    let value = f64::from(value);
    let scaled = value * core::f64::consts::LOG2_E;
    let exponent = (scaled + if scaled < 0.0 { -0.5 } else { 0.5 }) as i32;
    let reduced = value - f64::from(exponent) * core::f64::consts::LN_2;
    let mut polynomial = COEFFICIENTS[11];
    for &coefficient in COEFFICIENTS[..11].iter().rev() {
        polynomial = polynomial * reduced + coefficient;
    }
    let scale = f64::from_bits(((exponent + 1023) as u64) << 52);
    (polynomial * scale) as f32
}

pub struct Layer {
    input_norm: Weight,
    post_norm: Weight,
    query: Weight,
    query_bias: Weight,
    key: Weight,
    key_bias: Weight,
    value: Weight,
    value_bias: Weight,
    output: Weight,
    gate: Weight,
    up: Weight,
    down: Weight,
    rotary: Weight,
    /// Q, K and V weight rows back to back, read from the checkpoint file:
    /// the decoder stages take them as one projection matrix.
    projections: Vec<u8>,
    #[cfg(feature = "cpu-fast")]
    input_norm_decoded: Box<[f32; WIDTH]>,
    #[cfg(feature = "cpu-fast")]
    post_norm_decoded: Box<[f32; WIDTH]>,
    #[cfg(feature = "cpu-fast")]
    query_bias_decoded: Box<[f32; WIDTH]>,
    #[cfg(feature = "cpu-fast")]
    key_bias_decoded: Box<[f32; K_HEADS * HEAD]>,
    #[cfg(feature = "cpu-fast")]
    value_bias_decoded: Box<[f32; K_HEADS * HEAD]>,
    #[cfg(feature = "fused-projections")]
    qkv_weights: Vec<u8>,
    #[cfg(feature = "fused-projections")]
    gate_up_weights: Vec<u8>,
}

pub struct Model {
    pub tokenizer: OfficialTokenizer,
    embedding: Weight,
    head: Weight,
    final_norm: Weight,
    #[cfg(feature = "cpu-fast")]
    final_norm_decoded: Box<[f32; WIDTH]>,
    layers: Vec<Layer>,
}

static MODEL: AtomicPtr<Model> = AtomicPtr::new(ptr::null_mut());
static STATE: AtomicU8 = AtomicU8::new(0);

pub fn held() -> Option<&'static Model> {
    let ptr = MODEL.load(Ordering::Acquire);
    if ptr.is_null() { None } else { Some(unsafe { &*ptr }) }
}

fn matrix<const RANK: usize>(index: &TensorIndex, name: &str, shape: [usize; RANK]) -> Option<Weight> {
    let payload = index.tensor::<RANK>(name)?;
    if payload.dimensions() != &shape { return None; }
    Some(*payload.weights())
}

#[cfg(feature = "fused-projections")]
fn append_bf16_matrix(target: &mut Vec<u8>, weight: &Weight, elements: usize) -> Option<()> {
    let bytes = weight.bf16_bytes()?;
    if bytes.len() != elements.checked_mul(2)? { return None; }
    target.extend_from_slice(bytes);
    Some(())
}

impl Model {
    fn bind(index: &TensorIndex, tokenizer: OfficialTokenizer) -> Result<Self, &'static str> {
        if index.len() != 291 { return Err("QWEN tensor count differed"); }
        if OfficialTokenizer::token_count() != 151_665 { return Err("QWEN vocabulary size differed"); }
        let head = matrix(index, "lm_head.weight", [VOCAB, WIDTH]).ok_or("QWEN lm_head.weight binding rejected")?;
        let embedding = head;
        let final_norm = matrix(index, "model.norm.weight", [WIDTH]).ok_or("QWEN model.norm.weight binding rejected")?;
        #[cfg(feature = "cpu-fast")]
        let mut final_norm_decoded = Box::new([0.0; WIDTH]);
        #[cfg(feature = "cpu-fast")]
        final_norm.decode_into(&mut *final_norm_decoded)
            .ok_or("QWEN cached final norm decode rejected")?;
        let rotary = matrix(index, "model.layers.0.self_attn.rotary_emb.cos_sin_cache", [CONTEXT, HEAD/2, 2, 2])
            .ok_or("QWEN shared rotary cache binding rejected")?;
        let mut layers = Vec::with_capacity(LAYERS);
        for layer in 0..LAYERS {
            let base = format!("model.layers.{layer}");
            let attn = format!("{base}.self_attn");
            let mlp = format!("{base}.mlp");
            let mut bound = Layer {
                input_norm: matrix(index, &format!("{base}.input_layernorm.weight"), [WIDTH]).ok_or("QWEN input norm binding rejected")?,
                post_norm: matrix(index, &format!("{base}.post_attention_layernorm.weight"), [WIDTH]).ok_or("QWEN post-attention norm binding rejected")?,
                query: matrix(index, &format!("{attn}.q_proj.weight"), [WIDTH, WIDTH]).ok_or("QWEN query weight binding rejected")?,
                query_bias: matrix(index, &format!("{attn}.q_proj.bias"), [WIDTH]).ok_or("QWEN query bias binding rejected")?,
                key: matrix(index, &format!("{attn}.k_proj.weight"), [K_HEADS * HEAD, WIDTH]).ok_or("QWEN key weight binding rejected")?,
                key_bias: matrix(index, &format!("{attn}.k_proj.bias"), [K_HEADS * HEAD]).ok_or("QWEN key bias binding rejected")?,
                value: matrix(index, &format!("{attn}.v_proj.weight"), [K_HEADS * HEAD, WIDTH]).ok_or("QWEN value weight binding rejected")?,
                value_bias: matrix(index, &format!("{attn}.v_proj.bias"), [K_HEADS * HEAD]).ok_or("QWEN value bias binding rejected")?,
                output: matrix(index, &format!("{attn}.o_proj.weight"), [WIDTH, WIDTH]).ok_or("QWEN attention output binding rejected")?,
                gate: matrix(index, &format!("{mlp}.gate_proj.weight"), [HIDDEN, WIDTH]).ok_or("QWEN gate weight binding rejected")?,
                up: matrix(index, &format!("{mlp}.up_proj.weight"), [HIDDEN, WIDTH]).ok_or("QWEN up weight binding rejected")?,
                down: matrix(index, &format!("{mlp}.down_proj.weight"), [WIDTH, HIDDEN]).ok_or("QWEN down weight binding rejected")?,
                rotary,
                projections: Vec::new(),
                #[cfg(feature = "cpu-fast")]
                input_norm_decoded: Box::new([0.0; WIDTH]),
                #[cfg(feature = "cpu-fast")]
                post_norm_decoded: Box::new([0.0; WIDTH]),
                #[cfg(feature = "cpu-fast")]
                query_bias_decoded: Box::new([0.0; WIDTH]),
                #[cfg(feature = "cpu-fast")]
                key_bias_decoded: Box::new([0.0; K_HEADS * HEAD]),
                #[cfg(feature = "cpu-fast")]
                value_bias_decoded: Box::new([0.0; K_HEADS * HEAD]),
                #[cfg(feature = "fused-projections")]
                qkv_weights: Vec::new(),
                #[cfg(feature = "fused-projections")]
                gate_up_weights: Vec::new(),
            };
            #[cfg(feature = "cpu-fast")]
            {
                bound.input_norm.decode_into(&mut *bound.input_norm_decoded)
                    .ok_or("QWEN cached input norm decode rejected")?;
                bound.post_norm.decode_into(&mut *bound.post_norm_decoded)
                    .ok_or("QWEN cached post norm decode rejected")?;
                bound.query_bias.decode_into(&mut *bound.query_bias_decoded)
                    .ok_or("QWEN cached query bias decode rejected")?;
                bound.key_bias.decode_into(&mut *bound.key_bias_decoded)
                    .ok_or("QWEN cached key bias decode rejected")?;
                bound.value_bias.decode_into(&mut *bound.value_bias_decoded)
                    .ok_or("QWEN cached value bias decode rejected")?;
            }
            #[cfg(feature = "fused-projections")]
            {
                bound.qkv_weights = Vec::with_capacity(QKV_ROWS * WIDTH * 2);
                append_bf16_matrix(&mut bound.qkv_weights, &bound.query, WIDTH * WIDTH)
                    .ok_or("QWEN fused query bytes rejected")?;
                append_bf16_matrix(&mut bound.qkv_weights, &bound.key, K_HEADS * HEAD * WIDTH)
                    .ok_or("QWEN fused key bytes rejected")?;
                append_bf16_matrix(&mut bound.qkv_weights, &bound.value, K_HEADS * HEAD * WIDTH)
                    .ok_or("QWEN fused value bytes rejected")?;
                bound.gate_up_weights = Vec::with_capacity(GATE_UP_ROWS * WIDTH * 2);
                append_bf16_matrix(&mut bound.gate_up_weights, &bound.gate, HIDDEN * WIDTH)
                    .ok_or("QWEN fused gate bytes rejected")?;
                append_bf16_matrix(&mut bound.gate_up_weights, &bound.up, HIDDEN * WIDTH)
                    .ok_or("QWEN fused up bytes rejected")?;
            }
            layers.push(bound);
        }
        Ok(Self { tokenizer, embedding, head, final_norm,
            #[cfg(feature = "cpu-fast")]
            final_norm_decoded,
            layers })
    }
}

#[cfg(feature = "diagnostic")]
pub fn diagnostic(model: &Model, token: usize) -> Option<alloc::string::String> {
    if token >= VOCAB { return None; }
    let source = model.embedding.bf16_bytes()?;
    let start = token.checked_mul(WIDTH)?.checked_mul(2)?;
    let raw = source.get(start..start + WIDTH * 2)?;
    let mut raw_count = 0;
    let mut raw_first = [0_u16; 4];
    for index in 0..WIDTH {
        let value = u16::from_le_bytes([raw[index * 2], raw[index * 2 + 1]]);
        if value & 0x7fff != 0 { raw_count += 1; }
        if index < 4 { raw_first[index] = value; }
    }
    let mut hidden = [0.0_f32; WIDTH];
    model.embedding.decode_range(token * WIDTH, &mut hidden)?;
    let layer = model.layers.first()?;
    let norm_bytes = layer.input_norm.bf16_bytes()?;
    let mut norm_raw_count = 0;
    let mut norm_raw_first = [0_u16; 4];
    for index in 0..WIDTH {
        let bits = u16::from_le_bytes([norm_bytes[index * 2], norm_bytes[index * 2 + 1]]);
        if bits & 0x7fff != 0 { norm_raw_count += 1; }
        if index < 4 { norm_raw_first[index] = bits; }
    }
    let mut norm = [0.0_f32; WIDTH];
    layer.input_norm.decode_into(&mut norm)?;
    let mut normalized = [0.0_f32; WIDTH];
    let mut math = Portable;
    rms_norm(&hidden, Some(&norm), &mut normalized, EPSILON, |value| math.sqrt(value))?;
    let rms_first = core::array::from_fn::<_, 4, _>(|index| normalized[index].to_bits());
    let rms_count = normalized.iter().filter(|value| **value != 0.0).count();
    bf16_activation(&mut normalized)?;
    let rounded_first = core::array::from_fn::<_, 4, _>(|index| normalized[index].to_bits());
    let rounded_count = normalized.iter().filter(|value| **value != 0.0).count();
    let input = crate::wide::input_bf16(&normalized)?;
    Some(format!(
        "{{\"token\":{token},\"raw_nonzero\":{raw_count},\"raw_first\":{raw_first:?},\"embedding_nonzero\":{},\"embedding_first\":{:?},\"norm_raw_nonzero\":{norm_raw_count},\"norm_raw_first\":{norm_raw_first:?},\"norm_nonzero\":{},\"norm_first\":{:?},\"rms_nonzero\":{rms_count},\"rms_first\":{rms_first:?},\"rounded_nonzero\":{rounded_count},\"rounded_first\":{rounded_first:?},\"input_nonzero\":{},\"input_first\":{:?}}}",
        hidden.iter().filter(|value| **value != 0.0).count(),
        core::array::from_fn::<_, 4, _>(|index| hidden[index].to_bits()),
        norm.iter().filter(|value| **value != 0.0).count(),
        core::array::from_fn::<_, 4, _>(|index| norm[index].to_bits()),
        input.iter().filter(|value| **value & 0x7fff != 0).count(),
        &input[..4],
    ))
}

#[cfg(feature = "diagnostic")]
fn trace_stage(trace: &mut String, name: &str, values: &[f32]) {
    if !trace.ends_with('[') { trace.push(','); }
    let first = core::array::from_fn::<_, 16, _>(|index| values.get(index).copied().unwrap_or(0.0).to_bits());
    trace.push_str(&format!(
        "{{\"stage\":\"{name}\",\"nonzero\":{},\"nonfinite\":{},\"first16_bits\":{first:?}}}",
        values.iter().filter(|value| **value != 0.0).count(),
        values.iter().filter(|value| !value.is_finite()).count(),
    ));
}

#[cfg(feature = "diagnostic")]
pub fn trace_layers(model: &Model, token: usize, limit: usize) -> Option<String> {
    if token >= OfficialTokenizer::token_count() || limit == 0 || limit > LAYERS { return None; }
    let mut decode = Decode::new(1)?;
    let mut hidden = [0.0; WIDTH];
    model.embedding.decode_range(token * WIDTH, &mut hidden)?;
    let mut trace = format!("{{\"token\":{token},\"layers\":{limit},\"stages\":[");
    trace_stage(&mut trace, "embedding", &hidden);
    for layer_index in 0..limit {
        let layer = model.layers.get(layer_index)?;
        let cache = decode.caches.get_mut(layer_index)?;
        if layer_index == 0 {
            layer.forward(&mut hidden, cache, layer_index, Some(&mut trace))?;
        } else {
            layer.forward(&mut hidden, cache, layer_index, None)?;
        }
        trace_stage(&mut trace, &format!("layer{layer_index}.hidden"), &hidden);
    }
    trace.push(']');
    if limit == LAYERS {
        #[cfg(feature = "cpu-fast")]
        let final_norm = model.final_norm_decoded.as_ref();
        #[cfg(not(feature = "cpu-fast"))]
        let mut final_norm_storage = [0.0; WIDTH];
        #[cfg(not(feature = "cpu-fast"))]
        model.final_norm.decode_into(&mut final_norm_storage)?;
        #[cfg(not(feature = "cpu-fast"))]
        let final_norm = &final_norm_storage;
        let mut normalized = [0.0; WIDTH];
        let mut math = Portable;
        rms_norm(&hidden, Some(final_norm), &mut normalized, EPSILON, |x| math.sqrt(x))?;
        bf16_activation(&mut normalized)?;
        let mut logits = vec![0.0; VOCAB];
        project(&model.head, &normalized, None, &mut logits)?;
        let mut best = f32::NEG_INFINITY;
        let mut best_index = 0;
        for index in 0..OfficialTokenizer::token_count() {
            let value = unsafe { core::ptr::read_volatile(logits.as_ptr().add(index)) };
            if !value.is_finite() { return None; }
            if value > best { best = value; best_index = index; }
        }
        trace.push_str(&format!(",\"next_token\":{best_index}"));
    }
    trace.push('}');
    Some(trace)
}

async fn load() -> Result<(), &'static str> {
    let directory = PathBuf::try_from(DIRECTORY).map_err(|_| "QWEN checkpoint directory path rejected")?;
    let tokenizer = OfficialTokenizer::load(&directory).await.map_err(|error| error.message())?;
    let path = directory.join(WEIGHTS_FILE);
    let file = File::open(&path, FileOptions::default().read_only()).await.map_err(|_| "QWEN model.safetensors open failed")?;
    let result = async {
        if file.metadata.size != WEIGHTS_BYTES { return Err("QWEN model.safetensors size differed"); }
        let bytes = file.read().await.map_err(|_| "QWEN model.safetensors read failed")?;
        if bytes.len() as u64 != WEIGHTS_BYTES { return Err("QWEN model.safetensors read length differed"); }
        let retained: &'static [u8] = Box::leak(bytes.into_boxed_slice());
        let framed = Safetensors::new(retained).ok_or("QWEN safetensors framing rejected")?;
        let index = framed.index::<300, 4>().ok_or("QWEN tensor index rejected")?;
        let mut model = Model::bind(&index, tokenizer)?;
        for layer in &mut model.layers {
            layer.projections = join_projections(&file, retained, layer).await?;
        }
        MODEL.store(Box::into_raw(Box::new(model)), Ordering::Release);
        Ok(())
    }.await;
    file.close().await.map_err(|_| "QWEN model.safetensors close failed")?;
    result
}

/// The layer's Q, K and V weights read from the checkpoint file into one
/// allocation, in that order; `retained` holds the whole file.
async fn join_projections(file: &File, retained: &[u8], layer: &Layer) -> Result<Vec<u8>, &'static str> {
    let parts = [&layer.query, &layer.key, &layer.value];
    let mut total = 0;
    for part in parts { total += part.bf16_bytes().ok_or("QWEN projection bytes rejected")?.len(); }
    let mut joined = Vec::<u8>::with_capacity(total);
    for part in parts {
        let bytes = part.bf16_bytes().ok_or("QWEN projection bytes rejected")?;
        let offset = bytes.as_ptr() as usize - retained.as_ptr() as usize;
        let end = joined.len() + bytes.len();
        while joined.len() < end {
            let left = end - joined.len();
            let at = offset + (bytes.len() - left);
            let read = file.read_buf(&mut joined, at as i64, left as u64).await
                .map_err(|_| "QWEN projection read failed")?;
            if read == 0 { return Err("QWEN projection read ended early"); }
        }
    }
    Ok(joined)
}

pub async fn ensure_loaded() -> Result<&'static Model, &'static str> {
    if STATE.load(Ordering::Acquire) == 2 { return held().ok_or("QWEN checkpoint publication missing"); }
    STATE.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).map_err(|_| "QWEN checkpoint loader occupied")?;
    let outcome = load().await;
    STATE.store(if outcome.is_ok() { 2 } else { 3 }, Ordering::Release);
    outcome?;
    held().ok_or("QWEN checkpoint publication missing")
}

pub struct Decode {
    caches: Vec<Cache>,
    scratch: Box<TokenScratch>,
    logits: Vec<f32>,
    stages: stages::StageState,
}

struct TokenScratch {
    hidden: [f32; WIDTH],
    normalized: [f32; WIDTH],
    norm_weight: [f32; WIDTH],
    query_bias: [f32; WIDTH],
    key_bias: [f32; K_HEADS * HEAD],
    value_bias: [f32; K_HEADS * HEAD],
    query_output: [f32; WIDTH],
    key_output: [f32; K_HEADS * HEAD],
    value_output: [f32; K_HEADS * HEAD],
    query: [[f32; HEAD]; Q_HEADS],
    token: KeyValue<K_HEADS, HEAD>,
    attended: [[f32; HEAD]; Q_HEADS],
    projected: [f32; WIDTH],
    gate: [f32; HIDDEN],
    up: [f32; HIDDEN],
}

impl TokenScratch {
    fn new() -> Self {
        Self {
            hidden: [0.0; WIDTH],
            normalized: [0.0; WIDTH],
            norm_weight: [0.0; WIDTH],
            query_bias: [0.0; WIDTH],
            key_bias: [0.0; K_HEADS * HEAD],
            value_bias: [0.0; K_HEADS * HEAD],
            query_output: [0.0; WIDTH],
            key_output: [0.0; K_HEADS * HEAD],
            value_output: [0.0; K_HEADS * HEAD],
            query: [[0.0; HEAD]; Q_HEADS],
            token: KeyValue {
                key: [[0.0; HEAD]; K_HEADS],
                value: [[0.0; HEAD]; K_HEADS],
            },
            attended: [[0.0; HEAD]; Q_HEADS],
            projected: [0.0; WIDTH],
            gate: [0.0; HIDDEN],
            up: [0.0; HIDDEN],
        }
    }
}

impl Decode {
    pub fn new(capacity: usize) -> Option<Self> {
        if capacity == 0 || capacity > CONTEXT { return None; }
        let empty = [[Bfloat16::default(); HEAD]; K_HEADS];
        let caches = (0..LAYERS)
            .map(|_| Cache::new(vec![empty; capacity], vec![empty; capacity]))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            caches,
            scratch: Box::new(TokenScratch::new()),
            logits: vec![0.0; VOCAB],
            stages: stages::StageState::new(capacity)?,
        })
    }

    #[cfg(feature = "repeat-prefix-cache")]
    pub fn copy_prefix(&self, capacity: usize) -> Option<Self> {
        let mut copied = Self::new(capacity)?;
        copied.stages = self.stages.copy_prefix(capacity)?;
        for (destination, source) in copied.caches.iter_mut().zip(&self.caches) {
            if source.len() > capacity { return None; }
            for (keys, values) in source.keys().iter().zip(source.values()) {
                destination.push(keys, values)?;
            }
        }
        Some(copied)
    }

    /// Runs the same portable model through independently callable tensor
    /// stages. The compiler can place each call using its source effects.
    fn forward_logits(&mut self, model: &Model, token: usize) -> Option<()> {
        self.stages.forward_logits(model, token)
    }

    #[inline(never)]
    fn first_tokenwise(&mut self, model: &Model, token: usize) -> Option<()> {
        if token >= OfficialTokenizer::token_count() { return None; }
        model.embedding.decode_range(token * WIDTH, &mut self.scratch.hidden)?;
        let layer = model.layers.first()?;
        let cache = self.caches.first_mut()?;
        layer.prepare_attention(&mut self.scratch, cache)
    }

    #[inline(never)]
    fn attention_stage(&mut self, layer_index: usize) -> Option<()> {
        let cache = self.caches.get_mut(layer_index)?;
        let scratch = &mut *self.scratch;
        let mut math = Portable;
        cache.attend_into(
            &scratch.query, 0.125, &mut scratch.attended, |x| math.exp(x),
        )
    }

    #[inline(never)]
    fn middle_tokenwise(&mut self, model: &Model, layer_index: usize) -> Option<()> {
        let next_index = layer_index.checked_add(1)?;
        model.layers.get(layer_index)?.finish_attention(&mut self.scratch)?;
        let cache = self.caches.get_mut(next_index)?;
        model.layers.get(next_index)?.prepare_attention(&mut self.scratch, cache)
    }

    #[inline(never)]
    fn last_tokenwise(&mut self, model: &Model, layer_index: usize) -> Option<()> {
        model.layers.get(layer_index)?.finish_attention(&mut self.scratch)?;
        let scratch = &mut *self.scratch;
        model.final_norm.decode_into(&mut scratch.norm_weight)?;
        let mut math = Portable;
        rms_norm(
            &scratch.hidden, Some(&scratch.norm_weight), &mut scratch.normalized,
            EPSILON, |x| math.sqrt(x),
        )?;
        bf16_activation(&mut scratch.normalized)?;
        let head = model.head.bf16_bytes()?;
        if head.len() != VOCAB.checked_mul(WIDTH)?.checked_mul(2)? { return None; }
        for index in 0..OfficialTokenizer::token_count() {
            let mut value = bf16_row(head, &scratch.normalized, index);
            #[cfg(feature = "bf16-output")]
            bf16_activation(core::slice::from_mut(&mut value))?;
            self.logits[index] = value;
        }
        Some(())
    }

    /// Portable token selection runs after the model function returns.
    pub fn select_token(&self) -> Option<usize> {
        self.stages.select_token()
    }

    pub fn sample(&mut self, selected: usize, count: usize)
        -> Option<wasm_direct_service_ai_inference_protocol::sampling::Sample> {
        self.stages.sample(selected, count)
    }

    /// Starts the decode step of `token`; the logits of the previous step
    /// stay readable through `rank_sample` until `finish`.
    pub fn begin(&mut self, model: &Model, token: usize) -> Option<()> {
        self.stages.begin(model, token)
    }

    /// Takes the logits of the step `begin` started and selects its token.
    pub fn finish(&mut self) -> Option<usize> {
        self.stages.collect()?;
        self.select_token()
    }

    /// The report passes of `sample` over the held logits.
    pub fn rank_sample(&mut self, selected: usize, count: usize) -> Option<()> {
        self.stages.rank_sample(selected, count)
    }

    /// The report the latest `rank_sample` holds.
    pub fn take_sample(&mut self) -> Option<wasm_direct_service_ai_inference_protocol::sampling::Sample> {
        self.stages.take_sample()
    }

    pub fn step(&mut self, model: &Model, token: usize, emit: bool) -> Option<Option<usize>> {
        if emit {
            self.forward_logits(model, token)?;
            return self.select_token().map(Some);
        }
        self.forward_logits(model, token)?;
        Some(None)
    }

    /// Advances a prompt by layer, keeping each bounded token window ready
    /// for a matrix batch while retaining the causal KV order within a layer.
    pub fn prefill(&mut self, model: &Model, tokens: &[usize]) -> Option<()> {
        self.stages.prefill(model, tokens)
    }
}

/// Hardware-neutral model function over a loaded checkpoint and mutable KV state.
#[inline(never)]
pub fn forward_logits(model: &Model, state: &mut Decode, token: usize) -> Option<()> {
    state.forward_logits(model, token)
}

/// One portable decode step updates KV/logits and selects a token.
#[inline(never)]
pub fn decode_step(model: &Model, state: &mut Decode, token: usize) -> Option<usize> {
    forward_logits(model, state, token)?;
    state.select_token()
}

impl Layer {
    /// Prepare a layer's query and newly appended KV state.
    #[inline(never)]
    fn prepare_attention(&self, scratch: &mut TokenScratch, cache: &mut Cache) -> Option<()> {
        let mut math = Portable;
        self.input_norm.decode_into(&mut scratch.norm_weight)?;
        rms_norm(
            &scratch.hidden, Some(&scratch.norm_weight), &mut scratch.normalized,
            EPSILON, |x| math.sqrt(x),
        )?;
        bf16_activation(&mut scratch.normalized)?;

        self.query_bias.decode_into(&mut scratch.query_bias)?;
        self.key_bias.decode_into(&mut scratch.key_bias)?;
        self.value_bias.decode_into(&mut scratch.value_bias)?;
        project_bf16(
            &self.query, &scratch.normalized, Some(&scratch.query_bias),
            &mut scratch.query_output,
        )?;
        project_bf16(
            &self.key, &scratch.normalized, Some(&scratch.key_bias),
            &mut scratch.key_output,
        )?;
        project_bf16(
            &self.value, &scratch.normalized, Some(&scratch.value_bias),
            &mut scratch.value_output,
        )?;
        for head in 0..Q_HEADS {
            for column in 0..HEAD {
                scratch.query[head][column] = scratch.query_output[head * HEAD + column];
            }
        }
        for head in 0..K_HEADS {
            for column in 0..HEAD {
                scratch.token.key[head][column] = scratch.key_output[head * HEAD + column];
                scratch.token.value[head][column] = scratch.value_output[head * HEAD + column];
            }
        }
        let position = cache.len();
        self.rotate(&mut scratch.query, position)?;
        self.rotate(&mut scratch.token.key, position)?;
        cache.push_from_f32(&scratch.token)?;
        Some(())
    }

    /// Complete one layer after its attention result is available.
    #[inline(never)]
    fn finish_attention(&self, scratch: &mut TokenScratch) -> Option<()> {
        let mut math = Portable;
        bf16_activation(scratch.attended.as_flattened_mut())?;
        project_bf16(
            &self.output, scratch.attended.as_flattened(), None,
            &mut scratch.projected,
        )?;
        for (slot, value) in scratch.hidden.iter_mut().zip(&scratch.projected) {
            *slot += *value;
        }

        self.post_norm.decode_into(&mut scratch.norm_weight)?;
        rms_norm(
            &scratch.hidden, Some(&scratch.norm_weight), &mut scratch.normalized,
            EPSILON, |x| math.sqrt(x),
        )?;
        bf16_activation(&mut scratch.normalized)?;
        project_bf16(&self.gate, &scratch.normalized, None, &mut scratch.gate)?;
        project_bf16(&self.up, &scratch.normalized, None, &mut scratch.up)?;
        #[cfg(feature = "fast-silu")]
        for (gate, up) in scratch.gate.iter_mut().zip(&scratch.up) {
            *gate = silu(*gate, fast_exp_nonpositive) * *up;
        }
        #[cfg(not(feature = "fast-silu"))]
        for (gate, up) in scratch.gate.iter_mut().zip(&scratch.up) {
            *gate = silu(*gate, |x| math.exp(x)) * *up;
        }
        bf16_activation(&mut scratch.gate)?;
        project_bf16(&self.down, &scratch.gate, None, &mut scratch.projected)?;
        for (slot, value) in scratch.hidden.iter_mut().zip(&scratch.projected) {
            *slot += *value;
        }
        scratch.hidden.iter().all(|value| value.is_finite()).then_some(())
    }

    #[cfg(all(feature = "fused-projections", feature = "bf16-output", not(feature = "fused-gate-only")))]
    fn batch_forward(&self, hidden: &mut [[f32; WIDTH]], cache: &mut Cache) -> Option<()> {
        let tokens = hidden.len();
        if tokens == 0 || tokens > 32 { return None; }
        let qkv = self.batch_qkv(hidden)?;
        let mut attended = Vec::with_capacity(tokens);
        for (index, _) in hidden.iter().enumerate() {
            attended.push(self.batch_attention(
                cache,
                &qkv[index * QKV_ROWS..(index + 1) * QKV_ROWS],
            )?);
        }
        let mut attention_input = Vec::with_capacity(tokens * WIDTH);
        for state in &attended {
            attention_input.extend(crate::wide::input_bf16(state)?);
        }
        let mut attention_output = vec![0.0; tokens * WIDTH];
        crate::wide::project_batch_bytes(
            self.output.bf16_bytes()?, &attention_input, &mut attention_output,
            tokens, WIDTH, WIDTH,
        )?;
        for (state, projected) in hidden.iter_mut().zip(attention_output.chunks_exact(WIDTH)) {
            for (slot, value) in state.iter_mut().zip(projected) { *slot += *value; }
        }

        let mut post_input = Vec::with_capacity(tokens * WIDTH);
        let mut math = Portable;
        #[cfg(feature = "cpu-fast")]
        let post_norm = self.post_norm_decoded.as_ref();
        #[cfg(not(feature = "cpu-fast"))]
        let mut post_norm_storage = [0.0; WIDTH];
        #[cfg(not(feature = "cpu-fast"))]
        self.post_norm.decode_into(&mut post_norm_storage)?;
        #[cfg(not(feature = "cpu-fast"))]
        let post_norm = &post_norm_storage;
        for state in hidden.iter() {
            let mut normalized = [0.0; WIDTH];
            rms_norm(state, Some(post_norm), &mut normalized, EPSILON, |x| math.sqrt(x))?;
            bf16_activation(&mut normalized)?;
            post_input.extend(crate::wide::input_bf16(&normalized)?);
        }
        let mut gate_up = vec![0.0; tokens * GATE_UP_ROWS];
        crate::wide::project_batch_bytes(
            &self.gate_up_weights, &post_input, &mut gate_up,
            tokens, GATE_UP_ROWS, WIDTH,
        )?;
        let mut down_input = Vec::with_capacity(tokens * HIDDEN);
        for projected in gate_up.chunks_exact_mut(GATE_UP_ROWS) {
            let (gate, up) = projected.split_at_mut(HIDDEN);
            #[cfg(feature = "fast-silu")]
            for (gate, up) in gate.iter_mut().zip(up.iter()) {
                *gate = silu(*gate, fast_exp_nonpositive) * *up;
            }
            #[cfg(not(feature = "fast-silu"))]
            for (gate, up) in gate.iter_mut().zip(up.iter()) {
                *gate = silu(*gate, |x| math.exp(x)) * *up;
            }
            bf16_activation(gate)?;
            down_input.extend(crate::wide::input_bf16(gate)?);
        }
        let mut down_output = vec![0.0; tokens * WIDTH];
        crate::wide::project_batch_bytes(
            self.down.bf16_bytes()?, &down_input, &mut down_output,
            tokens, WIDTH, HIDDEN,
        )?;
        for (state, projected) in hidden.iter_mut().zip(down_output.chunks_exact(WIDTH)) {
            for (slot, value) in state.iter_mut().zip(projected) { *slot += *value; }
            if !state.iter().all(|value| value.is_finite()) { return None; }
        }
        Some(())
    }

    #[cfg(all(feature = "fused-projections", feature = "bf16-output", not(feature = "fused-gate-only")))]
    fn batch_attention(&self, cache: &mut Cache, qkv: &[f32]) -> Option<[f32; WIDTH]> {
        if qkv.len() != QKV_ROWS { return None; }
        let mut query = [[0.0; HEAD]; Q_HEADS];
        let mut token = KeyValue {
            key: [[0.0; HEAD]; K_HEADS], value: [[0.0; HEAD]; K_HEADS],
        };
        #[cfg(feature = "cpu-fast")]
        let (query_bias, key_bias, value_bias) = (
            self.query_bias_decoded.as_ref(),
            self.key_bias_decoded.as_ref(),
            self.value_bias_decoded.as_ref(),
        );
        #[cfg(not(feature = "cpu-fast"))]
        let (mut query_bias_storage, mut key_bias_storage, mut value_bias_storage) =
            ([0.0; WIDTH], [0.0; K_HEADS * HEAD], [0.0; K_HEADS * HEAD]);
        #[cfg(not(feature = "cpu-fast"))]
        {
            self.query_bias.decode_into(&mut query_bias_storage)?;
            self.key_bias.decode_into(&mut key_bias_storage)?;
            self.value_bias.decode_into(&mut value_bias_storage)?;
        }
        #[cfg(not(feature = "cpu-fast"))]
        let (query_bias, key_bias, value_bias) =
            (&query_bias_storage, &key_bias_storage, &value_bias_storage);
        for head in 0..Q_HEADS {
            for column in 0..HEAD {
                let index = head * HEAD + column;
                query[head][column] = qkv[index] + query_bias[index];
            }
        }
        for head in 0..K_HEADS {
            for column in 0..HEAD {
                let index = head * HEAD + column;
                token.key[head][column] = qkv[WIDTH + index] + key_bias[index];
                token.value[head][column] = qkv[WIDTH + K_HEADS * HEAD + index] + value_bias[index];
            }
        }
        let position = cache.len();
        self.rotate(&mut query, position)?;
        self.rotate(&mut token.key, position)?;
        cache.push_from_f32(&token)?;
        let mut attended = [[0.0; HEAD]; Q_HEADS];
        let mut math = Portable;
        cache.attend_into(&query, 0.125, &mut attended, |x| math.exp(x))?;
        bf16_activation(attended.as_flattened_mut())?;
        let mut result = [0.0; WIDTH];
        result.copy_from_slice(attended.as_flattened());
        Some(result)
    }

    #[cfg(all(feature = "fused-projections", feature = "bf16-output", not(feature = "fused-gate-only")))]
    fn batch_qkv(&self, hidden: &[[f32; WIDTH]]) -> Option<Vec<f32>> {
        if hidden.is_empty() || hidden.len() > 32 { return None; }
        let mut input = Vec::with_capacity(hidden.len() * WIDTH);
        let mut math = Portable;
        #[cfg(feature = "cpu-fast")]
        let input_norm = self.input_norm_decoded.as_ref();
        #[cfg(not(feature = "cpu-fast"))]
        let mut input_norm_storage = [0.0; WIDTH];
        #[cfg(not(feature = "cpu-fast"))]
        self.input_norm.decode_into(&mut input_norm_storage)?;
        #[cfg(not(feature = "cpu-fast"))]
        let input_norm = &input_norm_storage;
        for state in hidden {
            let mut normalized = [0.0; WIDTH];
            rms_norm(state, Some(input_norm), &mut normalized, EPSILON, |x| math.sqrt(x))?;
            bf16_activation(&mut normalized)?;
            input.extend(crate::wide::input_bf16(&normalized)?);
        }
        let mut output = vec![0.0; hidden.len() * QKV_ROWS];
        crate::wide::project_batch_bytes(
            &self.qkv_weights, &input, &mut output,
            hidden.len(), QKV_ROWS, WIDTH,
        )?;
        Some(output)
    }

    fn forward(&self, hidden: &mut [f32; WIDTH], cache: &mut Cache, _layer_index: usize, mut trace: Option<&mut String>) -> Option<()> {
        self.forward_with_qkv(hidden, cache, _layer_index, None, trace)
    }

    fn forward_with_qkv(
        &self,
        hidden: &mut [f32; WIDTH],
        cache: &mut Cache,
        _layer_index: usize,
        precomputed_qkv: Option<&[f32]>,
        mut trace: Option<&mut String>,
    ) -> Option<()> {
        let mut math = Portable;
        let mut normalized = [0.0; WIDTH];
        #[cfg(feature = "cpu-fast")]
        let input_norm = self.input_norm_decoded.as_ref();
        #[cfg(not(feature = "cpu-fast"))]
        let mut input_norm_storage = [0.0; WIDTH];
        #[cfg(not(feature = "cpu-fast"))]
        self.input_norm.decode_into(&mut input_norm_storage)?;
        #[cfg(not(feature = "cpu-fast"))]
        let input_norm = &input_norm_storage;
        rms_norm(hidden, Some(input_norm), &mut normalized, EPSILON, |x| math.sqrt(x))?;
        bf16_activation(&mut normalized)?;
        #[cfg(feature = "diagnostic")]
        if let Some(out) = trace.as_mut() { trace_stage(out, &format!("layer{_layer_index}.input"), &normalized); }
        let mut query = [[0.0; HEAD]; Q_HEADS];
        let mut token = KeyValue { key: [[0.0; HEAD]; K_HEADS], value: [[0.0; HEAD]; K_HEADS] };
        let mut query_output = vec![0.0; WIDTH];
        let mut key_output = vec![0.0; K_HEADS * HEAD];
        let mut value_output = vec![0.0; K_HEADS * HEAD];
        #[cfg(feature = "cpu-fast")]
        let (query_bias, key_bias, value_bias) = (
            self.query_bias_decoded.as_ref(),
            self.key_bias_decoded.as_ref(),
            self.value_bias_decoded.as_ref(),
        );
        #[cfg(not(feature = "cpu-fast"))]
        let (mut query_bias_storage, mut key_bias_storage, mut value_bias_storage) =
            ([0.0; WIDTH], [0.0; K_HEADS * HEAD], [0.0; K_HEADS * HEAD]);
        #[cfg(not(feature = "cpu-fast"))]
        {
            self.query_bias.decode_into(&mut query_bias_storage)?;
            self.key_bias.decode_into(&mut key_bias_storage)?;
            self.value_bias.decode_into(&mut value_bias_storage)?;
        }
        #[cfg(not(feature = "cpu-fast"))]
        let (query_bias, key_bias, value_bias) =
            (&query_bias_storage, &key_bias_storage, &value_bias_storage);
        #[cfg(all(feature = "fused-projections", not(feature = "fused-gate-only")))]
        {
            let mut qkv_output = vec![0.0; QKV_ROWS];
            if let Some(precomputed) = precomputed_qkv {
                if precomputed.len() != QKV_ROWS { return None; }
                qkv_output.copy_from_slice(precomputed);
            } else {
                crate::wide::project_bytes(&self.qkv_weights, &normalized, &mut qkv_output)?;
            }
            query_output.copy_from_slice(&qkv_output[..WIDTH]);
            key_output.copy_from_slice(&qkv_output[WIDTH..WIDTH + K_HEADS * HEAD]);
            value_output.copy_from_slice(&qkv_output[WIDTH + K_HEADS * HEAD..]);
            for (value, bias) in query_output.iter_mut().zip(query_bias.iter()) { *value += *bias; }
            for (value, bias) in key_output.iter_mut().zip(key_bias.iter()) { *value += *bias; }
            for (value, bias) in value_output.iter_mut().zip(value_bias.iter()) { *value += *bias; }
        }
        #[cfg(any(not(feature = "fused-projections"), feature = "fused-gate-only"))]
        let _ = precomputed_qkv;
        #[cfg(all(feature = "hybrid-functional", any(not(feature = "fused-projections"), feature = "fused-gate-only")))]
        if _layer_index == 0 {
            crate::wide::project(&self.query, &normalized, Some(query_bias), &mut query_output)?;
        } else {
            project(&self.query, &normalized, Some(query_bias), &mut query_output)?;
        }
        #[cfg(all(not(feature = "hybrid-functional"), any(not(feature = "fused-projections"), feature = "fused-gate-only")))]
        project(&self.query, &normalized, Some(query_bias), &mut query_output)?;
        #[cfg(any(not(feature = "fused-projections"), feature = "fused-gate-only"))]
        project(&self.key, &normalized, Some(key_bias), &mut key_output)?;
        #[cfg(any(not(feature = "fused-projections"), feature = "fused-gate-only"))]
        project(&self.value, &normalized, Some(value_bias), &mut value_output)?;
        for head in 0..Q_HEADS {
            for column in 0..HEAD { query[head][column] = query_output[head * HEAD + column]; }
        }
        for head in 0..K_HEADS {
            for column in 0..HEAD {
                token.key[head][column] = key_output[head * HEAD + column];
                token.value[head][column] = value_output[head * HEAD + column];
            }
        }
        #[cfg(feature = "diagnostic")]
        if let Some(out) = trace.as_mut() {
            trace_stage(out, &format!("layer{_layer_index}.query"), query.as_flattened());
            trace_stage(out, &format!("layer{_layer_index}.key"), token.key.as_flattened());
            trace_stage(out, &format!("layer{_layer_index}.value"), token.value.as_flattened());
        }
        let position = cache.len();
        self.rotate(&mut query, position)?;
        self.rotate(&mut token.key, position)?;
        cache.push_from_f32(&token)?;
        let mut attended = [[0.0; HEAD]; Q_HEADS];
        cache.attend_into(&query, 0.125, &mut attended, |x| math.exp(x))?;
        bf16_activation(attended.as_flattened_mut())?;
        #[cfg(feature = "diagnostic")]
        if let Some(out) = trace.as_mut() { trace_stage(out, &format!("layer{_layer_index}.attended"), attended.as_flattened()); }
        let mut projected = vec![0.0; WIDTH];
        project(&self.output, attended.as_flattened(), None, &mut projected)?;
        #[cfg(feature = "diagnostic")]
        if let Some(out) = trace.as_mut() { trace_stage(out, &format!("layer{_layer_index}.output"), &projected); }
        for (slot, value) in hidden.iter_mut().zip(projected.iter()) { *slot += *value; }
        #[cfg(feature = "diagnostic")]
        if let Some(out) = trace.as_mut() { trace_stage(out, &format!("layer{_layer_index}.attention_residual"), hidden); }
        #[cfg(feature = "cpu-fast")]
        let post_norm = self.post_norm_decoded.as_ref();
        #[cfg(not(feature = "cpu-fast"))]
        let mut post_norm_storage = [0.0; WIDTH];
        #[cfg(not(feature = "cpu-fast"))]
        self.post_norm.decode_into(&mut post_norm_storage)?;
        #[cfg(not(feature = "cpu-fast"))]
        let post_norm = &post_norm_storage;
        rms_norm(hidden, Some(post_norm), &mut normalized, EPSILON, |x| math.sqrt(x))?;
        bf16_activation(&mut normalized)?;
        #[cfg(feature = "diagnostic")]
        if let Some(out) = trace.as_mut() { trace_stage(out, &format!("layer{_layer_index}.post_input"), &normalized); }
        #[cfg(all(feature = "fused-projections", not(feature = "fused-qkv-only")))]
        let mut gate_up_output = vec![0.0; GATE_UP_ROWS];
        #[cfg(all(feature = "fused-projections", not(feature = "fused-qkv-only")))]
        crate::wide::project_bytes(&self.gate_up_weights, &normalized, &mut gate_up_output)?;
        #[cfg(all(feature = "fused-projections", not(feature = "fused-qkv-only")))]
        let (gate, up) = gate_up_output.split_at_mut(HIDDEN);
        #[cfg(any(not(feature = "fused-projections"), feature = "fused-qkv-only"))]
        let mut gate_storage = vec![0.0; HIDDEN];
        #[cfg(any(not(feature = "fused-projections"), feature = "fused-qkv-only"))]
        let mut up_storage = vec![0.0; HIDDEN];
        #[cfg(any(not(feature = "fused-projections"), feature = "fused-qkv-only"))]
        let (gate, up) = (gate_storage.as_mut_slice(), up_storage.as_mut_slice());
        #[cfg(any(not(feature = "fused-projections"), feature = "fused-qkv-only"))]
        project(&self.gate, &normalized, None, gate)?;
        #[cfg(any(not(feature = "fused-projections"), feature = "fused-qkv-only"))]
        project(&self.up, &normalized, None, up)?;
        #[cfg(feature = "diagnostic")]
        if let Some(out) = trace.as_mut() {
            trace_stage(out, &format!("layer{_layer_index}.gate"), gate);
            trace_stage(out, &format!("layer{_layer_index}.up"), up);
        }
        #[cfg(feature = "fast-silu")]
        for (gate, up) in gate.iter_mut().zip(up.iter()) { *gate = silu(*gate, fast_exp_nonpositive) * *up; }
        #[cfg(not(feature = "fast-silu"))]
        for (gate, up) in gate.iter_mut().zip(up.iter()) { *gate = silu(*gate, |x| math.exp(x)) * *up; }
        bf16_activation(gate)?;
        #[cfg(feature = "diagnostic")]
        if let Some(out) = trace.as_mut() { trace_stage(out, &format!("layer{_layer_index}.gate_product"), gate); }
        self.project_down(gate, &mut projected)?;
        #[cfg(feature = "diagnostic")]
        if let Some(out) = trace.as_mut() { trace_stage(out, &format!("layer{_layer_index}.down"), &projected); }
        for (slot, value) in hidden.iter_mut().zip(projected.iter()) { *slot += *value; }
        hidden.iter().all(|value| value.is_finite()).then_some(())
    }

    fn rotate<const HEADS: usize>(&self, heads: &mut [[f32; HEAD]; HEADS], position: usize) -> Option<()> {
        if position >= CONTEXT { return None; }
        for head in heads {
            for column in 0..HEAD/2 {
                let base = (position * HEAD/2 + column) * 4;
                let cos = self.rotary.get(base)?;
                let minus_sin = self.rotary.get(base + 1)?;
                let sin = self.rotary.get(base + 2)?;
                let left = head[column];
                let right = head[column + HEAD/2];
                head[column] = left * cos + right * minus_sin;
                head[column + HEAD/2] = left * sin + right * cos;
            }
        }
        Some(())
    }

    fn project_down(&self, input: &[f32], output: &mut [f32]) -> Option<()> {
        if output.len() != WIDTH { return None; }
        #[cfg(feature = "wide-window")]
        return crate::wide::project_down(&self.down, input, output);

        #[cfg(feature = "hybrid-functional")]
        return crate::hybrid::project(&self.down, input, None, output);

        #[cfg(not(any(feature = "wide-window", feature = "hybrid-functional")))]
        {
        if input.len() != HIDDEN { return None; }
        for row in (0..WIDTH).step_by(128) {
            let sums = &mut output[row..row + 128];
            sums.fill(0.0);
            for (first, columns) in [(0, 4096), (4096, HIDDEN - 4096)] {
                let mut decoded = vec![0.0; 128 * columns];
                for local in 0..128 {
                    self.down.decode_range((row + local) * HIDDEN + first, &mut decoded[local * columns..(local + 1) * columns])?;
                }
                contracted(&decoded, &input[first..first + columns], sums)?;
            }
        }
        Some(())
        }
    }
}
