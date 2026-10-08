//! Qwen2 decoder in the structure of its reference, the model the published
//! `furiosa-ai/Qwen2.5-0.5B-Instruct` artifact runs:
//! `furiosa.models.language.architecture.qwen2.Qwen2ForCausalLM` with its
//! layers (`LinearLayer`, `RMSNormLayer`, `SiLULayer`, NeoX
//! `RotaryEmbeddingLayer` over the FP32 rotary matrix cache) and the LLM
//! attention backend (paged cache of block size one, explicit
//! `q @ kᵀ * scale`, boolean mask at `finfo(bfloat16).min`, softmax,
//! `@ v`): one `wasm_direct_core::math::op` call per reference operator, in
//! the reference order and dtypes, over the published BF16 checkpoint. The
//! geometry comes from the checkpoint's `config.json`.

use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use core::{
    ptr,
    sync::atomic::{AtomicPtr, AtomicU8, Ordering},
};
use serde_json::Value;
use wasm_direct_core::{
    fs::{File, FileOptions},
    math::{
        kernel::code,
        op::{self, Tensor, View},
    },
    path::PathBuf,
};
use wasm_direct_service_ai_inference_protocol::{
    request::TOP_LOGPROBS,
    sampling::{Bf16Table, Sample},
};

use crate::consts::model::{BF16_MIN, CONFIG_FILE, DIRECTORY, WEIGHTS_FILE};
use crate::tokenizer::OfficialTokenizer;

/// `Qwen2Config`: the fields the forward pass reads.
pub struct Config {
    hidden_size: usize,
    num_hidden_layers: usize,
    num_attention_heads: usize,
    num_key_value_heads: usize,
    head_dim: usize,
    rms_norm_eps: f64,
    rope_theta: f64,
    vocab_size: usize,
    max_position_embeddings: usize,
}

impl Config {
    fn parse(value: &Value) -> Option<Self> {
        let size = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_u64)
                .and_then(|size| usize::try_from(size).ok())
        };
        let hidden_size = size("hidden_size")?;
        let num_attention_heads = size("num_attention_heads")?;
        Some(Self {
            hidden_size,
            num_hidden_layers: size("num_hidden_layers")?,
            num_attention_heads,
            num_key_value_heads: size("num_key_value_heads")
                .unwrap_or(num_attention_heads),
            head_dim: size("head_dim")
                .unwrap_or(hidden_size / num_attention_heads),
            rms_norm_eps: value.get("rms_norm_eps").and_then(Value::as_f64)?,
            rope_theta: value
                .get("rope_theta")
                .and_then(Value::as_f64)
                .unwrap_or(10000.0),
            vocab_size: size("vocab_size")?,
            max_position_embeddings: size("max_position_embeddings")?,
        })
    }
}

/// One checkpoint tensor: a view of its bytes in the retained file.
fn parameter(
    index: &BTreeMap<String, View>,
    name: &str,
) -> Result<View, &'static str> {
    index
        .get(name)
        .copied()
        .ok_or("QWEN checkpoint tensor missing")
}

/// The tensors of one safetensors file as views of its bytes.
fn tensors(bytes: &'static [u8]) -> Option<BTreeMap<String, View>> {
    let size =
        usize::try_from(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?))
            .ok()?;
    let header: Value = serde_json::from_slice(bytes.get(8..8 + size)?).ok()?;
    let data = bytes.get(8 + size..)?;
    let mut index = BTreeMap::new();
    for (name, entry) in header.as_object()? {
        if name == "__metadata__" {
            continue;
        }
        let encoding = match entry.get("dtype")?.as_str()? {
            "BF16" => code::BF16,
            "F16" => code::F16,
            "F32" => code::F32,
            "I64" => code::I64,
            _ => continue,
        };
        let shape: Vec<usize> = entry
            .get("shape")?
            .as_array()?
            .iter()
            .map(|size| {
                size.as_u64().and_then(|size| usize::try_from(size).ok())
            })
            .collect::<Option<_>>()?;
        let begin = usize::try_from(
            entry.get("data_offsets")?.as_array()?.first()?.as_u64()?,
        )
        .ok()?;
        index.insert(
            name.clone(),
            View::dense(
                u64::try_from(data.get(begin..)?.as_ptr().addr()).ok()?,
                encoding,
                &shape,
            ),
        );
    }
    Some(index)
}

/// `LinearLayer` (`F.linear`): `x @ weightᵀ + bias`.
struct Linear {
    weight: View,
    bias: Option<View>,
}

impl Linear {
    fn bind(
        index: &BTreeMap<String, View>,
        name: &str,
        bias: bool,
    ) -> Result<Self, &'static str> {
        let bias = if bias {
            Some(parameter(index, &alloc::format!("{name}.bias"))?)
        } else {
            None
        };
        Ok(Self {
            weight: parameter(index, &alloc::format!("{name}.weight"))?,
            bias,
        })
    }

    fn forward(&self, x: View) -> Option<Tensor> {
        let mut shape = x.sizes().to_vec();
        *shape.last_mut()? = self.weight.extents[0];
        let mut y = Tensor::empty(code::BF16, &shape);
        op::linear(y.out(), x, self.weight, self.bias).ok()?;
        Some(y)
    }
}

/// `RMSNormLayer` (`RMSNormOp`, weights scaled after narrowing).
struct RmsNorm {
    weight: View,
    variance_epsilon: f64,
}

impl RmsNorm {
    fn forward(&self, hidden_states: View) -> Option<Tensor> {
        let shape = hidden_states.sizes();
        let last = shape.len() - 1;
        let mut kept = shape.to_vec();
        kept[last] = 1;
        // hidden_states = hidden_states.to(torch.float32)
        let mut hidden = Tensor::empty(code::F32, shape);
        op::copy(hidden.out(), hidden_states).ok()?;
        // variance = hidden_states.pow(2).mean(-1, keepdim=True)
        let mut squared = Tensor::empty(code::F32, shape);
        op::pow_scalar(squared.out(), hidden.view(), 2.0).ok()?;
        let mut variance = Tensor::empty(code::F32, &kept);
        op::mean(variance.out(), squared.view(), &[last], true).ok()?;
        // hidden_states = hidden_states * torch.rsqrt(variance +
        // self.variance_epsilon)
        let mut shifted = Tensor::empty(code::F32, &kept);
        op::add_scalar(
            shifted.out(),
            variance.view(),
            self.variance_epsilon,
            1.0,
        )
        .ok()?;
        let mut inverse = Tensor::empty(code::F32, &kept);
        op::rsqrt(inverse.out(), shifted.view()).ok()?;
        let mut scaled = Tensor::empty(code::F32, shape);
        op::mul(scaled.out(), hidden.view(), inverse.view()).ok()?;
        // return self.weight * hidden_states.to(input_dtype)
        let mut narrowed = Tensor::empty(code::BF16, shape);
        op::copy(narrowed.out(), scaled.view()).ok()?;
        let mut out = Tensor::empty(code::BF16, shape);
        op::mul(out.out(), self.weight, narrowed.view()).ok()?;
        Some(out)
    }
}

/// `RotaryEmbeddingLayer` (`RotaryEmbeddingOp`, NeoX style): the rotary
/// matrix cache `[max_position, rotary_dim / 2, 2, 2]` in FP32, built once.
struct RotaryEmbedding {
    /// `cos_sin_cache`: `cat((cos, -sin, sin, cos), -1).view(positions, half,
    /// 2, 2)`.
    cos_sin_cache: Tensor,
    head_size: usize,
}

impl RotaryEmbedding {
    fn new(config: &Config) -> Option<Self> {
        let dim = config.head_dim;
        let half = dim / 2;
        let positions = config.max_position_embeddings;
        // inv_freq = 1.0 / base ** (torch.arange(0, rotary_dim, 2,
        // dtype=torch.float) / rotary_dim)
        let mut steps = Tensor::empty(code::F32, &[half]);
        op::arange(steps.out(), 0.0, 2.0).ok()?;
        let mut scaled = Tensor::empty(code::F32, &[half]);
        op::div_scalar(
            scaled.out(),
            steps.view(),
            f64::from(u32::try_from(dim).ok()?),
        )
        .ok()?;
        let mut base = Tensor::empty(code::F32, &[half]);
        op::full(base.out(), config.rope_theta).ok()?;
        let mut powers = Tensor::empty(code::F32, &[half]);
        op::pow(powers.out(), base.view(), scaled.view()).ok()?;
        let mut inv_freq = Tensor::empty(code::F32, &[half]);
        op::reciprocal(inv_freq.out(), powers.view()).ok()?;
        // t = torch.arange(max_position_embeddings, dtype=torch.float)
        let mut t = Tensor::empty(code::F32, &[positions]);
        op::arange(t.out(), 0.0, 1.0).ok()?;
        // freqs = torch.einsum("i,j -> ij", t, inv_freq)
        let mut freqs = Tensor::empty(code::F32, &[positions, half]);
        op::mul(
            freqs.out(),
            t.view().view(&[positions, 1]),
            inv_freq.view().view(&[1, half]),
        )
        .ok()?;
        // cos = freqs.cos(); sin = freqs.sin()
        let mut cos = Tensor::empty(code::F32, &[positions, half]);
        op::cos(cos.out(), freqs.view()).ok()?;
        let mut sin = Tensor::empty(code::F32, &[positions, half]);
        op::sin(sin.out(), freqs.view()).ok()?;
        let mut negative_sin = Tensor::empty(code::F32, &[positions, half]);
        op::neg(negative_sin.out(), sin.view()).ok()?;
        // rot = torch.cat((cos, -sin, sin, cos), dim=-1).view(positions, half,
        // 2, 2)
        let mut cos_sin_cache = Tensor::empty(code::F32, &[positions, half, 4]);
        op::cat(
            cos_sin_cache.out(),
            &[
                cos.view().unsqueeze(2),
                negative_sin.view().unsqueeze(2),
                sin.view().unsqueeze(2),
                cos.view().unsqueeze(2),
            ],
            2,
        )
        .ok()?;
        Some(Self {
            cos_sin_cache: cos_sin_cache.reshaped(&[positions, half, 2, 2]),
            head_size: dim,
        })
    }

    /// `RotaryEmbeddingOp.compute(positions, query, key)` for `[tokens, heads *
    /// head_size]` rows.
    fn forward(
        &self,
        positions: View,
        query: View,
        key: View,
    ) -> Option<(Tensor, Tensor)> {
        let tokens = positions.sizes()[0];
        let half = self.head_size / 2;
        // rotary_matrix = cos_sin_cache[positions]
        let mut rotary_matrix = Tensor::empty(code::F32, &[tokens, half, 2, 2]);
        op::index_select(
            rotary_matrix.out(),
            self.cos_sin_cache.view(),
            0,
            positions,
        )
        .ok()?;
        Some((
            self.apply(query, rotary_matrix.view())?,
            self.apply(key, rotary_matrix.view())?,
        ))
    }

    /// `_apply_rotary_emb(z, rotary_matrix, is_interleaved=False)` over every
    /// head of `rows`.
    fn apply(&self, rows: View, rotary_matrix: View) -> Option<Tensor> {
        let tokens = rows.sizes()[0];
        let heads = rows.sizes()[1] / self.head_size;
        let half = self.head_size / 2;
        // z = z.view(..., 2, pair_dim).transpose(-2, -1)
        let z = rows.view(&[tokens, heads, 2, half]).transpose(2, 3);
        // rotary_matrix = rotary_matrix.to(z.dtype).unsqueeze(-4)
        let mut rotary = Tensor::empty(code::BF16, &[tokens, half, 2, 2]);
        op::copy(rotary.out(), rotary_matrix).ok()?;
        let rotary = rotary.view().unsqueeze(1);
        // cos = rotary_matrix[..., 0, 0]; sin = rotary_matrix[..., 1, 0]
        let cos = rotary.select(4, 0).select(3, 0);
        let sin = rotary.select(4, 0).select(3, 1);
        // x = z[..., 0]; y = z[..., 1]
        let x = z.select(3, 0);
        let y = z.select(3, 1);
        let shape = [tokens, heads, half];
        let product = |a: View, b: View| -> Option<Tensor> {
            let mut out = Tensor::empty(code::BF16, &shape);
            op::mul(out.out(), a, b).ok()?;
            Some(out)
        };
        // x_rot = x * cos - y * sin
        let (x_cos, y_sin) = (product(x, cos)?, product(y, sin)?);
        let mut x_rot = Tensor::empty(code::BF16, &shape);
        op::sub(x_rot.out(), x_cos.view(), y_sin.view(), 1.0).ok()?;
        // y_rot = y * cos + x * sin
        let (y_cos, x_sin) = (product(y, cos)?, product(x, sin)?);
        let mut y_rot = Tensor::empty(code::BF16, &shape);
        op::add(y_rot.out(), y_cos.view(), x_sin.view(), 1.0).ok()?;
        // z_rot = torch.stack([x_rot, y_rot], dim=-1).transpose(-2,
        // -1).contiguous().reshape(..., -1)
        let mut z_rot = Tensor::empty(code::BF16, &[tokens, heads, 2, half]);
        op::cat(
            z_rot.out(),
            &[x_rot.view().unsqueeze(2), y_rot.view().unsqueeze(2)],
            2,
        )
        .ok()?;
        Some(z_rot.reshaped(&[tokens, heads * self.head_size]))
    }
}

/// `Qwen2Attention` with `AttentionLayer` over the paged cache of block size
/// one.
struct Attention {
    q_proj: Linear,
    k_proj: Linear,
    v_proj: Linear,
    o_proj: Linear,
    heads: usize,
    key_value_heads: usize,
    head_dim: usize,
    scaling: f64,
}

/// The key and value cache of one layer: `[blocks, 1, key_value_heads,
/// head_dim]` each.
struct Cache {
    keys: Tensor,
    values: Tensor,
}

/// `LLMAttentionMetadata` of one sequence and one step: the cache blocks
/// written and loaded, and the boolean attention mask `[batch, query, load]`.
struct Metadata {
    write_blocks: Tensor,
    load_blocks: Tensor,
    mask: Tensor,
    batch: usize,
    query_length: usize,
}

impl Attention {
    fn forward(
        &self,
        rotary: &RotaryEmbedding,
        positions: View,
        hidden_states: View,
        cache: &mut Cache,
        metadata: &Metadata,
    ) -> Option<Tensor> {
        let tokens = hidden_states.sizes()[0];
        // q = self.q_proj(hidden_states); k = ...; v = ...
        let query = self.q_proj.forward(hidden_states)?;
        let key = self.k_proj.forward(hidden_states)?;
        let value = self.v_proj.forward(hidden_states)?;
        // q, k = self.rotary_emb(position_ids, q, k)
        let (query, key) =
            rotary.forward(positions, query.view(), key.view())?;
        // LLMAttentionBackend: write_to_paged_cache(key/value.view(-1,
        // kv_heads, head_size), cache, write blocks)
        let rows = [tokens, self.key_value_heads, self.head_dim];
        let caches =
            [cache.keys.sizes()[0], self.key_value_heads, self.head_dim];
        op::index_copy(
            cache.keys.out().view(&caches),
            0,
            metadata.write_blocks.view(),
            key.view().view(&rows),
        )
        .ok()?;
        op::index_copy(
            cache.values.out().view(&caches),
            0,
            metadata.write_blocks.view(),
            value.view().view(&rows),
        )
        .ok()?;
        // LLMAttentionCompute: load_from_paged_cache(cache, load blocks,
        // (batch, load_len, kv_heads, head_size))
        let load = metadata.load_blocks.sizes()[0] / metadata.batch;
        let loaded =
            [metadata.batch, load, self.key_value_heads, self.head_dim];
        let mut keys = Tensor::empty(
            code::BF16,
            &[metadata.batch * load, self.key_value_heads, self.head_dim],
        );
        op::index_select(
            keys.out(),
            cache.keys.view().view(&caches),
            0,
            metadata.load_blocks.view(),
        )
        .ok()?;
        let mut values = Tensor::empty(
            code::BF16,
            &[metadata.batch * load, self.key_value_heads, self.head_dim],
        );
        op::index_select(
            values.out(),
            cache.values.view().view(&caches),
            0,
            metadata.load_blocks.view(),
        )
        .ok()?;
        // query.view(batch, q_len, heads, head_size); PagedAttention.forward
        // permutes (0, 2, 1, 3)
        let (batch, length) = (metadata.batch, metadata.query_length);
        let query = query
            .view()
            .view(&[batch, length, self.heads, self.head_dim])
            .permute(&[0, 2, 1, 3]);
        let keys = keys.view().view(&loaded).permute(&[0, 2, 1, 3]);
        let values = values.view().view(&loaded).permute(&[0, 2, 1, 3]);
        // expand_kv_for_gqa: key.repeat_interleave(heads // kv_heads, -3)
        let group = self.heads / self.key_value_heads;
        let repeat = |kv: View| -> Option<Tensor> {
            let grouped =
                [batch, self.key_value_heads, group, load, self.head_dim];
            let mut out = Tensor::empty(code::BF16, &grouped);
            op::copy(out.out(), kv.unsqueeze(2).expand(&grouped)).ok()?;
            Some(out.reshaped(&[batch, self.heads, load, self.head_dim]))
        };
        let (keys, values) = (repeat(keys)?, repeat(values)?);
        // attn_score = query @ key.transpose(-2, -1) * scale
        let mut score =
            Tensor::empty(code::BF16, &[batch, self.heads, length, load]);
        op::matmul(score.out(), query, keys.view().transpose(2, 3)).ok()?;
        let mut scaled =
            Tensor::empty(code::BF16, &[batch, self.heads, length, load]);
        op::mul_scalar(scaled.out(), score.view(), self.scaling).ok()?;
        // conditional_masking(mask, score,
        // mask_value=torch.finfo(torch.bfloat16).min)
        let mask = metadata
            .mask
            .view()
            .unsqueeze(1)
            .expand(&[batch, self.heads, length, load]);
        let mut masked =
            Tensor::empty(code::BF16, &[batch, self.heads, length, load]);
        op::where_scalar_other(masked.out(), mask, scaled.view(), BF16_MIN)
            .ok()?;
        // attn_weight = torch.softmax(masked_attn_score, dim=-1)
        let mut weight =
            Tensor::empty(code::BF16, &[batch, self.heads, length, load]);
        op::softmax(weight.out(), masked.view(), 3, false).ok()?;
        // attn_weight @ value, permuted back to (batch, q_len, heads,
        // head_size)
        let mut attended = Tensor::empty(
            code::BF16,
            &[batch, self.heads, length, self.head_dim],
        );
        op::matmul(attended.out(), weight.view(), values.view()).ok()?;
        let mut output = Tensor::empty(
            code::BF16,
            &[batch, length, self.heads, self.head_dim],
        );
        op::copy(output.out(), attended.view().permute(&[0, 2, 1, 3])).ok()?;
        // output.reshape(batch, q_len, heads * head_size).flatten(0, 1); o_proj
        self.o_proj
            .forward(output.view().view(&[tokens, self.heads * self.head_dim]))
    }
}

/// `Qwen2MLP`: `down_proj(act_fn(gate_proj(x)) * up_proj(x))`.
struct Mlp {
    gate_proj: Linear,
    up_proj: Linear,
    down_proj: Linear,
}

impl Mlp {
    fn forward(&self, x: View) -> Option<Tensor> {
        let gate = self.gate_proj.forward(x)?;
        let mut activated = Tensor::empty(code::BF16, gate.sizes());
        op::silu(activated.out(), gate.view()).ok()?;
        let up = self.up_proj.forward(x)?;
        let mut product = Tensor::empty(code::BF16, gate.sizes());
        op::mul(product.out(), activated.view(), up.view()).ok()?;
        self.down_proj.forward(product.view())
    }
}

/// `Qwen2Decoder`.
struct DecoderLayer {
    self_attn: Attention,
    mlp: Mlp,
    input_layernorm: RmsNorm,
    post_attention_layernorm: RmsNorm,
}

impl DecoderLayer {
    fn forward(
        &self,
        rotary: &RotaryEmbedding,
        positions: View,
        hidden_states: Tensor,
        cache: &mut Cache,
        metadata: &Metadata,
    ) -> Option<Tensor> {
        let residual = hidden_states;
        let normalized = self.input_layernorm.forward(residual.view())?;
        let attended = self.self_attn.forward(
            rotary,
            positions,
            normalized.view(),
            cache,
            metadata,
        )?;
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        op::add(hidden.out(), residual.view(), attended.view(), 1.0).ok()?;
        let residual = hidden;
        let normalized =
            self.post_attention_layernorm.forward(residual.view())?;
        let projected = self.mlp.forward(normalized.view())?;
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        op::add(hidden.out(), residual.view(), projected.view(), 1.0).ok()?;
        Some(hidden)
    }
}

/// `Qwen2ForCausalLM` over the retained checkpoint.
pub struct Model {
    pub tokenizer: OfficialTokenizer,
    config: Config,
    embed_tokens: View,
    layers: Vec<DecoderLayer>,
    norm: RmsNorm,
    lm_head: Linear,
    rotary_emb: RotaryEmbedding,
}

static MODEL: AtomicPtr<Model> = AtomicPtr::new(ptr::null_mut());
static STATE: AtomicU8 = AtomicU8::new(0);

pub fn held() -> Option<&'static Model> {
    let ptr = MODEL.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { &*ptr })
    }
}

impl Model {
    fn bind(
        index: &BTreeMap<String, View>,
        config: Config,
        tokenizer: OfficialTokenizer,
    ) -> Result<Self, &'static str> {
        let norm = |name: &str| -> Result<RmsNorm, &'static str> {
            Ok(RmsNorm {
                weight: parameter(index, name)?,
                variance_epsilon: config.rms_norm_eps,
            })
        };
        let mut layers = Vec::with_capacity(config.num_hidden_layers);
        for layer in 0..config.num_hidden_layers {
            let base = alloc::format!("model.layers.{layer}");
            layers.push(DecoderLayer {
                self_attn: Attention {
                    q_proj: Linear::bind(
                        index,
                        &alloc::format!("{base}.self_attn.q_proj"),
                        true,
                    )?,
                    k_proj: Linear::bind(
                        index,
                        &alloc::format!("{base}.self_attn.k_proj"),
                        true,
                    )?,
                    v_proj: Linear::bind(
                        index,
                        &alloc::format!("{base}.self_attn.v_proj"),
                        true,
                    )?,
                    o_proj: Linear::bind(
                        index,
                        &alloc::format!("{base}.self_attn.o_proj"),
                        false,
                    )?,
                    heads: config.num_attention_heads,
                    key_value_heads: config.num_key_value_heads,
                    head_dim: config.head_dim,
                    scaling: 1.0
                        / core::f64::math::sqrt(f64::from(
                            u32::try_from(config.head_dim)
                                .map_err(|_| "head_dim")?,
                        )),
                },
                mlp: Mlp {
                    gate_proj: Linear::bind(
                        index,
                        &alloc::format!("{base}.mlp.gate_proj"),
                        false,
                    )?,
                    up_proj: Linear::bind(
                        index,
                        &alloc::format!("{base}.mlp.up_proj"),
                        false,
                    )?,
                    down_proj: Linear::bind(
                        index,
                        &alloc::format!("{base}.mlp.down_proj"),
                        false,
                    )?,
                },
                input_layernorm: norm(&alloc::format!(
                    "{base}.input_layernorm.weight"
                ))?,
                post_attention_layernorm: norm(&alloc::format!(
                    "{base}.post_attention_layernorm.weight"
                ))?,
            });
        }
        // tie_word_embeddings: the embedding and the output head share one
        // matrix.
        let lm_head = Linear {
            weight: parameter(index, "lm_head.weight")?,
            bias: None,
        };
        let embed_tokens = index
            .get("model.embed_tokens.weight")
            .copied()
            .unwrap_or(lm_head.weight);
        Ok(Self {
            tokenizer,
            embed_tokens,
            layers,
            norm: norm("model.norm.weight")?,
            lm_head,
            rotary_emb: RotaryEmbedding::new(&config)
                .ok_or("QWEN rotary frequencies rejected")?,
            config,
        })
    }

    /// `Qwen2ForCausalLM.forward(input_ids, position_ids, kv_caches,
    /// attention_metadata, attention_masks)` over flattened tokens: the logits
    /// of every token, `[tokens, vocab]`.
    fn forward(
        &self,
        input_ids: View,
        position_ids: View,
        caches: &mut [Cache],
        metadata: &Metadata,
    ) -> Option<Tensor> {
        let tokens = input_ids.sizes()[0];
        // hidden_states = self.embed_tokens(input_ids)
        let mut hidden_states =
            Tensor::empty(code::BF16, &[tokens, self.config.hidden_size]);
        op::embedding(hidden_states.out(), self.embed_tokens, input_ids)
            .ok()?;
        for (layer, cache) in self.layers.iter().zip(caches.iter_mut()) {
            hidden_states = layer.forward(
                &self.rotary_emb,
                position_ids,
                hidden_states,
                cache,
                metadata,
            )?;
        }
        let hidden_states = self.norm.forward(hidden_states.view())?;
        // compute_logits: logits = self.lm_head(hidden_states)[...,
        // :org_vocab_size]
        self.lm_head.forward(hidden_states.view())
    }
}

async fn read_file(path: &PathBuf) -> Result<Vec<u8>, &'static str> {
    let file = File::open(path, FileOptions::default().read_only())
        .await
        .map_err(|_| "QWEN checkpoint file open failed")?;
    let bytes = file
        .read()
        .await
        .map_err(|_| "QWEN checkpoint file read failed");
    file.close()
        .await
        .map_err(|_| "QWEN checkpoint file close failed")?;
    bytes
}

async fn load() -> Result<(), &'static str> {
    let directory = PathBuf::try_from(DIRECTORY)
        .map_err(|_| "QWEN checkpoint directory path rejected")?;
    let tokenizer = OfficialTokenizer::load(&directory)
        .await
        .map_err(|error| error.message())?;
    let config: Value =
        serde_json::from_slice(&read_file(&directory.join(CONFIG_FILE)).await?)
            .map_err(|_| "QWEN config.json rejected")?;
    let config =
        Config::parse(&config).ok_or("QWEN config.json fields rejected")?;
    let retained: &'static [u8] = Box::leak(
        read_file(&directory.join(WEIGHTS_FILE))
            .await?
            .into_boxed_slice(),
    );
    let index = tensors(retained).ok_or("QWEN safetensors framing rejected")?;
    let model = Model::bind(&index, config, tokenizer)?;
    MODEL.store(Box::into_raw(Box::new(model)), Ordering::Release);
    Ok(())
}

pub async fn ensure_loaded() -> Result<&'static Model, &'static str> {
    if STATE.load(Ordering::Acquire) == 2 {
        return held().ok_or("QWEN checkpoint publication missing");
    }
    STATE
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| "QWEN checkpoint loader occupied")?;
    let outcome = load().await;
    STATE.store(if outcome.is_ok() { 2 } else { 3 }, Ordering::Release);
    outcome?;
    held().ok_or("QWEN checkpoint publication missing")
}

/// A BF16 tensor of zeros (`torch.zeros`, the static cache's storage): one
/// `Fill` row writes every element of fresh storage.
fn zeros(extents: &[usize]) -> Option<Tensor> {
    let mut tensor = Tensor::empty(code::BF16, extents);
    op::full(tensor.out(), 0.0).ok()?;
    Some(tensor)
}

/// One conversation's decoding state: the paged key and value cache of
/// every layer (block size one, one block per position), the logits of the
/// last step and the report of its sample.
pub struct Decode {
    caches: Vec<Cache>,
    capacity: usize,
    position: usize,
    prepared: Option<usize>,
    logits: Tensor,
    pending: Option<Tensor>,
    report: Bf16Table,
}

impl Decode {
    pub fn new(model: &Model, capacity: usize) -> Option<Self> {
        let config = &model.config;
        if capacity == 0 || capacity > config.max_position_embeddings {
            return None;
        }
        let shape = [capacity, 1, config.num_key_value_heads, config.head_dim];
        let caches = (0..config.num_hidden_layers)
            .map(|_| {
                Some(Cache {
                    keys: zeros(&shape)?,
                    values: zeros(&shape)?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            caches,
            capacity,
            position: 0,
            prepared: None,
            logits: zeros(&[config.vocab_size])?,
            pending: None,
            report: Bf16Table::allocated(TOP_LOGPROBS),
        })
    }

    /// Runs the model over `tokens` at the next cache positions and holds
    /// the logits of the last one as the pending row. The step's metadata is
    /// what the serving scheduler hands the model: the input ids and position
    /// ids, the blocks written (this step's positions) and loaded (every
    /// position up to the last), and the causal boolean mask.
    fn run(&mut self, model: &Model, tokens: &[usize]) -> Option<()> {
        let past = self.position;
        let end = past.checked_add(tokens.len())?;
        if tokens.is_empty() || end > self.capacity {
            return None;
        }
        if tokens
            .iter()
            .any(|&token| token >= OfficialTokenizer::token_count())
        {
            return None;
        }
        let count = tokens.len();
        let int32 = |values: &[i64]| -> Option<Tensor> {
            let mut out = Tensor::empty(code::I32, &[values.len()]);
            op::copy(
                out.out(),
                Tensor::from_i64(&[values.len()], values).view(),
            )
            .ok()?;
            Some(out)
        };
        let ids = tokens
            .iter()
            .map(|&token| i64::try_from(token).ok())
            .collect::<Option<Vec<_>>>()?;
        let first = i64::try_from(past).ok()?;
        let last = i64::try_from(end).ok()?;
        let written = (first..last).collect::<Vec<_>>();
        let loaded = (0..last).collect::<Vec<_>>();
        let input_ids = int32(&ids)?;
        let position_ids = int32(&written)?;
        // attention_mask[0, i, j] = j <= past + i
        let causal = (0..count)
            .flat_map(|row| {
                (0..end).map(move |column| u8::from(column <= past + row))
            })
            .collect::<Vec<_>>();
        let mut mask = Tensor::empty(code::BOOL8, &[1, count, end]);
        op::copy(
            mask.out(),
            View::of(&causal, code::BOOL8).view(&[1, count, end]),
        )
        .ok()?;
        let metadata = Metadata {
            write_blocks: int32(&written)?,
            load_blocks: int32(&loaded)?,
            mask,
            batch: 1,
            query_length: count,
        };
        let logits = model.forward(
            input_ids.view(),
            position_ids.view(),
            &mut self.caches,
            &metadata,
        )?;
        let mut last = Tensor::empty(code::BF16, &[model.config.vocab_size]);
        op::copy(last.out(), logits.view().select(0, count - 1)).ok()?;
        self.position = end;
        self.pending = Some(last);
        Some(())
    }

    /// Takes the pending logits row as the held one.
    fn collect(&mut self) -> Option<()> {
        if let Some(row) = self.pending.take() {
            if row.halves().len() != self.logits.halves().len() {
                return None;
            }
            self.logits = row;
        }
        Some(())
    }

    /// Feeds the whole prompt; its last token's logits stay held for the
    /// first decode step.
    pub fn prefill(&mut self, model: &Model, tokens: &[usize]) -> Option<()> {
        if tokens.is_empty() {
            return Some(());
        }
        self.run(model, tokens)?;
        self.collect()?;
        self.prepared = tokens.last().copied();
        Some(())
    }

    fn forward_logits(&mut self, model: &Model, token: usize) -> Option<()> {
        self.begin(model, token)?;
        self.collect()
    }

    /// Greedy selection over the held logits of the tokenizer's vocabulary:
    /// `next_tokens = torch.argmax(next_token_scores, dim=-1)`.
    pub fn select_token(&self) -> Option<usize> {
        let scores = View::of(
            self.logits
                .halves()
                .get(..OfficialTokenizer::token_count())?,
            code::BF16,
        );
        let mut next_tokens = Tensor::empty(code::I64, &[]);
        op::argmax(next_tokens.out(), scores, &[0], false).ok()?;
        usize::try_from(*next_tokens.integers().first()?).ok()
    }

    pub fn sample(&mut self, selected: usize, count: usize) -> Option<Sample> {
        self.report.greedy(
            self.logits.halves(),
            selected,
            count,
            OfficialTokenizer::token_count(),
        )
    }

    /// Starts the decode step of `token`; the logits of the previous step
    /// stay readable through `rank_sample` until `finish`.
    pub fn begin(&mut self, model: &Model, token: usize) -> Option<()> {
        if self.prepared.take() == Some(token) {
            return Some(());
        }
        self.collect()?;
        self.run(model, core::slice::from_ref(&token))
    }

    /// Takes the logits of the step `begin` started and selects its token.
    pub fn finish(&mut self) -> Option<usize> {
        self.collect()?;
        self.select_token()
    }

    /// The report passes of `sample` over the held logits.
    pub fn rank_sample(&mut self, selected: usize, count: usize) -> Option<()> {
        self.report.rank(
            self.logits.halves(),
            selected,
            count,
            OfficialTokenizer::token_count(),
        )
    }

    /// The report the latest `rank_sample` holds.
    pub fn take_sample(&mut self) -> Option<Sample> {
        self.report.take()
    }
}

/// One decode step: the logits of `token` and the selected next token.
pub fn decode_step(
    model: &Model,
    state: &mut Decode,
    token: usize,
) -> Option<usize> {
    state.forward_logits(model, token)?;
    state.select_token()
}
