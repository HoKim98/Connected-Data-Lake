//! Source coordinates of the line notes: the Furiosa SDK 2026.3.0
//! `site-packages/furiosa/models/` (21 quoted Python files, byte-equal to
//! SDK 2026.4.0b7), the Python operator each Rust line translates.
//! Q2 = language/architecture/qwen2.py.
//! ATT = core/attention/ops/scaled_dot_product.py.
//! BACKEND = core/attention/backends/llm.py.
//! UTILS = core/attention/ops/utils.py.
//! ROPE = core/operators/rotary_embedding.py.
//! NORM = core/operators/layernorm.py.
//! LINEAR = core/operators/linear.py.
//! EMBED = core/operators/vocab_embedding.py.
//! MASK = core/attention/ops/attention_mask.py.
//! FIRST = Qwen binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf and
//! MID = b0377e65585f5c0f9658b0978b5ddf50.edf; a Main offset names the PE
//! payload of that EDF.
//!
//! The second line of each note names where the call runs: `RNGD` is the
//! card of the runner's `plan.json.cards`, and a line there names the step
//! program the gateway log prints for the call's row (`stage-*: schedule
//! cluster N step M <program> <row>`, `contrib/polytime-machine-npu/src/
//! compiler/lower/rngd`) and its TUC commands: DMA_W (opcode 22) tensor
//! descriptors, LOADSFR (4) of Main0, Main1, Sub and TRF images, EXEC (16)
//! on the subunits mask (DPE 0x27/0x2f, TRF 0x141, Sub register-file load
//! 0x241, vector 0x2b/0x20b) and WAIT (17); a stage spans the eight PEs of
//! both fused clusters, and a Barrier step joins them between dependent
//! rows. `CPU` is the host: shapes, views, allocations, checkpoint loading
//! and the calls of a work that keeps its CPU body. An allocation inside a
//! device stage is an arena place in device linear memory and takes zero
//! commands. A note naming a FIRST or MID Main names the official Main
//! whose field values the row's Main takes; the official tasks run the
//! operator in the tokenwise T = 128 bucket, both sides turn their Main
//! images between Main0 and Main1 one EXEC after another, and the model
//! notes name the remaining command composition
//! (`benchmarks/furiosa-fields-*/qwen-result.json`).

//! The building blocks every decoder of the `transformers` family repeats,
//! one `tensor` call (a trait of the dense set) per reference operator, in the
//! reference order and dtypes: `nn.Linear`, `nn.Embedding`, the RMS norm,
//! the rotary embedding of `modeling_rope_utils` and its application,
//! `repeat_kv`, the static key and value cache, and the causal and
//! sliding-window masks.

use alloc::vec::Vec;

use wasm_direct_core::math::dense::{Operand, consts::Code};

use crate::{
    config::{Value, flag, real},
    consts::layer::*,
    model::Tensors,
    tensor::{self, Layout, Tensor},
};

/// One published tensor by name.
pub fn parameter(tensors: &Tensors, name: &str) -> Option<Operand> {
    // LINEAR:134 F.linear(x, weight, bias)  (the bound parameter)
    // CPU: the checkpoint view of one name.
    tensors.get(name).copied()
}

/// A BF16 tensor of zeros (`torch.zeros`): fresh storage of zero bits, the
/// BF16 zero of every element.
pub fn zeros(extents: &[usize]) -> Option<Tensor> {
    // BACKEND:312 key_cache, value_cache = kv_cache  (zeroed storage)
    // CPU: one zeroed allocation of the cache storage at session start.
    Some(Tensor::new(Code::Bf16, extents))
}

/// `nn.Linear`: `x @ weightᵀ + bias`.
pub struct Linear {
    /// `[out, in]`.
    pub weight: Operand,
    /// `[out]`.
    pub bias: Option<Operand>,
}

impl Linear {
    /// Binds `{name}.weight` and, when `bias` holds, `{name}.bias`.
    pub fn new(tensors: &Tensors, name: &str, bias: bool) -> Option<Self> {
        let bias = if bias {
            // LINEAR:128 bias (Optional[torch.Tensor])
            // CPU: binds {name}.bias.
            Some(parameter(tensors, &alloc::format!("{name}.bias"))?)
        } else {
            None
        };
        // LINEAR:127 weight (torch.Tensor): (output_size, input_size)
        // CPU: the module binds its checkpoint views.
        Some(Self {
            // LINEAR:127 weight (torch.Tensor): (output_size, input_size)
            // CPU: binds {name}.weight.
            weight: parameter(tensors, &alloc::format!("{name}.weight"))?,
            bias,
        })
    }

    /// `F.linear(x, weight, bias)`.
    pub fn forward(&self, x: Operand) -> Option<Tensor> {
        // LINEAR:134 F.linear(x, weight, bias)  (the shape of x)
        // CPU: the extents of x.
        let mut shape = x.sizes().to_vec();
        // LINEAR:131 (batch_size, sequence_length, output_size)
        // CPU: the output width from the weight rows.
        *shape.last_mut()? = self.weight.extents[0];
        // LINEAR:134 F.linear(x, weight, bias)  (its BF16 output)
        // CPU: allocation; arena place inside a stage.
        let mut y = Tensor::empty(Code::Bf16, &shape);
        // LINEAR:134 return F.linear(x, weight, bias)
        // RNGD dpe gemm: TRF 0x141, DPE 0x27/0x2f; bias on 0x2f by VRU 0x3145.
        tensor::linear(y.out(), x, self.weight, self.bias).ok()?;
        // LINEAR:134 return F.linear(x, weight, bias)
        Some(y)
    }

    /// Projection kept in FP32 through the caller's activation or residual.
    pub fn forward_f32(&self, x: Operand) -> Option<Tensor> {
        // LINEAR:134 F.linear(x, weight, bias)  (the shape of x)
        // CPU: the extents of x.
        let mut shape = x.sizes().to_vec();
        // LINEAR:131 (batch_size, sequence_length, output_size)
        // CPU: the output width from the weight rows.
        *shape.last_mut()? = self.weight.extents[0];
        // LINEAR:134 F.linear(...) kept FP32 into MID's activation, residual
        // CPU: allocation; arena place inside a stage.
        let mut y = Tensor::empty(Code::F32, &shape);
        // LINEAR:134 return F.linear(x, weight, bias)  (FP32 sums)
        // RNGD dpe gemm, FP32 commit: TRF 0x141, DPE 0x27/0x2f; WAIT.
        tensor::linear(y.out(), x, self.weight, self.bias).ok()?;
        // LINEAR:134 return F.linear(x, weight, bias)
        Some(y)
    }
}

/// `nn.Embedding`.
pub struct Embedding {
    /// `[vocab, hidden]`.
    pub weight: Operand,
}

impl Embedding {
    /// Binds `{name}.weight`.
    pub fn new(tensors: &Tensors, name: &str) -> Option<Self> {
        // EMBED:98 "weight": nn.Parameter(torch.empty(num_embeddings, ...))
        // CPU: the module binds its checkpoint views.
        Some(Self {
            // EMBED:100 torch.empty(num_embeddings, embedding_dim, ...)
            // CPU: binds {name}.weight.
            weight: parameter(tensors, &alloc::format!("{name}.weight"))?,
        })
    }

    /// The rows of `input_ids` (any shape of integer ids), one hidden row
    /// each.
    pub fn forward(&self, input_ids: Operand) -> Option<Tensor> {
        // EMBED:118 F.embedding(x, weight)  (the shape of x)
        // CPU: the extents of the ids.
        let mut shape = input_ids.sizes().to_vec();
        // EMBED:116 (batch_size, sequence_length, embedding_dim)
        // CPU: the row width from the table.
        shape.push(self.weight.extents[1]);
        // EMBED:118 F.embedding(x, weight)  (its BF16 rows)
        // CPU: allocation; arena place inside a stage.
        let mut out = Tensor::empty(Code::Bf16, &shape);
        // EMBED:118 return F.embedding(x, weight)
        // RNGD dma Gather, indirect DMA_W mode 1: a table row per id; WAIT.
        tensor::embedding(out.out(), self.weight, input_ids).ok()?;
        // EMBED:118 return F.embedding(x, weight)
        Some(out)
    }
}

/// The input ids of one step as `[1, tokens]` 64-bit integers.
pub fn input_ids(tokens: &[usize]) -> Option<Tensor> {
    let ids = tokens
        // Q2:568 input_ids: torch.Tensor  (the request's token ids)
        // CPU: one conversion per id.
        .iter()
        // Q2:568 input_ids: torch.Tensor  (I64 ids)
        // CPU: one conversion per id.
        .map(|&token| i64::try_from(token).ok())
        .collect::<Option<Vec<_>>>()?;
    // Q2:568 input_ids: torch.Tensor  ([1, tokens])
    // CPU: the I64 tensor of the ids.
    Some(Tensor::from_i64(&[1, ids.len()], &ids))
}

/// The RMS norm of the `transformers` decoders.
pub struct RmsNorm {
    /// `[hidden]`.
    pub weight: Operand,
    /// The normalization floor.
    pub variance_epsilon: f64,
}

impl RmsNorm {
    /// Binds `name`, the weight itself.
    pub fn new(tensors: &Tensors, name: &str, eps: f64) -> Option<Self> {
        // NORM:59 weight = None; if use_weight: weight = nn.Parameter(...)
        // CPU: the module binds its checkpoint views.
        Some(Self {
            // NORM:61 weight = nn.Parameter(torch.ones(hidden_size, ...))
            // CPU: binds the norm weight.
            weight: parameter(tensors, name)?,
            variance_epsilon: eps,
        })
    }

    /// RMS normalization with the weight applied after the cast back:
    /// `self.weight * hidden_states.to(input_dtype)`.
    pub fn forward(&self, hidden_states: Operand) -> Option<Tensor> {
        // NORM:84 orig_dtype = x.dtype  (and the shape of x)
        // CPU: allocation; arena place inside a stage.
        let mut out = Tensor::empty(Code::Bf16, hidden_states.sizes());
        // NORM:85-98 rsqrt(x_f32.pow(2).mean(-1) + eps), y.to(dtype) * weight
        // RNGD vector: one Normalize row, Mul0, VRU 0x1543, 0x20b, Mul1 (0x2b).
        tensor::rms_norm(
            // NORM:98 y * weight  (the output)
            // CPU: the output view.
            out.out(),
            hidden_states,
            self.weight,
            self.variance_epsilon,
        )
        // NORM:98 return y * weight
        // CPU: the call's answer.
        .ok()?;
        // NORM:98 return y * weight
        Some(out)
    }

    /// RMS normalization with the weight applied before the cast back:
    /// `(self.weight * hidden_states).to(input_dtype)`, the weight multiplied
    /// in binary32.
    pub fn forward_wide(&self, hidden_states: Operand) -> Option<Tensor> {
        // NORM:84 orig_dtype = x.dtype  (and the shape of x)
        // CPU: allocation; arena place inside a stage.
        let mut out = Tensor::empty(Code::Bf16, hidden_states.sizes());
        // NORM:85-95 rsqrt(x_f32.pow(2).mean(-1) + eps), (y * weight).to(dtype)
        // RNGD vector: one Normalize row, Mul1 in FP32 = MID fields, BF16
        // commit.
        tensor::rms_norm_wide(
            // NORM:95 y.to(orig_dtype)  (the output)
            // CPU: the output view.
            out.out(),
            hidden_states,
            self.weight,
            self.variance_epsilon,
        )
        // NORM:95 return y.to(orig_dtype)
        // CPU: the call's answer.
        .ok()?;
        // NORM:95 return y.to(orig_dtype)
        Some(out)
    }
}

/// The scaling `rope_type` names.
#[derive(Copy, Clone, Debug)]
pub enum Scaling {
    /// `_compute_default_rope_parameters`.
    Default,
    /// Furiosa `Llama3RotaryEmbeddingOp._compute_inv_freq`.
    Llama3 {
        /// Interpolation of the long wavelengths.
        factor: f64,
        /// Lower transition frequency.
        low_freq_factor: f64,
        /// Upper transition frequency.
        high_freq_factor: f64,
        /// Context used to define the transition wavelengths.
        original_max_position_embeddings: f64,
    },
    /// `_compute_yarn_parameters`.
    Yarn {
        /// The interpolation factor.
        factor: f64,
        /// The fast correction bound.
        beta_fast: f64,
        /// The slow correction bound.
        beta_slow: f64,
        /// The context the trained frequencies cover.
        original_max_position_embeddings: f64,
        /// Whether the correction range rounds to whole dimensions.
        truncate: bool,
    },
}

/// The rotary parameters of `config.json`.
#[derive(Copy, Clone, Debug)]
pub struct Rope {
    /// The frequency base.
    pub theta: f64,
    /// The frequency scaling.
    pub scaling: Scaling,
}

impl Rope {
    /// Reads `rope_theta` and `rope_scaling` (or `rope_parameters`).
    pub fn parse(value: &Value) -> Option<Self> {
        let rope = value
            // Q2:257 rope_scaling = getattr(config, "rope_scaling", None)
            // CPU: one field of config.json.
            .get("rope_scaling")
            // Q2:257 rope_scaling  (rope_parameters of a newer config.json)
            // CPU: one field of config.json.
            .or_else(|| value.get("rope_parameters"))
            // Q2:257 rope_scaling  (None where the field holds null)
            // CPU: one comparison.
            .filter(|rope| !rope.is_null());
        // Q2:256 rope_theta = get_rope_theta(config)
        // CPU: one field of config.json.
        let theta = real(value, "rope_theta")
            // Q2:256 get_rope_theta(config)  (from rope_scaling)
            // CPU: one field of config.json.
            .or_else(|| rope.and_then(|rope| real(rope, "rope_theta")))?;
        // ROPE:762 rope_scaling.get(...)  (the rope_type)
        // CPU: one field of config.json.
        let kind = rope.and_then(|rope| {
            // ROPE:762 rope_scaling  ("rope_type")
            // CPU: one field of config.json.
            rope.get("rope_type")
                // ROPE:762 rope_scaling  ("type")
                // CPU: one field of config.json.
                .or_else(|| rope.get("type"))
                // ROPE:762 rope_scaling  (the type name)
                // CPU: one string field.
                .and_then(Value::as_str)
        });
        // ROPE:735 YaRNScalingRotaryEmbeddingOp, ROPE:659 Llama3...Op
        // CPU: one match of the rope type.
        let scaling = match (rope, kind) {
            // ROPE:735 YaRNScalingRotaryEmbeddingOp._compute_inv_freq
            // CPU: the YaRN parameters.
            (Some(rope), Some(ROPE_YARN)) => Scaling::Yarn {
                // ROPE:762 scaling_factor = rope_scaling.get("factor")
                // CPU: one field of config.json.
                factor: real(rope, "factor")?,
                // ROPE:775 beta_fast = rope_scaling.get("beta_fast", 32.0)
                // CPU: one field of config.json.
                beta_fast: real(rope, "beta_fast").unwrap_or(YARN_BETA_FAST),
                // ROPE:776 beta_slow = rope_scaling.get("beta_slow", 1.0)
                // CPU: one field of config.json.
                beta_slow: real(rope, "beta_slow").unwrap_or(YARN_BETA_SLOW),
                // ROPE:768 orig_max_position = rope_scaling.get(...)
                // CPU: one field of config.json.
                original_max_position_embeddings: real(
                    rope,
                    "original_max_position_embeddings",
                )?,
                // ROPE:785 truncate = rope_scaling.get("truncate", True)
                // CPU: one field of config.json.
                truncate: flag(rope, "truncate").unwrap_or(true),
            },
            // ROPE:659 Llama3RotaryEmbeddingOp._compute_inv_freq
            // CPU: the Llama3 parameters.
            (Some(rope), Some("llama3")) => Scaling::Llama3 {
                // ROPE:660 scaling_factor = rope_scaling.get("factor", 1.0)
                // CPU: one field of config.json.
                factor: real(rope, "factor").unwrap_or(1.0),
                // ROPE:661 low_freq_factor = rope_scaling.get(..., 1.0)
                // CPU: one field of config.json.
                low_freq_factor: real(rope, "low_freq_factor").unwrap_or(1.0),
                // ROPE:662 high_freq_factor = rope_scaling.get(..., 1.0)
                // CPU: one field of config.json.
                high_freq_factor: real(rope, "high_freq_factor").unwrap_or(1.0),
                // ROPE:659 orig_max_position = rope_scaling["original_max_..."]
                // CPU: one field of config.json.
                original_max_position_embeddings: real(
                    rope,
                    "original_max_position_embeddings",
                )?,
            },
            _ => Scaling::Default,
        };
        // Q2:256 rope_theta, Q2:257 rope_scaling
        // CPU: the parsed parameters.
        Some(Self { theta, scaling })
    }
}

/// The `XxxRotaryEmbedding` of every `transformers` decoder: the inverse
/// frequencies `rope_type` computes and their attention scaling.
pub struct RotaryEmbedding {
    inv_freq: Tensor,
    attention_scaling: f64,
}

impl RotaryEmbedding {
    /// The frequencies of a head of `dim` channels.
    pub fn new(dim: usize, rope: &Rope) -> Option<Self> {
        // ROPE:779 torch.arange(0, rotary_dim, 2)  (the half width)
        // CPU: an integer of the configuration.
        let half = dim / 2;
        // ROPE:779 base
        // CPU: a float of the configuration.
        let base = rope.theta;
        // ROPE:779 inv_freq  (rotary_dim // 2,) FP32
        // CPU: allocation at load.
        let mut inv_freq = Tensor::empty(Code::F32, &[half]);
        // ROPE:829 attention_factor
        // CPU: a float of the configuration.
        let mut attention_scaling = 1.0;
        match rope.scaling {
            Scaling::Llama3 {
                factor,
                low_freq_factor,
                high_freq_factor,
                original_max_position_embeddings,
            } => {
                // ROPE:664-687 Llama3RotaryEmbeddingOp._compute_inv_freq
                // CPU: FP32 rows at checkpoint load.
                tensor::rotary_frequencies_llama3(
                    inv_freq.out(),
                    dim,
                    base,
                    factor,
                    low_freq_factor,
                    high_freq_factor,
                    original_max_position_embeddings,
                )
                // ROPE:687 return inv_freq
                // CPU: the call's answer.
                .ok()?;
            }
            Scaling::Yarn {
                factor,
                beta_fast,
                beta_slow,
                original_max_position_embeddings,
                truncate,
            } => {
                // ROPE:366 dim  (the rotary width as a float)
                // CPU: an integer of the configuration.
                let width = f64::from(u32::try_from(dim).ok()?);
                // ROPE:366 _yarn_find_correction_dim(num_rotations, ...)
                // CPU: f64 arithmetic at load.
                let correction = |rotations: f64| {
                    (width
                        * tensor::ln64(
                            original_max_position_embeddings
                                / (rotations * 2.0 * core::f64::consts::PI),
                        ))
                        / (2.0 * tensor::ln64(base))
                };
                // ROPE:388 _yarn_find_correction_range(beta_fast, beta_slow)
                // CPU: f64 arithmetic at load.
                let (mut low, mut high) =
                    (correction(beta_fast), correction(beta_slow));
                if truncate {
                    // ROPE:388 math.floor(low), math.ceil(high)
                    // CPU: f64 arithmetic at load.
                    low = core::f64::math::floor(low);
                    high = core::f64::math::ceil(high);
                }
                // ROPE:388 max(low, 0)
                // CPU: f64 arithmetic at load.
                let low = low.max(0.0);
                // ROPE:388 min(high, dim - 1)
                // CPU: f64 arithmetic at load.
                let mut high = high.min(width - 1.0);
                if low == high {
                    // ROPE:419 if low == high: high += 0.001
                    // CPU: f64 arithmetic at load.
                    high += RAMP_FLOOR;
                }
                // ROPE:419-441 the ramp, the interpolation, the blend
                // CPU: FP32 rows at checkpoint load.
                tensor::rotary_frequencies_yarn(
                    inv_freq.out(),
                    dim,
                    base,
                    factor,
                    low,
                    high,
                )
                // ROPE:441 inv_freq
                // CPU: the call's answer.
                .ok()?;
                if factor > 1.0 {
                    // ROPE:829 attention_factor = get_mscale(factor)
                    // CPU: f64 arithmetic at load.
                    attention_scaling =
                        YARN_MSCALE * tensor::ln64(factor) + 1.0;
                }
            }
            Scaling::Default => {
                // ROPE:779 1.0 / (base ** (torch.arange(...) / rotary_dim))
                // CPU: FP32 rows at checkpoint load.
                tensor::rotary_frequencies(inv_freq.out(), dim, base).ok()?;
            }
        }
        // ROPE:780 self.register_buffer("inv_freq", inv_freq)
        // CPU: the module binds its frequencies.
        Some(Self {
            inv_freq,
            attention_scaling,
        })
    }

    /// The official initialization cache, shared by all layers with this RoPE.
    pub fn matrix_cache(&self, positions: usize) -> Option<Tensor> {
        // ROPE:267 rot.view(*rot.shape[:2], 2, 2)  ([positions, D, 2, 2])
        // CPU: allocation at load.
        let mut cache = Tensor::empty(
            Code::Bf16,
            &[positions, self.inv_freq.sizes()[0], 2, 2],
        );
        // ROPE:262-267 _make_rotary_matrix_cache(cos, sin) of t = arange(...)
        // CPU: Arange, cos and sin, BF16 multiply and copy rows at load.
        tensor::rotary_matrices(
            cache.out(),
            self.inv_freq.view(),
            self.attention_scaling,
        )
        // ROPE:267 return rot
        // CPU: the call's answer.
        .ok()?;
        // ROPE:267 return rot
        Some(cache)
    }

    /// The cosine and sine of every position of `position_ids` (`[1,
    /// positions]`), `[1, positions, dim / 2]` each.
    pub fn forward(&self, position_ids: Operand) -> Option<(Tensor, Tensor)> {
        // ROPE:280 inv_freq (rotary_dim // 2,)  (its length)
        // CPU: an extent of the frequencies.
        let half = self.inv_freq.sizes()[0];
        let shape = [1, position_ids.extents[1], half];
        // ROPE:178 rotary_matrix.to(z.dtype)  (BF16 cos)
        // CPU: allocation; arena place inside a stage.
        let mut cos_narrow = Tensor::empty(Code::Bf16, &shape);
        // ROPE:178 rotary_matrix.to(z.dtype)  (BF16 sin)
        // CPU: allocation; arena place inside a stage.
        let mut sin_narrow = Tensor::empty(Code::Bf16, &shape);
        // ROPE:298-302 einsum(t, inv_freq), cos() * scale, sin() * scale
        // RNGD dpe outer product (0x2f), FPU cos and sin, vector Mul, Convert.
        tensor::rotary_tables(
            cos_narrow.out(),
            sin_narrow.out(),
            position_ids,
            self.inv_freq.view(),
            self.attention_scaling,
        )
        // ROPE:302 cos, sin
        // CPU: the call's answer.
        .ok()?;
        // ROPE:308 return _make_rotary_matrix_cache(cos, sin)  (cos, sin)
        Some((cos_narrow, sin_narrow))
    }
}

/// Furiosa's exported rotary-matrix path for generated YaRN positions.
/// The matrix and input use BF16; the two products accumulate before the BF16
/// store.
pub fn apply_rotary_emb(
    x: Operand,
    cos: Operand,
    sin: Operand,
) -> Option<Tensor> {
    // ROPE:235 z_rot = z_rot.transpose(-2, -1).contiguous()
    // CPU: allocation; arena place inside a stage.
    let mut out = Tensor::empty(Code::Bf16, x.sizes());
    // ROPE:216-238 _make_rotary_matrix_cache(cos, sin), _apply_rotary_emb
    // RNGD vector Mul0 −sin (0x2b), DMA_W cat, DPE 2×2 bmm (0x2f), DMA_W.
    tensor::rotary_cos_sin(out.out(), x, cos, sin).ok()?;
    // ROPE:240 return z_rot
    Some(out)
}

/// `repeat_kv`: every key and value head of `[batch, heads, positions,
/// head_dim]` `groups` times, materialised as `[batch, heads * groups,
/// positions, head_dim]`.
pub fn repeat_kv(hidden_states: Operand, groups: usize) -> Option<Tensor> {
    let [batch, heads, positions, width] = [
        hidden_states.extents[0],
        hidden_states.extents[1],
        hidden_states.extents[2],
        hidden_states.extents[3],
    ];
    let grouped = [batch, heads, groups, positions, width];
    // UTILS:47 key = key.repeat_interleave(groups, -3)
    // CPU: allocation; arena place inside a stage.
    let mut out = Tensor::empty(Code::Bf16, &grouped);
    // UTILS:47 key = key.repeat_interleave(groups, -3)
    // RNGD: a broadcast axis of the Attend row (0 commands) or a dma Convert.
    tensor::copy(out.out(), hidden_states.unsqueeze(2).expand(&grouped))
        .ok()?;
    // UTILS:49 return key, value  ([B, H * groups, S, D])
    // CPU: view metadata.
    Some(out.reshaped(&[batch, heads * groups, positions, width]))
}

/// The static key and value cache of one layer: `[1, key_value_heads,
/// capacity, head_dim]` each.
pub struct Cache {
    /// The keys.
    pub keys: Tensor,
    /// The values.
    pub values: Tensor,
}

impl Cache {
    /// Zeroed keys and values of `key_value_heads` heads of `head_dim`
    /// channels over `capacity` positions.
    pub fn new(
        key_value_heads: usize,
        capacity: usize,
        head_dim: usize,
    ) -> Option<Self> {
        let shape = [1, key_value_heads, capacity, head_dim];
        // BACKEND:312 key_cache, value_cache = kv_cache
        // CPU: the cache pair of one layer.
        Some(Self {
            // BACKEND:312 key_cache  ([1, kv_heads, capacity, head_dim])
            // CPU: zeroed storage at session start.
            keys: zeros(&shape)?,
            // BACKEND:312 value_cache  ([1, kv_heads, capacity, head_dim])
            // CPU: zeroed storage at session start.
            values: zeros(&shape)?,
        })
    }

    /// `past_key_values.update(key_states, value_states, layer_idx)`: writes
    /// the step's keys and values at `cache_position` and answers every
    /// position up to `end`.
    pub fn update(
        &mut self,
        key_states: Operand,
        value_states: Operand,
        cache_position: Operand,
        end: usize,
    ) -> Option<(Operand, Operand)> {
        // BACKEND:209 and :214 self.attn_op.write_to_paged_cache(key, value)
        // RNGD dma Scatter (prefill), Convert (decode), DMA_W mode 2 at index.
        tensor::cache_update(
            // BACKEND:209 key_cache
            // CPU: the output view of the keys.
            self.keys.out(),
            // BACKEND:214 value_cache
            // CPU: the output view of the values.
            self.values.out(),
            2,
            cache_position,
            key_states,
            value_states,
        )
        // BACKEND:214 write_to_paged_cache(...)
        // CPU: the call's answer.
        .ok()?;
        // BACKEND:335 key = self.attn_op.load_from_paged_cache(...) (and value)
        // CPU: the pair of loaded views.
        Some((
            // BACKEND:335 key = load_from_paged_cache(key_cache, ...)
            // CPU: view metadata of positions 0..end.
            self.keys.view().slice(2, 0, end, 1),
            // BACKEND:345 value = load_from_paged_cache(value_cache, ...)
            // CPU: view metadata of positions 0..end.
            self.values.view().slice(2, 0, end, 1),
        ))
    }
}

/// The cache positions of one step, `past..past + tokens`.
pub fn cache_position(past: usize, tokens: usize) -> Option<Tensor> {
    // Q2:569 position_ids: torch.Tensor  (past..past + tokens)
    // CPU: allocation of the positions.
    let mut position = Tensor::empty(Code::I64, &[tokens]);
    // Q2:569 position_ids: torch.Tensor  (past..past + tokens)
    // RNGD dma Fill row (a0 = 1) of the caller's whole-forward stage.
    tensor::arange(position.out(), f64::from(u32::try_from(past).ok()?), 1.0)
        // Q2:569 position_ids
        // CPU: the call's answer.
        .ok()?;
    // Q2:569 position_ids
    Some(position)
}

/// The additive attention mask of one step, `[1, 1, positions, end]`: zero
/// where key `k` is visible to query `q` (`k <= q`, and `k > q - window`
/// for a sliding window), the smallest bfloat16 elsewhere.
pub fn attention_mask(
    cache_position: Operand,
    end: usize,
    window: Option<usize>,
) -> Option<Tensor> {
    let positions = cache_position.extents[0];
    // MASK:209 attn_bias = attn_bias.masked_fill(~causal_mask, mask_val)
    // CPU: allocation of the BF16 bias.
    let mut mask = Tensor::empty(Code::Bf16, &[1, 1, positions, end]);
    // MASK:189-209 causal tril (and sliding window) mask, masked_fill
    // RNGD vector-maps Fill, MapBinary le (sub, gt, and), Select (EXEC 0x2b).
    tensor::attention_mask(mask.out(), cache_position, window).ok()?;
    // MASK:210 return attn_score + attn_bias  (the bias the scores add)
    Some(mask)
}
