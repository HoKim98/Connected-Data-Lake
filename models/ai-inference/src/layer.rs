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
//! one `wasm_direct_core::math::op` call per reference operator, in the
//! reference order and dtypes: `nn.Linear`, `nn.Embedding`, the RMS norm,
//! the rotary embedding of `modeling_rope_utils` and its application,
//! `repeat_kv`, the static key and value cache, and the causal and
//! sliding-window masks.

use alloc::vec::Vec;

use wasm_direct_core::math::{
    kernel::{code, fold, ln64},
    op::{self, Tensor, View},
};

use crate::{
    config::{Value, flag, real},
    consts::layer::*,
    model::Tensors,
};

/// One published tensor by name.
pub fn parameter(tensors: &Tensors, name: &str) -> Option<View> {
    // LINEAR:134 F.linear(x, weight, bias)  (the bound parameter)
    // CPU: the checkpoint view of one name.
    tensors.get(name).copied()
}

/// A BF16 tensor of zeros (`torch.zeros`): one `Fill` row writes every
/// element of fresh storage.
pub fn zeros(extents: &[usize]) -> Option<Tensor> {
    // BACKEND:312 key_cache, value_cache = kv_cache  (zeroed storage)
    // CPU: allocation of the cache storage.
    let mut tensor = Tensor::empty(code::BF16, extents);
    // BACKEND:312 key_cache, value_cache = kv_cache  (zeroed storage)
    // CPU: one Fill row on the host at session start.
    op::full(tensor.out(), 0.0).ok()?;
    // BACKEND:312 the zeroed cache tensor
    Some(tensor)
}

/// `nn.Linear`: `x @ weightᵀ + bias`.
pub struct Linear {
    /// `[out, in]`.
    pub weight: View,
    /// `[out]`.
    pub bias: Option<View>,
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
    pub fn forward(&self, x: View) -> Option<Tensor> {
        // LINEAR:134 F.linear(x, weight, bias)  (the shape of x)
        // CPU: the extents of x.
        let mut shape = x.sizes().to_vec();
        // LINEAR:131 (batch_size, sequence_length, output_size)
        // CPU: the output width from the weight rows.
        *shape.last_mut()? = self.weight.extents[0];
        // LINEAR:134 F.linear(x, weight, bias)  (its BF16 output)
        // CPU: allocation; arena place inside a stage.
        let mut y = Tensor::empty(code::BF16, &shape);
        // LINEAR:134 return F.linear(x, weight, bias)
        // RNGD dpe gemm: TRF 0x141, DPE 0x27/0x2f; bias on 0x2f by VRU 0x3145.
        op::linear(y.out(), x, self.weight, self.bias).ok()?;
        // LINEAR:134 return F.linear(x, weight, bias)
        Some(y)
    }

    /// Projection kept in FP32 through the caller's activation or residual.
    pub fn forward_f32(&self, x: View) -> Option<Tensor> {
        // LINEAR:134 F.linear(x, weight, bias)  (the shape of x)
        // CPU: the extents of x.
        let mut shape = x.sizes().to_vec();
        // LINEAR:131 (batch_size, sequence_length, output_size)
        // CPU: the output width from the weight rows.
        *shape.last_mut()? = self.weight.extents[0];
        // LINEAR:134 F.linear(...) kept FP32 into MID's activation, residual
        // CPU: allocation; arena place inside a stage.
        let mut y = Tensor::empty(code::F32, &shape);
        // LINEAR:134 return F.linear(x, weight, bias)  (FP32 sums)
        // RNGD dpe gemm, FP32 commit: TRF 0x141, DPE 0x27/0x2f; WAIT.
        op::linear(y.out(), x, self.weight, self.bias).ok()?;
        // LINEAR:134 return F.linear(x, weight, bias)
        Some(y)
    }
}

/// `nn.Embedding`.
pub struct Embedding {
    /// `[vocab, hidden]`.
    pub weight: View,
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
    pub fn forward(&self, input_ids: View) -> Option<Tensor> {
        // EMBED:118 F.embedding(x, weight)  (the shape of x)
        // CPU: the extents of the ids.
        let mut shape = input_ids.sizes().to_vec();
        // EMBED:116 (batch_size, sequence_length, embedding_dim)
        // CPU: the row width from the table.
        shape.push(self.weight.extents[1]);
        // EMBED:118 F.embedding(x, weight)  (its BF16 rows)
        // CPU: allocation; arena place inside a stage.
        let mut out = Tensor::empty(code::BF16, &shape);
        // EMBED:118 return F.embedding(x, weight)
        // RNGD dma Gather: one table row per id at its entry index; WAIT.
        op::embedding(out.out(), self.weight, input_ids).ok()?;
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
    pub weight: View,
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

    /// `hidden_states * torch.rsqrt(hidden_states.pow(2).mean(-1,
    /// keepdim=True) + eps)` in binary32.
    fn normalized(&self, hidden_states: View) -> Option<Tensor> {
        // NORM:84 orig_dtype = x.dtype  (and the shape of x)
        // CPU: the extents of x.
        let shape = hidden_states.sizes();
        // NORM:87 mean(dim=-1, ...)
        // CPU: the last axis.
        let last = shape.len() - 1;
        // NORM:87 mean(dim=-1, keepdim=True)
        // CPU: the extents the mean keeps.
        let mut kept = shape.to_vec();
        kept[last] = 1;
        // NORM:85 x_f32 = x.to(torch.float32)
        // CPU: allocation; arena place inside a stage.
        let mut hidden = Tensor::empty(code::F32, shape);
        // NORM:85 x_f32 = x.to(torch.float32)
        // RNGD vector: the Normalize row's FP32 fetch, zero own commands.
        op::copy(hidden.out(), hidden_states).ok()?;
        // NORM:87 var = x_f32.pow(2).mean(dim=-1, keepdim=True)
        // CPU: allocation; arena place inside a stage.
        let mut squared = Tensor::empty(code::F32, shape);
        // NORM:87 x_f32.pow(2)
        // RNGD vector: the statistic Main's Mul0 square, EXEC 0x2b.
        op::pow_scalar(squared.out(), hidden.view(), 2.0).ok()?;
        // NORM:87 var = ... .mean(dim=-1, keepdim=True)
        // CPU: allocation; arena place inside a stage.
        let mut variance = Tensor::empty(code::F32, &kept);
        // NORM:87 var = x_f32.pow(2).mean(dim=-1, keepdim=True)
        // RNGD vector: the statistic's VRU 0x1543 total, Div ÷ width (0x2b).
        op::fold(variance.out(), squared.view(), &[last], true, fold::MEAN)
            // NORM:87 var = x_f32.pow(2).mean(dim=-1, keepdim=True)
            // CPU: the call's answer.
            .ok()?;
        // NORM:88 var + eps
        // CPU: allocation; arena place inside a stage.
        let mut shifted = Tensor::empty(code::F32, &kept);
        // NORM:88 var + eps
        // RNGD vector: the statistic's Clip Add of ε/G a slice, SRAM cells.
        op::add_scalar(
            // NORM:88 var + eps  (the output)
            // CPU: the output view.
            shifted.out(),
            // NORM:88 var
            // CPU: a view of the mean.
            variance.view(),
            self.variance_epsilon,
            1.0,
        )
        // NORM:88 var + eps
        // CPU: the call's answer.
        .ok()?;
        // NORM:88 torch.rsqrt(var + eps)
        // CPU: allocation; arena place inside a stage.
        let mut inverse = Tensor::empty(code::F32, &kept);
        // NORM:88 torch.rsqrt(var + eps); FIRST Main 0x9468
        // RNGD vector: inverse Main 0x20b, FP route 0x200060, √ and 1/x.
        op::rsqrt(inverse.out(), shifted.view()).ok()?;
        // NORM:88 y = x_f32 * torch.rsqrt(var + eps)
        // CPU: allocation; arena place inside a stage.
        let mut scaled = Tensor::empty(code::F32, shape);
        // NORM:88 y = x_f32 * torch.rsqrt(var + eps)
        // RNGD vector: the product Main's Mul0 by the inverse, EXEC 0x2b.
        op::mul(scaled.out(), hidden.view(), inverse.view()).ok()?;
        // NORM:88 y  (FP32)
        Some(scaled)
    }

    /// RMS normalization with the weight applied after the cast back:
    /// `self.weight * hidden_states.to(input_dtype)`.
    pub fn forward(&self, hidden_states: View) -> Option<Tensor> {
        // NORM:88 y = x_f32 * torch.rsqrt(var + eps)
        // RNGD vector: one Normalize row, notes in normalized.
        let scaled = self.normalized(hidden_states)?;
        // NORM:84 orig_dtype = x.dtype  (and the shape of x)
        // CPU: the extents of x.
        let shape = hidden_states.sizes();
        // NORM:97 y = y.to(orig_dtype)
        // CPU: allocation; arena place inside a stage.
        let mut narrowed = Tensor::empty(code::BF16, shape);
        // NORM:97 y = y.to(orig_dtype)
        // RNGD vector: the Normalize row's BF16 commit.
        op::copy(narrowed.out(), scaled.view()).ok()?;
        // NORM:98 return y * weight
        // CPU: allocation; arena place inside a stage.
        let mut out = Tensor::empty(code::BF16, shape);
        // NORM:98 return y * weight
        // RNGD vector: the product Main's Mul1 by the gain, EXEC 0x2b.
        op::mul(out.out(), self.weight, narrowed.view()).ok()?;
        // NORM:98 return y * weight
        Some(out)
    }

    /// RMS normalization with the weight applied before the cast back:
    /// `(self.weight * hidden_states).to(input_dtype)`, the weight multiplied
    /// in binary32.
    pub fn forward_wide(&self, hidden_states: View) -> Option<Tensor> {
        // NORM:88 y = x_f32 * torch.rsqrt(var + eps)
        // RNGD vector: one Normalize row, notes in normalized.
        let scaled = self.normalized(hidden_states)?;
        // NORM:84 orig_dtype = x.dtype  (and the shape of x)
        // CPU: the extents of x.
        let shape = hidden_states.sizes();
        // NORM:94 y = y * weight.to(torch.float32)
        // CPU: allocation; arena place inside a stage.
        let mut weighted = Tensor::empty(code::F32, shape);
        // NORM:94 y = y * weight.to(torch.float32); FIRST Main 0x9990
        // RNGD vector: the product Main's Mul1 by the gain = MID fields, 0x2b.
        op::mul(weighted.out(), self.weight, scaled.view()).ok()?;
        // NORM:95 return y.to(orig_dtype)
        // CPU: allocation; arena place inside a stage.
        let mut out = Tensor::empty(code::BF16, shape);
        // NORM:95 return y.to(orig_dtype)
        // RNGD vector: the Normalize row's BF16 commit.
        op::copy(out.out(), weighted.view()).ok()?;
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

// ROPE:664 inv_freq = super()._compute_inv_freq(base, rotary_dim)
// CPU: frequencies at checkpoint load, FP32.
fn llama3_frequencies(
    inv: View,
    factor: f64,
    low: f64,
    high: f64,
    original: f64,
) -> Option<Tensor> {
    // ROPE:664 inv_freq  (FP32 frequencies)
    // CPU: allocation at load.
    let tensor = || Tensor::empty(code::F32, inv.sizes());
    // ROPE:669 wave_len = 2 * math.pi / inv_freq  (2 * math.pi)
    // CPU: allocation at load.
    let mut numerator = tensor();
    // ROPE:669 2 * math.pi
    // CPU: one Fill row at load.
    op::full(numerator.out(), 2.0 * core::f64::consts::PI).ok()?;
    // ROPE:669 wave_len = 2 * math.pi / inv_freq
    // CPU: allocation at load.
    let mut wavelength = tensor();
    // ROPE:669 wave_len = 2 * math.pi / inv_freq
    // CPU: one FP32 divide row at load.
    op::div(wavelength.out(), numerator.view(), inv).ok()?;
    // ROPE:672 smooth = (orig_max_position / wave_len - low) / (...)
    // CPU: allocation at load.
    let mut smooth = tensor();
    // ROPE:671 if low_freq_factor != high_freq_factor:
    if low == high {
        // ROPE:676 smooth = 0
        // CPU: one Fill row at load.
        op::full(smooth.out(), 0.0).ok()?;
    } else {
        // ROPE:672 orig_max_position
        // CPU: one Fill row at load.
        op::full(numerator.out(), original).ok()?;
        // ROPE:672 orig_max_position / wave_len
        // CPU: allocation at load.
        let mut cycles = tensor();
        // ROPE:672 orig_max_position / wave_len
        // CPU: one FP32 divide row at load.
        op::div(cycles.out(), numerator.view(), wavelength.view()).ok()?;
        // ROPE:672 orig_max_position / wave_len - low_freq_factor
        // CPU: allocation at load.
        let mut shifted = tensor();
        // ROPE:672 orig_max_position / wave_len - low_freq_factor
        // CPU: one FP32 subtract row at load.
        op::sub_scalar(shifted.out(), cycles.view(), low, 1.0).ok()?;
        // ROPE:672 smooth = (...) / (high_freq_factor - low_freq_factor)
        // CPU: one FP32 divide row at load.
        op::div_scalar(smooth.out(), shifted.view(), high - low).ok()?;
    }
    // ROPE:683 inv_freq / scaling_factor
    // CPU: allocation at load.
    let mut stretched = tensor();
    // ROPE:683 inv_freq / scaling_factor
    // CPU: one FP32 divide row at load.
    op::div_scalar(stretched.out(), inv, factor).ok()?;
    // ROPE:684 (1 - smooth)
    // CPU: allocation at load.
    let mut complement = tensor();
    // ROPE:684 (1 - smooth)
    // CPU: one FP32 subtract row at load.
    op::rsub_scalar(complement.out(), smooth.view(), 1.0, 1.0).ok()?;
    // ROPE:684 (1 - smooth) * inv_freq
    // CPU: allocation at load.
    let mut first = tensor();
    // ROPE:684 (1 - smooth) * inv_freq
    // CPU: one FP32 multiply row at load.
    op::mul(first.out(), complement.view(), inv).ok()?;
    // ROPE:684 (1 - smooth) * inv_freq / scaling_factor
    // CPU: allocation at load.
    let mut first_scaled = tensor();
    // ROPE:684 (1 - smooth) * inv_freq / scaling_factor
    // CPU: one FP32 divide row at load.
    op::div_scalar(first_scaled.out(), first.view(), factor).ok()?;
    // ROPE:684 smooth * inv_freq
    // CPU: allocation at load.
    let mut second = tensor();
    // ROPE:684 smooth * inv_freq
    // CPU: one FP32 multiply row at load.
    op::mul(second.out(), smooth.view(), inv).ok()?;
    // ROPE:684 (1 - smooth) * inv_freq / scaling_factor + smooth * ...
    // CPU: allocation at load.
    let mut blend = tensor();
    // ROPE:684 (1 - smooth) * inv_freq / scaling_factor + smooth * ...
    // CPU: one FP32 add row at load.
    op::add(blend.out(), first_scaled.view(), second.view(), 1.0).ok()?;
    // ROPE:682 wave_len > low_freq_wavelen
    // CPU: allocation at load.
    let mut longer = Tensor::empty(code::BOOL8, inv.sizes());
    // ROPE:682 wave_len > low_freq_wavelen; ROPE:666 low_freq_wavelen
    // CPU: one compare row at load.
    op::gt_scalar(longer.out(), wavelength.view(), original / low).ok()?;
    // ROPE:681 torch.where(wave_len > low_freq_wavelen, ...)
    // CPU: allocation at load.
    let mut low_band = tensor();
    // ROPE:681 torch.where(wave_len > low_freq_wavelen, ...)
    // CPU: one select row at load.
    op::where_(
        // ROPE:681 torch.where(  (the output)
        // CPU: the output view.
        low_band.out(),
        // ROPE:682 wave_len > low_freq_wavelen
        // CPU: the condition's view.
        longer.view(),
        // ROPE:683 inv_freq / scaling_factor
        // CPU: the stretched frequencies' view.
        stretched.view(),
        // ROPE:684 (1 - smooth) * inv_freq / scaling_factor + …
        // CPU: the blended frequencies' view.
        blend.view(),
    )
    // ROPE:681 torch.where(…)
    // CPU: the call's answer.
    .ok()?;
    // ROPE:679 wave_len < high_freq_wavelen
    // CPU: allocation at load.
    let mut shorter = Tensor::empty(code::BOOL8, inv.sizes());
    // ROPE:679 wave_len < high_freq_wavelen; ROPE:667 high_freq_wavelen
    // CPU: one compare row at load.
    op::lt_scalar(shorter.out(), wavelength.view(), original / high).ok()?;
    // ROPE:678 new_freq = torch.where(wave_len < high_freq_wavelen, ...)
    // CPU: allocation at load.
    let mut result = tensor();
    // ROPE:678 new_freq = torch.where(wave_len < high_freq_wavelen, ...)
    // CPU: one select row at load.
    op::where_(result.out(), shorter.view(), inv, low_band.view()).ok()?;
    // ROPE:687 return new_freq
    Some(result)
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
        let half = dim / 2;
        let base = rope.theta;
        // ROPE:780 / rotary_dim
        // CPU: an integer of the configuration.
        let width = f64::from(u32::try_from(dim).ok()?);
        // ROPE:780 torch.arange(0, rotary_dim, 2, dtype=torch.float)
        // CPU: allocation at load.
        let mut steps = Tensor::empty(code::I64, &[half]);
        // ROPE:780 torch.arange(0, rotary_dim, 2, dtype=torch.float)
        // CPU: one Arange row at load.
        op::arange(steps.out(), 0.0, 2.0).ok()?;
        // ROPE:780 torch.arange(..., dtype=torch.float)  (FP32)
        // CPU: allocation at load.
        let mut exponents = Tensor::empty(code::F32, &[half]);
        // ROPE:780 torch.arange(..., dtype=torch.float)  (FP32)
        // CPU: one conversion row at load.
        op::copy(exponents.out(), steps.view()).ok()?;
        // ROPE:780 torch.arange(0, rotary_dim, 2, ...) / rotary_dim
        // CPU: allocation at load.
        let mut scaled = Tensor::empty(code::F32, &[half]);
        // ROPE:780 torch.arange(0, rotary_dim, 2, ...) / rotary_dim
        // CPU: one FP32 divide row at load.
        op::div_scalar(scaled.out(), exponents.view(), width).ok()?;
        // ROPE:779 base ** (...)  (the base)
        // CPU: allocation at load.
        let mut bases = Tensor::empty(code::F32, &[half]);
        // ROPE:779 base
        // CPU: one Fill row at load.
        op::full(bases.out(), base).ok()?;
        // ROPE:779 pos_freqs = base ** (...)
        // CPU: allocation at load.
        let mut pos_freqs = Tensor::empty(code::F32, &[half]);
        // ROPE:779 pos_freqs = base ** (torch.arange(...) / rotary_dim)
        // CPU: one FP32 power row at load.
        op::pow(pos_freqs.out(), bases.view(), scaled.view()).ok()?;
        // ROPE:782 inv_freq_extrapolation = 1.0 / pos_freqs
        // CPU: allocation at load.
        let mut reciprocal = Tensor::empty(code::F32, &[half]);
        // ROPE:782 inv_freq_extrapolation = 1.0 / pos_freqs
        // CPU: one FP32 reciprocal row at load.
        op::reciprocal(reciprocal.out(), pos_freqs.view()).ok()?;
        // ROPE:782 inv_freq_extrapolation
        // CPU: allocation at load.
        let mut extrapolation = Tensor::empty(code::F32, &[half]);
        // ROPE:782 inv_freq_extrapolation = 1.0 / pos_freqs
        // CPU: one FP32 multiply row at load.
        op::mul_scalar(extrapolation.out(), reciprocal.view(), 1.0).ok()?;
        if let Scaling::Llama3 {
            factor,
            low_freq_factor,
            high_freq_factor,
            original_max_position_embeddings,
        } = rope.scaling
        {
            // ROPE:664-687 Llama3RotaryEmbeddingOp._compute_inv_freq
            // CPU: frequencies at checkpoint load.
            return Some(Self {
                // ROPE:664-687 Llama3RotaryEmbeddingOp._compute_inv_freq
                // CPU: the scaled frequencies at load.
                inv_freq: llama3_frequencies(
                    // ROPE:664 inv_freq = super()._compute_inv_freq(…)
                    // CPU: the base frequencies' view.
                    extrapolation.view(),
                    factor,
                    low_freq_factor,
                    high_freq_factor,
                    original_max_position_embeddings,
                )?,
                attention_scaling: 1.0,
            });
        }
        let Scaling::Yarn {
            factor,
            beta_fast,
            beta_slow,
            original_max_position_embeddings,
            truncate,
        } = rope.scaling
        else {
            // ROPE:782 inv_freq_extrapolation  (the default rope type)
            // CPU: frequencies at checkpoint load.
            return Some(Self {
                inv_freq: extrapolation,
                attention_scaling: 1.0,
            });
        };
        // ROPE:783 scaling_factor * pos_freqs
        // CPU: allocation at load.
        let mut stretched = Tensor::empty(code::F32, &[half]);
        // ROPE:783 scaling_factor * pos_freqs
        // CPU: one FP32 multiply row at load.
        op::mul_scalar(stretched.out(), pos_freqs.view(), factor).ok()?;
        // ROPE:783 1.0 / (scaling_factor * pos_freqs)
        // CPU: allocation at load.
        let mut reciprocal = Tensor::empty(code::F32, &[half]);
        // ROPE:783 1.0 / (scaling_factor * pos_freqs)
        // CPU: one FP32 reciprocal row at load.
        op::reciprocal(reciprocal.out(), stretched.view()).ok()?;
        // ROPE:783 inv_freq_interpolation
        // CPU: allocation at load.
        let mut interpolation = Tensor::empty(code::F32, &[half]);
        // ROPE:783 inv_freq_interpolation = 1.0 / (scaling_factor * ...)
        // CPU: one FP32 multiply row at load.
        op::mul_scalar(interpolation.out(), reciprocal.view(), 1.0).ok()?;
        // ROPE:786 _yarn_find_correction_range(beta_fast, beta_slow, ...)
        // CPU: one f64 closure at load.
        let correction = |rotations: f64| {
            (width
                // ROPE:366 _yarn_find_correction_dim  (dim * log(...))
                // CPU: f64 arithmetic at load.
                * ln64(
                    original_max_position_embeddings
                        / (rotations * 2.0 * core::f64::consts::PI),
                ))
                // ROPE:366 _yarn_find_correction_dim  (/ (2 * math.log(base)))
                // CPU: f64 arithmetic at load.
                / (2.0 * ln64(base))
        };
        // ROPE:786 low, high = _yarn_find_correction_range(...)
        // CPU: f64 arithmetic at load.
        let (mut low, mut high) =
            // ROPE:786 low, high = _yarn_find_correction_range(...)
            // CPU: f64 arithmetic at load.
            (correction(beta_fast), correction(beta_slow));
        if truncate {
            // ROPE:388 _yarn_find_correction_range  (math.floor(low))
            // CPU: f64 arithmetic at load.
            low = core::f64::math::floor(low);
            // ROPE:388 _yarn_find_correction_range  (math.ceil(high))
            // CPU: f64 arithmetic at load.
            high = core::f64::math::ceil(high);
        }
        // ROPE:388 _yarn_find_correction_range  (max(low, 0))
        // CPU: f64 arithmetic at load.
        let low = low.max(0.0);
        // ROPE:388 _yarn_find_correction_range  (min(high, dim - 1))
        // CPU: f64 arithmetic at load.
        let mut high = high.min(width - 1.0);
        // ROPE:419 _yarn_linear_ramp_mask  (if low == high: high += 0.001)
        if low == high {
            high += RAMP_FLOOR;
        }
        // ROPE:791 _yarn_linear_ramp_mask(low, high, rotary_dim // 2, ...)
        // CPU: allocation at load.
        let mut positions = Tensor::empty(code::F32, &[half]);
        // ROPE:419 torch.arange(dim, dtype=dtype)
        // CPU: one Arange row at load.
        op::arange(positions.out(), 0.0, 1.0).ok()?;
        // ROPE:419 torch.arange(dim) - low
        // CPU: allocation at load.
        let mut shifted = Tensor::empty(code::F32, &[half]);
        // ROPE:419 torch.arange(dim) - low
        // CPU: one FP32 subtract row at load.
        op::sub_scalar(shifted.out(), positions.view(), low, 1.0).ok()?;
        // ROPE:419 (torch.arange(dim) - low) / (high - low)
        // CPU: allocation at load.
        let mut linear = Tensor::empty(code::F32, &[half]);
        // ROPE:419 (torch.arange(dim) - low) / (high - low)
        // CPU: one FP32 divide row at load.
        op::div_scalar(linear.out(), shifted.view(), high - low).ok()?;
        // ROPE:419 torch.clamp(linear_func, 0, 1)
        // CPU: allocation at load.
        let mut ramp = Tensor::empty(code::F32, &[half]);
        // ROPE:419 ramp_func = torch.clamp(linear_func, 0, 1)
        // CPU: one clamp row at load.
        op::clamp(ramp.out(), linear.view(), Some(0.0), Some(1.0)).ok()?;
        // ROPE:790 inv_freq_mask = (1 - _yarn_linear_ramp_mask(...)) * ...
        // CPU: allocation at load.
        let mut extrapolation_factor = Tensor::empty(code::F32, &[half]);
        // ROPE:790 inv_freq_mask = (1 - _yarn_linear_ramp_mask(...)) * ...
        // CPU: one FP32 subtract row at load.
        op::rsub_scalar(extrapolation_factor.out(), ramp.view(), 1.0, 1.0)
            // ROPE:790 inv_freq_mask
            // CPU: the call's answer.
            .ok()?;
        // ROPE:794 (1 - inv_freq_mask)
        // CPU: allocation at load.
        let mut complement = Tensor::empty(code::F32, &[half]);
        // ROPE:794 (1 - inv_freq_mask)
        // CPU: one FP32 subtract row at load.
        op::rsub_scalar(
            // ROPE:794 (1 - inv_freq_mask)  (the output)
            // CPU: the output view.
            complement.out(),
            // ROPE:794 inv_freq_mask
            // CPU: a view of the mask.
            extrapolation_factor.view(),
            1.0,
            1.0,
        )
        // ROPE:794 (1 - inv_freq_mask)
        // CPU: the call's answer.
        .ok()?;
        // ROPE:794 inv_freq_interpolation * (1 - inv_freq_mask)
        // CPU: allocation at load.
        let mut first = Tensor::empty(code::F32, &[half]);
        // ROPE:794 inv_freq_interpolation * (1 - inv_freq_mask)
        // CPU: one FP32 multiply row at load.
        op::mul(first.out(), interpolation.view(), complement.view()).ok()?;
        // ROPE:795 inv_freq_extrapolation * inv_freq_mask
        // CPU: allocation at load.
        let mut second = Tensor::empty(code::F32, &[half]);
        // ROPE:795 inv_freq_extrapolation * inv_freq_mask
        // CPU: one FP32 multiply row at load.
        op::mul(
            // ROPE:795 inv_freq_extrapolation * inv_freq_mask  (the output)
            // CPU: the output view.
            second.out(),
            // ROPE:795 inv_freq_extrapolation
            // CPU: a view of the frequencies.
            extrapolation.view(),
            // ROPE:795 inv_freq_mask
            // CPU: a view of the mask.
            extrapolation_factor.view(),
        )
        // ROPE:795 inv_freq_extrapolation * inv_freq_mask
        // CPU: the call's answer.
        .ok()?;
        // ROPE:793 inv_freq = inv_freq_interpolation * (1 - mask) + ...
        // CPU: allocation at load.
        let mut inv_freq = Tensor::empty(code::F32, &[half]);
        // ROPE:793 inv_freq = inv_freq_interpolation * (1 - mask) + ...
        // CPU: one FP32 add row at load.
        op::add(inv_freq.out(), first.view(), second.view(), 1.0).ok()?;
        // ROPE:829 mscale = float(_yarn_get_mscale(scaling_factor) * ...)
        let attention_scaling = if factor <= 1.0 {
            1.0
        } else {
            // ROPE:441 _yarn_get_mscale: 0.1 * mscale * math.log(scale) + 1.0
            // CPU: f64 arithmetic at load.
            YARN_MSCALE * ln64(factor) + 1.0
        };
        // ROPE:797 return inv_freq  (with ROPE:829 mscale)
        // CPU: the frequencies and their scale.
        Some(Self {
            inv_freq,
            attention_scaling,
        })
    }

    /// The official initialization cache, shared by all layers with this RoPE.
    pub fn matrix_cache(&self, positions: usize) -> Option<Tensor> {
        // ROPE:298 t = torch.arange(max_position_embeddings, ...)
        // CPU: allocation at load.
        let mut indices = Tensor::empty(code::I64, &[positions]);
        // ROPE:298 t = torch.arange(max_position_embeddings, ...)
        // CPU: one Arange row at load.
        op::arange(indices.out(), 0.0, 1.0).ok()?;
        // ROPE:299 freqs = torch.einsum("i,j -> ij", t, inv_freq)
        // CPU: cos and sin rows at load, notes in forward.
        let (cos, sin) = self.forward(indices.view().unsqueeze(0))?;
        // ROPE:266 -sin
        // CPU: allocation at load.
        let mut negative = Tensor::empty(code::BF16, sin.sizes());
        // ROPE:266 -sin
        // CPU: one BF16 multiply row at load.
        op::mul_scalar(negative.out(), sin.view(), -1.0).ok()?;
        // ROPE:262 cos = cos.unsqueeze(-1)
        // CPU: view metadata.
        let c = cos.view().select(0, 0).unsqueeze(2);
        // ROPE:263 sin = sin.unsqueeze(-1)
        // CPU: view metadata.
        let s = sin.view().select(0, 0).unsqueeze(2);
        // ROPE:266 -sin  (unsqueezed)
        // CPU: view metadata.
        let n = negative.view().select(0, 0).unsqueeze(2);
        // ROPE:266 rot = torch.cat((cos, -sin, sin, cos), dim=-1)
        let mut cache =
            // ROPE:266 rot = torch.cat((cos, -sin, sin, cos), dim=-1)
            // CPU: allocation at load.
            Tensor::empty(code::BF16, &[positions, c.extents[1], 4]);
        // ROPE:266 rot = torch.cat((cos, -sin, sin, cos), dim=-1)
        // CPU: one concatenation row at load.
        op::cat(cache.out(), &[c, n, s, c], 2).ok()?;
        // ROPE:267 return rot.view(*rot.shape[:2], 2, 2)
        // CPU: view metadata.
        Some(cache.reshaped(&[positions, c.extents[1], 2, 2]))
    }

    /// The cosine and sine of every position of `position_ids` (`[1,
    /// positions]`), `[1, positions, dim / 2]` each.
    pub fn forward(&self, position_ids: View) -> Option<(Tensor, Tensor)> {
        // ROPE:280 inv_freq (rotary_dim // 2,)  (its length)
        // CPU: an extent of the frequencies.
        let half = self.inv_freq.sizes()[0];
        let positions = position_ids.extents[1];
        // ROPE:299 torch.einsum("i,j -> ij", t, inv_freq)  ([1, D, 1])
        // CPU: view metadata.
        let inv_freq_expanded = self.inv_freq.view().view(&[1, half, 1]);
        // ROPE:298 t = torch.arange(..., dtype=torch.float)  (positions)
        let mut position_ids_expanded =
            // ROPE:298 t  (FP32 positions)
            // CPU: allocation; arena place inside a stage.
            Tensor::empty(code::F32, &[1, 1, positions]);
        // ROPE:298 t  (FP32 positions)
        // RNGD vector: I64 to FP32 Convert, EXEC 0x2b; WAIT.
        op::copy(position_ids_expanded.out(), position_ids.unsqueeze(1))
            // ROPE:298 t
            // CPU: the call's answer.
            .ok()?;
        // ROPE:299 freqs = torch.einsum("i,j -> ij", t, inv_freq)
        // CPU: allocation; arena place inside a stage.
        let mut product = Tensor::empty(code::F32, &[1, half, positions]);
        // ROPE:299 freqs = torch.einsum("i,j -> ij", t, inv_freq)
        // RNGD vector: depth-one FP32 outer product, EXEC 0x2b; WAIT.
        op::matmul(
            // ROPE:299 freqs  (the output)
            // CPU: the output view.
            product.out(),
            inv_freq_expanded,
            // ROPE:299 t
            // CPU: a view of the positions.
            position_ids_expanded.view(),
        )
        // ROPE:299 torch.einsum(...)
        // CPU: the call's answer.
        .ok()?;
        // ROPE:299 freqs  ([1, positions, D])
        // CPU: view metadata.
        let emb = product.view().transpose(1, 2);
        let shape = [1, positions, half];
        // ROPE:301 cos = freqs.cos()
        // CPU: allocation; arena place inside a stage.
        let mut cosine = Tensor::empty(code::F32, &shape);
        // ROPE:301 cos = freqs.cos()
        // RNGD vector: range reduction, FPU COS, EXEC 0x2b; WAIT.
        op::cos(cosine.out(), emb).ok()?;
        // ROPE:305 cos *= mscale
        // CPU: allocation; arena place inside a stage.
        let mut cos = Tensor::empty(code::F32, &shape);
        // ROPE:305 cos *= mscale
        // RNGD vector: EXEC 0x2b MapBinary mul; WAIT.
        op::mul_scalar(cos.out(), cosine.view(), self.attention_scaling)
            // ROPE:305 cos *= mscale
            // CPU: the call's answer.
            .ok()?;
        // ROPE:302 sin = freqs.sin()
        // CPU: allocation; arena place inside a stage.
        let mut sine = Tensor::empty(code::F32, &shape);
        // ROPE:302 sin = freqs.sin()
        // RNGD vector: range reduction, FPU SIN, EXEC 0x2b; WAIT.
        op::sin(sine.out(), emb).ok()?;
        // ROPE:306 sin *= mscale
        // CPU: allocation; arena place inside a stage.
        let mut sin = Tensor::empty(code::F32, &shape);
        // ROPE:306 sin *= mscale
        // RNGD vector: EXEC 0x2b MapBinary mul; WAIT.
        op::mul_scalar(sin.out(), sine.view(), self.attention_scaling).ok()?;
        // ROPE:178 rotary_matrix.to(z.dtype)  (BF16 cos)
        // CPU: allocation; arena place inside a stage.
        let mut cos_narrow = Tensor::empty(code::BF16, &shape);
        // ROPE:178 rotary_matrix.to(z.dtype)  (BF16 cos)
        // RNGD vector: FP32 to BF16 Convert, EXEC 0x2b; WAIT.
        op::copy(cos_narrow.out(), cos.view()).ok()?;
        // ROPE:178 rotary_matrix.to(z.dtype)  (BF16 sin)
        // CPU: allocation; arena place inside a stage.
        let mut sin_narrow = Tensor::empty(code::BF16, &shape);
        // ROPE:178 rotary_matrix.to(z.dtype)  (BF16 sin)
        // RNGD vector: FP32 to BF16 Convert, EXEC 0x2b; WAIT.
        op::copy(sin_narrow.out(), sin.view()).ok()?;
        // ROPE:308 return _make_rotary_matrix_cache(cos, sin)  (cos, sin)
        Some((cos_narrow, sin_narrow))
    }
}

/// Furiosa's exported rotary-matrix path for generated YaRN positions.
/// The matrix and input use BF16; the two products accumulate before the BF16
/// store.
pub fn apply_rotary_emb(x: View, cos: View, sin: View) -> Option<Tensor> {
    // ROPE:256 (max_position_embeddings, rotary_dim // 2)  (extents)
    // CPU: extents of cos.
    let [batch, positions, pairs] =
        [cos.extents[0], cos.extents[1], cos.extents[2]];
    // ROPE:266 -sin
    // CPU: allocation; arena place inside a stage.
    let mut negative = Tensor::empty(code::BF16, sin.sizes());
    // ROPE:266 -sin
    // RNGD vector: EXEC 0x2b Mul0 by -1; WAIT.
    op::mul_scalar(negative.out(), sin, -1.0).ok()?;
    // ROPE:266 torch.cat((cos, -sin, ...))  (the first row)
    // CPU: allocation; arena place inside a stage.
    let mut first = Tensor::empty(code::BF16, &[batch, positions, pairs, 2]);
    // ROPE:266 torch.cat((cos, -sin, ...), dim=-1)  (the first row)
    // RNGD DMA_W: one copy per column; WAIT.
    op::cat(
        // ROPE:266 torch.cat((cos, -sin, ...))  (the output)
        // CPU: the output view.
        first.out(),
        // ROPE:262,266 cos.unsqueeze(-1), -sin
        // CPU: the column views.
        &[cos.unsqueeze(3), negative.view().unsqueeze(3)],
        3,
    )
    // ROPE:266 torch.cat((cos, -sin, ...), dim=-1)
    // CPU: the call's answer.
    .ok()?;
    // ROPE:266 torch.cat((..., sin, cos), dim=-1)  (the second row)
    // CPU: allocation; arena place inside a stage.
    let mut second = Tensor::empty(code::BF16, &[batch, positions, pairs, 2]);
    // ROPE:266 torch.cat((..., sin, cos), dim=-1)  (the second row)
    // RNGD DMA_W: one copy per column; WAIT.
    op::cat(second.out(), &[sin.unsqueeze(3), cos.unsqueeze(3)], 3).ok()?;
    // ROPE:267 rot.view(*rot.shape[:2], 2, 2)
    let mut matrices =
        // ROPE:267 rot.view(*rot.shape[:2], 2, 2)
        // CPU: allocation; arena place inside a stage.
        Tensor::empty(code::BF16, &[batch, positions, pairs, 2, 2]);
    // ROPE:266 rot = torch.cat((cos, -sin, sin, cos), dim=-1)
    // RNGD DMA_W: one copy per row; WAIT.
    op::cat(
        // ROPE:267 rot.view(*rot.shape[:2], 2, 2)  (the output)
        // CPU: the output view.
        matrices.out(),
        // ROPE:266 torch.cat((cos, -sin, sin, cos), dim=-1)
        // CPU: the two rows' views.
        &[first.view().unsqueeze(3), second.view().unsqueeze(3)],
        3,
    )
    // ROPE:266 torch.cat((cos, -sin, sin, cos), dim=-1)
    // CPU: the call's answer.
    .ok()?;
    // ROPE:205 torch.bmm(rot_new, z_new)  (the export branch)
    // RNGD: the rows of rotary::apply_rotary_emb.
    let rotated = crate::rotary::apply_rotary_emb(
        // ROPE:202 z_new = z.transpose(-2, -3).transpose(-1, -2)…
        // CPU: view metadata.
        x.transpose(1, 2),
        // ROPE:200 rot_new = rotary_matrix.reshape([-1, 2, 2])
        // CPU: the matrices' view.
        matrices.view(),
        false,
    )?;
    // ROPE:235 z_rot = z_rot.transpose(-2, -1).contiguous()
    // CPU: allocation; arena place inside a stage.
    let mut out = Tensor::empty(code::BF16, x.sizes());
    // ROPE:238 z_rot = z_rot.reshape(*z_rot.shape[:-2], -1)
    // RNGD DMA_W: one strided copy descriptor; WAIT.
    op::copy(out.out(), rotated.view().transpose(1, 2)).ok()?;
    // ROPE:240 return z_rot
    Some(out)
}

/// `repeat_kv`: every key and value head of `[batch, heads, positions,
/// head_dim]` `groups` times, materialised as `[batch, heads * groups,
/// positions, head_dim]`.
pub fn repeat_kv(hidden_states: View, groups: usize) -> Option<Tensor> {
    let [batch, heads, positions, width] = [
        hidden_states.extents[0],
        hidden_states.extents[1],
        hidden_states.extents[2],
        hidden_states.extents[3],
    ];
    let grouped = [batch, heads, groups, positions, width];
    // UTILS:47 key = key.repeat_interleave(groups, -3)
    // CPU: allocation; arena place inside a stage.
    let mut out = Tensor::empty(code::BF16, &grouped);
    // UTILS:47 key = key.repeat_interleave(groups, -3)
    // RNGD: a broadcast axis of the reading row; own bucket: one dma Convert.
    op::copy(out.out(), hidden_states.unsqueeze(2).expand(&grouped)).ok()?;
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
        key_states: View,
        value_states: View,
        cache_position: View,
        end: usize,
    ) -> Option<(View, View)> {
        // BACKEND:209 self.attn_op.write_to_paged_cache(key_to_write, ...)
        // RNGD dma Scatter (prefill), Convert at the entry index (decode).
        op::index_copy(self.keys.out(), 2, cache_position, key_states).ok()?;
        // BACKEND:214 self.attn_op.write_to_paged_cache(value_to_write, ...)
        // RNGD dma Scatter (prefill), Convert at the entry index (decode).
        op::index_copy(self.values.out(), 2, cache_position, value_states)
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
    let mut position = Tensor::empty(code::I64, &[tokens]);
    // Q2:569 position_ids: torch.Tensor  (past..past + tokens)
    // CPU: one Arange row on the host.
    op::arange(position.out(), f64::from(u32::try_from(past).ok()?), 1.0)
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
    cache_position: View,
    end: usize,
    window: Option<usize>,
) -> Option<Tensor> {
    let positions = cache_position.extents[0];
    // MASK:202 L, S = attn_score.shape[-2:]  (key positions 0..S)
    // CPU: allocation of the key indices.
    let mut kv_idx = Tensor::empty(code::I64, &[end]);
    // MASK:203 torch.ones((L, S), dtype=torch.bool).tril(diagonal=0)
    // CPU: one Arange row of the key indices on the host.
    op::arange(kv_idx.out(), 0.0, 1.0).ok()?;
    // MASK:205 tril(diagonal=0)  (query positions as rows)
    // CPU: view metadata.
    let q_idx = cache_position.unsqueeze(1);
    // MASK:205 tril(diagonal=0)  (key positions as columns)
    // CPU: view metadata.
    let kv = kv_idx.view().unsqueeze(0);
    // MASK:203 causal_mask = torch.ones((L, S), dtype=torch.bool)
    // CPU: allocation of the Bool8 mask.
    let mut allowed = Tensor::empty(code::BOOL8, &[positions, end]);
    // MASK:205 causal_mask = ... .tril(diagonal=0)
    // CPU: one compare row on the host.
    op::le(allowed.out(), kv, q_idx).ok()?;
    // MASK:189 window_size  (a sliding window of the mask)
    // CPU: a branch of the configuration.
    if let Some(window) = window {
        // MASK:194 sw_mask = _generate_sliding_window_mask(L, S, ...)
        // CPU: allocation of the window floor.
        let mut floor = Tensor::empty(code::I64, &[positions, 1]);
        // MASK:194 _generate_sliding_window_mask(L, S, window_size, ...)
        // CPU: one subtract row on the host.
        op::sub_scalar(
            // MASK:194 sw_mask  (the floor of each query)
            // CPU: the output view.
            floor.out(),
            q_idx,
            // MASK:194 window_size
            // CPU: an integer of the configuration.
            f64::from(u32::try_from(window).ok()?),
            1.0,
        )
        // MASK:194 _generate_sliding_window_mask(...)
        // CPU: the call's answer.
        .ok()?;
        // MASK:194 sw_mask  (keys past the floor)
        // CPU: allocation of the Bool8 window mask.
        let mut recent = Tensor::empty(code::BOOL8, &[positions, end]);
        // MASK:194 sw_mask = _generate_sliding_window_mask(L, S, ...)
        // CPU: one compare row on the host.
        op::gt(recent.out(), kv, floor.view()).ok()?;
        // MASK:195 attn_bias.masked_fill(~sw_mask, mask_value)
        // CPU: allocation of the joined Bool8 mask.
        let mut both = Tensor::empty(code::BOOL8, &[positions, end]);
        // MASK:195 causal and window masks together
        // CPU: one and row on the host.
        op::bitwise_and(both.out(), allowed.view(), recent.view()).ok()?;
        allowed = both;
    }
    // MASK:209 attn_bias = attn_bias.masked_fill(~causal_mask, mask_val)
    // CPU: allocation of the BF16 bias.
    let mut mask = Tensor::empty(code::BF16, &[1, 1, positions, end]);
    // MASK:209 attn_bias.masked_fill(~causal_mask, mask_val)
    // CPU: one select row on the host.
    op::where_scalars(
        // MASK:209 attn_bias  (BF16 zeros and mask_value)
        // CPU: the output view.
        mask.out(),
        // MASK:209 ~causal_mask  ([1, 1, L, S])
        // CPU: view metadata.
        allowed.view().view(&[1, 1, positions, end]),
        0.0,
        MASKED,
    )
    // MASK:209 masked_fill(...)
    // CPU: the call's answer.
    .ok()?;
    // MASK:210 return attn_score + attn_bias  (the bias the scores add)
    Some(mask)
}
