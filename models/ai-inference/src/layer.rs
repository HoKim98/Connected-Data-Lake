//! The building blocks every decoder of the `transformers` family repeats,
//! one `wasm_direct_core::math::op` call per reference operator, in the
//! reference order and dtypes: `nn.Linear`, `nn.Embedding`, the RMS norm,
//! the rotary embedding of `modeling_rope_utils` and its application,
//! `repeat_kv`, the static key and value cache, and the causal and
//! sliding-window masks.

use alloc::vec::Vec;

use wasm_direct_core::math::{
    kernel::{code, ln64},
    op::{self, Tensor, View},
};

use crate::{
    config::{Value, flag, real},
    consts::layer::*,
    model::Tensors,
};

/// One published tensor by name.
pub fn parameter(tensors: &Tensors, name: &str) -> Option<View> {
    tensors.get(name).copied()
}

/// A BF16 tensor of zeros (`torch.zeros`): one `Fill` row writes every
/// element of fresh storage.
pub fn zeros(extents: &[usize]) -> Option<Tensor> {
    let mut tensor = Tensor::empty(code::BF16, extents);
    op::full(tensor.out(), 0.0).ok()?;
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
            Some(parameter(tensors, &alloc::format!("{name}.bias"))?)
        } else {
            None
        };
        Some(Self {
            weight: parameter(tensors, &alloc::format!("{name}.weight"))?,
            bias,
        })
    }

    /// `F.linear(x, weight, bias)`.
    pub fn forward(&self, x: View) -> Option<Tensor> {
        let mut shape = x.sizes().to_vec();
        *shape.last_mut()? = self.weight.extents[0];
        let mut y = Tensor::empty(code::BF16, &shape);
        op::linear(y.out(), x, self.weight, self.bias).ok()?;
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
        Some(Self {
            weight: parameter(tensors, &alloc::format!("{name}.weight"))?,
        })
    }

    /// The rows of `input_ids` (any shape of integer ids), one hidden row
    /// each.
    pub fn forward(&self, input_ids: View) -> Option<Tensor> {
        let mut shape = input_ids.sizes().to_vec();
        shape.push(self.weight.extents[1]);
        let mut out = Tensor::empty(code::BF16, &shape);
        op::embedding(out.out(), self.weight, input_ids).ok()?;
        Some(out)
    }
}

/// The input ids of one step as `[1, tokens]` 64-bit integers.
pub fn input_ids(tokens: &[usize]) -> Option<Tensor> {
    let ids = tokens
        .iter()
        .map(|&token| i64::try_from(token).ok())
        .collect::<Option<Vec<_>>>()?;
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
        Some(Self {
            weight: parameter(tensors, name)?,
            variance_epsilon: eps,
        })
    }

    /// `hidden_states * torch.rsqrt(hidden_states.pow(2).mean(-1,
    /// keepdim=True) + eps)` in binary32.
    fn normalized(&self, hidden_states: View) -> Option<Tensor> {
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
        Some(scaled)
    }

    /// RMS normalization with the weight applied after the cast back:
    /// `self.weight * hidden_states.to(input_dtype)`.
    pub fn forward(&self, hidden_states: View) -> Option<Tensor> {
        let scaled = self.normalized(hidden_states)?;
        let shape = hidden_states.sizes();
        let mut narrowed = Tensor::empty(code::BF16, shape);
        op::copy(narrowed.out(), scaled.view()).ok()?;
        let mut out = Tensor::empty(code::BF16, shape);
        op::mul(out.out(), self.weight, narrowed.view()).ok()?;
        Some(out)
    }

    /// RMS normalization with the weight applied before the cast back:
    /// `(self.weight * hidden_states).to(input_dtype)`, the weight multiplied
    /// in binary32.
    pub fn forward_wide(&self, hidden_states: View) -> Option<Tensor> {
        let scaled = self.normalized(hidden_states)?;
        let shape = hidden_states.sizes();
        let mut weighted = Tensor::empty(code::F32, shape);
        op::mul(weighted.out(), self.weight, scaled.view()).ok()?;
        let mut out = Tensor::empty(code::BF16, shape);
        op::copy(out.out(), weighted.view()).ok()?;
        Some(out)
    }
}

/// The scaling `rope_type` names.
#[derive(Copy, Clone, Debug)]
pub enum Scaling {
    /// `_compute_default_rope_parameters`.
    Default,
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
            .get("rope_scaling")
            .or_else(|| value.get("rope_parameters"))
            .filter(|rope| !rope.is_null());
        let theta = real(value, "rope_theta")
            .or_else(|| rope.and_then(|rope| real(rope, "rope_theta")))?;
        let kind = rope.and_then(|rope| {
            rope.get("rope_type")
                .or_else(|| rope.get("type"))
                .and_then(Value::as_str)
        });
        let scaling = match (rope, kind) {
            (Some(rope), Some(ROPE_YARN)) => Scaling::Yarn {
                factor: real(rope, "factor")?,
                beta_fast: real(rope, "beta_fast").unwrap_or(YARN_BETA_FAST),
                beta_slow: real(rope, "beta_slow").unwrap_or(YARN_BETA_SLOW),
                original_max_position_embeddings: real(
                    rope,
                    "original_max_position_embeddings",
                )?,
                truncate: flag(rope, "truncate").unwrap_or(true),
            },
            _ => Scaling::Default,
        };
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
        let half = dim / 2;
        let base = rope.theta;
        let width = f64::from(u32::try_from(dim).ok()?);
        // pos_freqs = base ** (torch.arange(0, dim, 2).to(dtype=torch.float)
        // / dim)
        let mut steps = Tensor::empty(code::I64, &[half]);
        op::arange(steps.out(), 0.0, 2.0).ok()?;
        let mut exponents = Tensor::empty(code::F32, &[half]);
        op::copy(exponents.out(), steps.view()).ok()?;
        let mut scaled = Tensor::empty(code::F32, &[half]);
        op::div_scalar(scaled.out(), exponents.view(), width).ok()?;
        let mut bases = Tensor::empty(code::F32, &[half]);
        op::full(bases.out(), base).ok()?;
        let mut pos_freqs = Tensor::empty(code::F32, &[half]);
        op::pow(pos_freqs.out(), bases.view(), scaled.view()).ok()?;
        // inv_freq_extrapolation = 1.0 / pos_freqs
        let mut reciprocal = Tensor::empty(code::F32, &[half]);
        op::reciprocal(reciprocal.out(), pos_freqs.view()).ok()?;
        let mut extrapolation = Tensor::empty(code::F32, &[half]);
        op::mul_scalar(extrapolation.out(), reciprocal.view(), 1.0).ok()?;
        let Scaling::Yarn {
            factor,
            beta_fast,
            beta_slow,
            original_max_position_embeddings,
            truncate,
        } = rope.scaling
        else {
            return Some(Self {
                inv_freq: extrapolation,
                attention_scaling: 1.0,
            });
        };
        // inv_freq_interpolation = 1.0 / (factor * pos_freqs)
        let mut stretched = Tensor::empty(code::F32, &[half]);
        op::mul_scalar(stretched.out(), pos_freqs.view(), factor).ok()?;
        let mut reciprocal = Tensor::empty(code::F32, &[half]);
        op::reciprocal(reciprocal.out(), stretched.view()).ok()?;
        let mut interpolation = Tensor::empty(code::F32, &[half]);
        op::mul_scalar(interpolation.out(), reciprocal.view(), 1.0).ok()?;
        // low, high = find_correction_range(beta_fast, beta_slow, dim, base,
        // original_max_position_embeddings, truncate)
        let correction = |rotations: f64| {
            (width
                * ln64(
                    original_max_position_embeddings
                        / (rotations * 2.0 * core::f64::consts::PI),
                ))
                / (2.0 * ln64(base))
        };
        let (mut low, mut high) =
            (correction(beta_fast), correction(beta_slow));
        if truncate {
            low = core::f64::math::floor(low);
            high = core::f64::math::ceil(high);
        }
        let low = low.max(0.0);
        let mut high = high.min(width - 1.0);
        // linear_ramp_factor(low, high, dim // 2)
        if low == high {
            high += RAMP_FLOOR;
        }
        let mut positions = Tensor::empty(code::F32, &[half]);
        op::arange(positions.out(), 0.0, 1.0).ok()?;
        let mut shifted = Tensor::empty(code::F32, &[half]);
        op::sub_scalar(shifted.out(), positions.view(), low, 1.0).ok()?;
        let mut linear = Tensor::empty(code::F32, &[half]);
        op::div_scalar(linear.out(), shifted.view(), high - low).ok()?;
        let mut ramp = Tensor::empty(code::F32, &[half]);
        op::clamp(ramp.out(), linear.view(), Some(0.0), Some(1.0)).ok()?;
        // inv_freq_extrapolation_factor = 1 - ramp
        let mut extrapolation_factor = Tensor::empty(code::F32, &[half]);
        op::rsub_scalar(extrapolation_factor.out(), ramp.view(), 1.0, 1.0)
            .ok()?;
        // inv_freq = interpolation * (1 - extrapolation_factor) +
        // extrapolation * extrapolation_factor
        let mut complement = Tensor::empty(code::F32, &[half]);
        op::rsub_scalar(
            complement.out(),
            extrapolation_factor.view(),
            1.0,
            1.0,
        )
        .ok()?;
        let mut first = Tensor::empty(code::F32, &[half]);
        op::mul(first.out(), interpolation.view(), complement.view()).ok()?;
        let mut second = Tensor::empty(code::F32, &[half]);
        op::mul(
            second.out(),
            extrapolation.view(),
            extrapolation_factor.view(),
        )
        .ok()?;
        let mut inv_freq = Tensor::empty(code::F32, &[half]);
        op::add(inv_freq.out(), first.view(), second.view(), 1.0).ok()?;
        // attention_factor = get_mscale(factor) = 0.1 * log(factor) + 1.0
        let attention_scaling = if factor <= 1.0 {
            1.0
        } else {
            YARN_MSCALE * ln64(factor) + 1.0
        };
        Some(Self {
            inv_freq,
            attention_scaling,
        })
    }

    /// The cosine and sine of every position of `position_ids` (`[1,
    /// positions]`), `[1, positions, dim / 2]` each.
    pub fn forward(&self, position_ids: View) -> Option<(Tensor, Tensor)> {
        let half = self.inv_freq.sizes()[0];
        let positions = position_ids.extents[1];
        // inv_freq[None, :, None].float().expand(position_ids.shape[0], -1, 1)
        let inv_freq_expanded = self.inv_freq.view().view(&[1, half, 1]);
        // position_ids[:, None, :].float()
        let mut position_ids_expanded =
            Tensor::empty(code::F32, &[1, 1, positions]);
        op::copy(position_ids_expanded.out(), position_ids.unsqueeze(1))
            .ok()?;
        // freqs = (inv_freq_expanded.float() @
        // position_ids_expanded.float()).transpose(1, 2)
        let mut product = Tensor::empty(code::F32, &[1, half, positions]);
        op::matmul(
            product.out(),
            inv_freq_expanded,
            position_ids_expanded.view(),
        )
        .ok()?;
        let emb = product.view().transpose(1, 2);
        let shape = [1, positions, half];
        // cos = emb.cos() * self.attention_scaling; sin = emb.sin() *
        // self.attention_scaling
        let mut cosine = Tensor::empty(code::F32, &shape);
        op::cos(cosine.out(), emb).ok()?;
        let mut cos = Tensor::empty(code::F32, &shape);
        op::mul_scalar(cos.out(), cosine.view(), self.attention_scaling)
            .ok()?;
        let mut sine = Tensor::empty(code::F32, &shape);
        op::sin(sine.out(), emb).ok()?;
        let mut sin = Tensor::empty(code::F32, &shape);
        op::mul_scalar(sin.out(), sine.view(), self.attention_scaling).ok()?;
        // cos.to(x.dtype), sin.to(x.dtype)
        let mut cos_narrow = Tensor::empty(code::BF16, &shape);
        op::copy(cos_narrow.out(), cos.view()).ok()?;
        let mut sin_narrow = Tensor::empty(code::BF16, &shape);
        op::copy(sin_narrow.out(), sin.view()).ok()?;
        Some((cos_narrow, sin_narrow))
    }
}

/// `_apply_rotary_emb` over `[batch, heads, positions, head_dim]` with `cos`
/// and `sin` unsqueezed at the head axis: `cat(first * cos - second * sin,
/// second * cos + first * sin)`.
pub fn apply_rotary_emb(x: View, cos: View, sin: View) -> Option<Tensor> {
    let shape = x.sizes();
    let width = shape[3];
    let cos = cos.unsqueeze(1);
    let sin = sin.unsqueeze(1);
    // first_half, second_half = torch.chunk(x, 2, dim=-1)
    let first_half = x.slice(3, 0, width / 2, 1);
    let second_half = x.slice(3, width / 2, width, 1);
    let half = first_half.sizes();
    let product = |a: View, b: View| -> Option<Tensor> {
        let mut out = Tensor::empty(code::BF16, half);
        op::mul(out.out(), a, b).ok()?;
        Some(out)
    };
    // first_ = first_half * cos - second_half * sin
    let (a, b) = (product(first_half, cos)?, product(second_half, sin)?);
    let mut first = Tensor::empty(code::BF16, half);
    op::sub(first.out(), a.view(), b.view(), 1.0).ok()?;
    // second_ = second_half * cos + first_half * sin
    let (a, b) = (product(second_half, cos)?, product(first_half, sin)?);
    let mut second = Tensor::empty(code::BF16, half);
    op::add(second.out(), a.view(), b.view(), 1.0).ok()?;
    let mut out = Tensor::empty(code::BF16, shape);
    op::cat(out.out(), &[first.view(), second.view()], 3).ok()?;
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
    let mut out = Tensor::empty(code::BF16, &grouped);
    op::copy(out.out(), hidden_states.unsqueeze(2).expand(&grouped)).ok()?;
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
        Some(Self {
            keys: zeros(&shape)?,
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
        op::index_copy(self.keys.out(), 2, cache_position, key_states).ok()?;
        op::index_copy(self.values.out(), 2, cache_position, value_states)
            .ok()?;
        Some((
            self.keys.view().slice(2, 0, end, 1),
            self.values.view().slice(2, 0, end, 1),
        ))
    }
}

/// The cache positions of one step, `past..past + tokens`.
pub fn cache_position(past: usize, tokens: usize) -> Option<Tensor> {
    let mut position = Tensor::empty(code::I64, &[tokens]);
    op::arange(position.out(), f64::from(u32::try_from(past).ok()?), 1.0)
        .ok()?;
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
    let mut kv_idx = Tensor::empty(code::I64, &[end]);
    op::arange(kv_idx.out(), 0.0, 1.0).ok()?;
    let q_idx = cache_position.unsqueeze(1);
    let kv = kv_idx.view().unsqueeze(0);
    let mut allowed = Tensor::empty(code::BOOL8, &[positions, end]);
    op::le(allowed.out(), kv, q_idx).ok()?;
    if let Some(window) = window {
        let mut floor = Tensor::empty(code::I64, &[positions, 1]);
        op::sub_scalar(
            floor.out(),
            q_idx,
            f64::from(u32::try_from(window).ok()?),
            1.0,
        )
        .ok()?;
        let mut recent = Tensor::empty(code::BOOL8, &[positions, end]);
        op::gt(recent.out(), kv, floor.view()).ok()?;
        let mut both = Tensor::empty(code::BOOL8, &[positions, end]);
        op::bitwise_and(both.out(), allowed.view(), recent.view()).ok()?;
        allowed = both;
    }
    let mut mask = Tensor::empty(code::BF16, &[1, 1, positions, end]);
    op::where_scalars(
        mask.out(),
        allowed.view().view(&[1, 1, positions, end]),
        0.0,
        MASKED,
    )
    .ok()?;
    Some(mask)
}
