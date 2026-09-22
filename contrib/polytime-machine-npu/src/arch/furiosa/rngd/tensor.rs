//! Shape-checked dense network planning with native scalar DPE accumulation.
//! Partial sums and activations stay in device DRAM across every task chunk.
use super::{dot, model, task};
use crate::{Error, Result};

pub const INPUT: u64 = 0xc010300000;
pub const TENSORS: u64 = 0xc010800000;
pub const WEIGHTS: u64 = 0xc012000000;
const MAX_CHUNK: usize = 256 * 1024;
const MAX_WEIGHTS: usize = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activation {
    None,
    Relu,
}

/// BF16 row-major weights and optional FP32 bias for one dense layer.
/// Hidden values use native BF16 conversion between layers.
pub struct Dense<'a> {
    pub inputs: usize,
    pub outputs: usize,
    pub weights: &'a [u16],
    pub bias: Option<&'a [f32]>,
    pub activation: Activation,
}

/// Reusable, directly encoded network with checked memory assignments.
/// The schedule duplicates each scalar over eight DPE lanes and retains FP32
/// partial sums in the DPE initial accumulator, which carries non-tile-sized
/// dimensions on the accelerator alone.
pub struct Plan {
    inputs: usize,
    outputs: usize,
    output_address: u64,
    output_bf16: bool,
    weights: Vec<u8>,
    initial: Vec<u8>,
    chunks: Vec<Vec<u8>>,
    kernels: usize,
}
/// One device arena offset as a device address offset, or an error naming the
/// offset that leaves the addressable range.
fn arena(offset: usize) -> Result<u64> {
    u64::try_from(offset)
        .map_err(|_| Error::Invalid("tensor arena offset out of range"))
}

impl Plan {
    pub fn compile(layers: &[Dense<'_>]) -> Result<Self> {
        if layers.is_empty() || layers.len() > 64 {
            return Err(Error::Invalid(
                "network must have 1..=64 dense layers",
            ));
        }
        let mut total_outputs = 0_usize;
        let mut weight_bytes = 0_usize;
        for (index, layer) in layers.iter().enumerate() {
            if !(1..=4096).contains(&layer.inputs)
                || !(1..=4096).contains(&layer.outputs)
                || layer.weights.len() != layer.inputs * layer.outputs
                || layer.bias.is_some_and(|b| {
                    b.len() != layer.outputs || b.iter().any(|v| !v.is_finite())
                })
                || layer.weights.iter().any(|&v| v & 0x7f80 == 0x7f80)
                || index > 0 && layers[index - 1].outputs != layer.inputs
            {
                return Err(Error::Invalid(
                    "inconsistent or unsupported dense network dimensions/data",
                ));
            }
            total_outputs = total_outputs
                .checked_add(layer.outputs)
                .ok_or(Error::Invalid("tensor size overflow"))?;
            let nonzero_blocks = if index == 0 {
                layer
                    .weights
                    .chunks(layer.inputs)
                    .map(|row| {
                        row.chunks(16)
                            .filter(|block| {
                                block.iter().any(|v| v & 0x7fff != 0)
                            })
                            .count()
                    })
                    .sum::<usize>()
            } else {
                layer.weights.iter().filter(|v| **v & 0x7fff != 0).count()
            };
            weight_bytes = weight_bytes
                .checked_add(nonzero_blocks * 2048)
                .ok_or(Error::Invalid("weight size overflow"))?;
        }
        if total_outputs * 64 > 1024 * 1024 || weight_bytes > MAX_WEIGHTS {
            return Err(Error::Invalid(
                "network exceeds reserved tensor/weight arenas",
            ));
        }
        let mut plan = Self {
            inputs: layers[0].inputs,
            outputs: layers
                .last()
                .ok_or(Error::Invalid("dense network carries a final layer"))?
                .outputs,
            output_address: 0,
            output_bf16: false,
            weights: Vec::with_capacity(weight_bytes),
            initial: vec![0; total_outputs * 64],
            chunks: Vec::new(),
            kernels: 0,
        };
        let mut previous_output = INPUT;
        let mut output_offset = 0_usize;
        let mut previous_kernel: Option<(usize, usize, usize)> = None;
        for (index, layer) in layers.iter().enumerate() {
            let output_base = TENSORS + arena(output_offset)?;
            let blocks = if index == 0 {
                layer.inputs.div_ceil(16)
            } else {
                layer.inputs
            };
            for row in 0..layer.outputs {
                let destination = output_base + arena(row * 32)?;
                let bias = layer.bias.map_or(0.0, |v| v[row]);
                plan.initial
                    [output_offset + row * 32..output_offset + row * 32 + 4]
                    .copy_from_slice(&bias.to_le_bytes());
                for block in 0..blocks {
                    let mut values = [0; 16];
                    if index == 0 {
                        for (j, value) in values.iter_mut().enumerate() {
                            let column = block * 16 + j;
                            if column < layer.inputs {
                                *value =
                                    layer.weights[row * layer.inputs + column];
                            }
                        }
                    } else {
                        values[0] = layer.weights[row * layer.inputs + block];
                    }
                    if values.iter().all(|v| v & 0x7fff == 0) {
                        continue;
                    }
                    let packed = dot::pack_weights(&[values; 8]);
                    let weights = WEIGHTS + arena(plan.weights.len())?;
                    plan.weights.extend_from_slice(&packed);
                    let source = previous_output + arena(block * 32)?;
                    let code = dot::scalar_task(source, weights, destination)?;
                    plan.append(
                        &code,
                        dot::EXIT_OFFSET,
                        &mut previous_kernel,
                    )?;
                }
                if index + 1 < layers.len()
                    || layer.activation == Activation::Relu
                {
                    let mut code = task::relu_bf16_8(
                        destination,
                        output_base + arena((layer.outputs + row) * 32)?,
                    )?;
                    if layer.activation == Activation::None {
                        code[1024 + 0x100] = 1;
                    }
                    plan.append(&code, 0x1e0, &mut previous_kernel)?;
                }
            }
            previous_output = if index + 1 < layers.len()
                || layer.activation == Activation::Relu
            {
                output_base + arena(layer.outputs * 32)?
            } else {
                output_base
            };
            output_offset += layer.outputs * 64;
            plan.output_address = previous_output;
            plan.output_bf16 = layer.activation == Activation::Relu;
        }
        Ok(plan)
    }

    fn append(
        &mut self,
        code: &[u8],
        exit: usize,
        previous: &mut Option<(usize, usize, usize)>,
    ) -> Result<()> {
        if self
            .chunks
            .last()
            .is_none_or(|chunk| chunk.len() + code.len() > MAX_CHUNK)
        {
            self.chunks.push(Vec::new());
            *previous = None;
        }
        let chunk = self
            .chunks
            .last_mut()
            .ok_or(Error::Invalid("the plan holds an open chunk"))?;
        if let Some((start, length, offset)) = *previous {
            let span = u32::try_from(length)
                .map_err(|_| Error::Invalid("kernel length out of range"))?;
            let window = chunk
                .get_mut(start..start + length)
                .ok_or(Error::Invalid("kernel window out of range"))?;
            model::link(window, offset, span);
        }
        *previous = Some((chunk.len(), code.len(), exit));
        chunk.extend_from_slice(code);
        self.kernels += 1;
        Ok(())
    }

    pub fn inputs(&self) -> usize {
        self.inputs
    }

    pub fn outputs(&self) -> usize {
        self.outputs
    }

    pub fn output_address(&self) -> u64 {
        self.output_address
    }

    pub fn output_is_bf16(&self) -> bool {
        self.output_bf16
    }

    pub fn weights(&self) -> &[u8] {
        &self.weights
    }

    pub fn initial_tensors(&self) -> &[u8] {
        &self.initial
    }

    pub fn chunks(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.chunks.iter().map(Vec::as_slice)
    }

    pub fn kernels(&self) -> usize {
        self.kernels
    }
}

use super::model::{
    Architecture, AttentionShape, CheckpointEncoding, HeadNorm, Mixer,
    ProjectionBias, ResidualForm, Rotary, VocabularyHead,
};
use std::collections::BTreeMap;

/// Shapes every architecture case shares. The widths stay small enough for a
/// whole forward pass to run inside one session, and wide enough for grouped
/// query heads, routed experts and a compressed latent to differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dimensions {
    /// Width of the hidden state.
    pub hidden: usize,
    /// Count of decoder blocks.
    pub layers: usize,
    /// Count of query heads.
    pub heads: usize,
    /// Count of key and value heads.
    pub kv_heads: usize,
    /// Width of one attention head.
    pub head_dim: usize,
    /// Width of one value head, which the compressed latent layout names
    /// apart from the score width and every other layout takes from it.
    pub value_dim: usize,
    /// Width of the rotated part of one head.
    pub rope_dim: usize,
    /// Width of the compressed key and value latent.
    pub latent: usize,
    /// Width of the feed-forward branch.
    pub intermediate: usize,
    /// Count of vocabulary entries.
    pub vocab: usize,
    /// Count of routed experts.
    pub experts: usize,
    /// Count of experts each token selects.
    pub top_k: usize,
    /// Count of positions a windowed layer attends to.
    pub window: usize,
    /// Count of prompt positions the probe decodes.
    pub positions: usize,
    /// Count of entries in the learned position table.
    pub max_positions: usize,
    /// Width of the feed-forward branch on a layer that keeps a dense branch
    /// inside a routed model.
    pub dense_intermediate: usize,
    /// Width of the always-on shared expert branch.
    pub shared_intermediate: usize,
    /// Count of layers one windowed and full attention pattern repeats over.
    pub window_period: usize,
    /// Width of the compressed query latent, zero when queries project from
    /// the hidden state directly.
    pub query_latent: usize,
    /// Width of one per-layer input entry.
    pub per_layer_hidden: usize,
    /// Count of entries in the per-layer input table.
    pub vocab_per_layer: usize,
    /// Count of parallel hidden streams an alternating update carries.
    pub altup_inputs: usize,
    /// Width of the low-rank branch beside attention.
    pub laurel_rank: usize,
    /// Count of trailing layers that read the keys and values of an earlier
    /// layer instead of projecting their own.
    pub kv_shared_layers: usize,
    /// Count of entries in the learned token-type table, one for every
    /// segment identifier the encoder embedding sum reads.
    pub segments: usize,
    /// Count of key heads a gated delta recurrence projects.
    pub linear_key_heads: usize,
    /// Width of one key head of a gated delta recurrence.
    pub linear_key_head_dim: usize,
    /// Count of value heads a gated delta recurrence carries state for.
    pub linear_value_heads: usize,
    /// Width of one value head of a gated delta recurrence.
    pub linear_value_head_dim: usize,
    /// Count of positions one causal depthwise convolution reads.
    pub conv_kernel: usize,
    /// Width of the diagonal state one selective scan head carries.
    pub state_size: usize,
    /// Count of state groups one selective scan shares its projections over.
    pub state_groups: usize,
    /// Count of positions one chunked attention block spans.
    pub chunk: usize,
}

impl Dimensions {
    /// The probe shapes for one architecture. Key and value head counts follow
    /// the head layout, and the rotated width follows the rotary scheme.
    pub fn tiny(architecture: &Architecture) -> Self {
        let heads = 4;
        let kv_heads = match architecture.attention {
            AttentionShape::MultiHead
            | AttentionShape::MultiHeadLatent
            | AttentionShape::GatedRecurrent => heads,
            AttentionShape::GroupedQuery => 2,
            AttentionShape::MultiQuery => 1,
        };
        let head_dim = 4;
        let value_dim = head_dim;
        let rope_dim = match architecture.rotary {
            Rotary::Partial | Rotary::PartialInterleaved => 2,
            _ => head_dim,
        };
        Self {
            hidden: 16,
            layers: 2,
            heads,
            kv_heads,
            head_dim,
            value_dim,
            rope_dim: if architecture.attention
                == AttentionShape::MultiHeadLatent
            {
                2
            } else {
                rope_dim
            },
            latent: 8,
            intermediate: 32,
            vocab: 16,
            experts: 4,
            top_k: 2,
            window: 2,
            positions: 3,
            max_positions: 8,
            dense_intermediate: 32,
            shared_intermediate: 32,
            window_period: 2,
            query_latent: 0,
            per_layer_hidden: if architecture.residual
                == ResidualForm::AltUpPerLayer
            {
                4
            } else {
                0
            },
            vocab_per_layer: if architecture.residual
                == ResidualForm::AltUpPerLayer
            {
                16
            } else {
                0
            },
            altup_inputs: if architecture.residual
                == ResidualForm::AltUpPerLayer
            {
                4
            } else {
                0
            },
            laurel_rank: if architecture.residual
                == ResidualForm::AltUpPerLayer
            {
                4
            } else {
                0
            },
            kv_shared_layers: 0,
            segments: if architecture.embedding.segments() { 2 } else { 0 },
            linear_key_heads: 2,
            linear_key_head_dim: 4,
            linear_value_heads: 4,
            linear_value_head_dim: 4,
            conv_kernel: 3,
            state_size: 4,
            state_groups: 1,
            chunk: 2,
        }
    }

    /// Width of one row of the per-layer input table.
    pub const fn per_layer_width(&self) -> usize {
        self.layers * self.per_layer_hidden
    }

    /// Width of the part of a latent head that reaches the score product
    /// without rotation.
    pub const fn latent_nope(&self) -> usize {
        self.head_dim - self.rope_dim
    }

    /// Width of the query projection output.
    pub const fn query_width(&self) -> usize {
        self.heads * self.head_dim
    }

    /// Width of the key projection output for a layout that projects keys
    /// directly.
    pub const fn key_width(&self) -> usize {
        self.kv_heads * self.head_dim
    }

    /// Width of the value projection output for a layout that projects
    /// values directly.
    pub const fn value_width(&self) -> usize {
        self.kv_heads * self.value_dim
    }

    /// Width of the attention context the output projection reads.
    pub const fn context_width(&self) -> usize {
        self.heads * self.value_dim
    }

    /// Count of value heads one key head of a gated delta recurrence serves.
    pub const fn linear_group(&self) -> usize {
        if self.linear_key_heads == 0 {
            return 1;
        }
        self.linear_value_heads / self.linear_key_heads
    }

    /// Width of one key-head group inside the fused gated delta projection,
    /// which carries a query block, a key block, a value block and a gate
    /// block.
    pub const fn linear_group_width(&self) -> usize {
        2 * self.linear_key_head_dim
            + 2 * self.linear_group() * self.linear_value_head_dim
    }

    /// Width of the fused gated delta query, key, value and gate projection.
    pub const fn linear_qkvz_width(&self) -> usize {
        self.linear_key_heads * self.linear_group_width()
    }

    /// Width of the fused gated delta decay and gate projection.
    pub const fn linear_ba_width(&self) -> usize {
        self.linear_key_heads * 2 * self.linear_group()
    }

    /// Count of channels the gated delta causal convolution reads.
    pub const fn linear_conv_width(&self) -> usize {
        2 * self.linear_key_heads * self.linear_key_head_dim
            + self.linear_value_heads * self.linear_value_head_dim
    }

    /// Width of the gated delta mixer output, before its own projection.
    pub const fn linear_value_width(&self) -> usize {
        self.linear_value_heads * self.linear_value_head_dim
    }

    /// Count of channels the selective scan causal convolution reads, which
    /// carries the state input beside the two state projections.
    pub const fn scan_conv_width(&self) -> usize {
        self.linear_value_width() + 2 * self.state_groups * self.state_size
    }

    /// Width of the fused selective scan gate, state and time projection.
    pub const fn scan_input_width(&self) -> usize {
        2 * self.linear_value_width()
            + 2 * self.state_groups * self.state_size
            + self.linear_value_heads
    }
}

/// Per-pair rotary factor vectors a long rotary scheme reads, together with
/// the multiplier it applies to every cosine and sine.
#[derive(Clone, Debug, PartialEq)]
pub struct LongRope {
    /// One factor per rotary pair, for runs inside the trained context.
    pub short: Vec<f32>,
    /// One factor per rotary pair, for runs past the trained context.
    pub long: Vec<f32>,
    /// Multiplier on every cosine and sine the scheme produces.
    pub attention_factor: f32,
}

/// Configuration constants the synthetic checkpoints carry beside weights.
/// Every architecture case reads the same values, so a difference between two
/// cases comes from the architecture axes alone.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Constants {
    /// Normalization stabilizer.
    pub epsilon: f32,
    /// Rotary frequency base for full-attention layers.
    pub theta: f32,
    /// Rotary frequency base for windowed layers under a local and global
    /// rotary scheme.
    pub local_theta: f32,
    /// Interpolation factor for linear, llama3, yarn and dynamic schemes.
    pub factor: f32,
    /// Low-frequency band factor for the llama3 scheme.
    pub low_frequency_factor: f32,
    /// High-frequency band factor for the llama3 scheme.
    pub high_frequency_factor: f32,
    /// Trained context length the llama3 and dynamic schemes interpolate over.
    pub original_context: f32,
    /// Fraction of the trained context the ramped yarn scheme extrapolates.
    pub beta_fast: f32,
    /// Fraction of the trained context the ramped yarn scheme interpolates.
    pub beta_slow: f32,
    /// Multiplier the explicit attention scale applies.
    pub attention_multiplier: f32,
    /// Query scalar the reciprocal square root attention scale divides by.
    pub query_pre_attention_scalar: f32,
    /// Multiplier a scaled residual branch applies to each branch output.
    pub residual_multiplier: f32,
    /// Multiplier a scaled residual architecture applies to the embedding.
    pub embedding_multiplier: f32,
    /// Multiplier the scaled logit policy applies.
    pub logit_scale: f32,
    /// Cap the hyperbolic tangent policies bound attention scores to.
    pub soft_cap: f32,
    /// Cap the hyperbolic tangent logit policy bounds every logit to.
    pub logit_soft_cap: f32,
    /// Floor the alternating update clamps a stream magnitude with.
    pub altup_floor: f32,
    /// Multiplier a routed branch applies to its combined expert output.
    pub routed_scale: f32,
    /// Trained context length the dynamic frequency scheme extends beyond.
    pub dynamic_context: f32,
    /// Magnitude scale a ramped rotary band applies to the latent score
    /// product, squared inside the score scale. A band that names none
    /// carries one.
    pub yarn_mscale: f32,
    /// True when the selected routing weights divide by their own sum, which
    /// the configuration names as `norm_topk_prob`.
    pub normalize_routing: bool,
    /// Bound the fused query, key and value projection clamps to. A
    /// configuration that names none carries zero, which leaves every
    /// projected value unclamped.
    pub qkv_clip: f32,
    /// Multiplier the clamped expert gate applies inside its sigmoid, which
    /// the published sink family sets to 1.702.
    pub expert_alpha: f32,
    /// Bound the clamped expert gate and up projection clamp to, which the
    /// published sink family sets to 7.0.
    pub expert_limit: f32,
    /// Lowest time step a selective scan admits, which the published stacks
    /// set to zero.
    pub time_step_low: f32,
    /// Highest time step a selective scan admits, which the published stacks
    /// set to 100.
    pub time_step_high: f32,
    /// Divisor the attention temperature tuning floors each position by,
    /// which the published chunked family sets to 8192.
    pub attention_floor_scale: f32,
    /// Multiplier the attention temperature tuning applies to the floored
    /// logarithm, which the published chunked family sets to 0.1.
    pub attention_temperature_scale: f32,
}

impl Constants {
    /// The constants every architecture case shares.
    pub const PROBE: Self = Self {
        epsilon: 0.000_015_258_789,
        theta: 10_000.0,
        local_theta: 1_000.0,
        factor: 2.0,
        low_frequency_factor: 1.0,
        high_frequency_factor: 4.0,
        original_context: 8.0,
        beta_fast: 2.0,
        beta_slow: 1.0,
        attention_multiplier: 0.5,
        query_pre_attention_scalar: 16.0,
        residual_multiplier: 0.75,
        embedding_multiplier: 1.5,
        logit_scale: 0.75,
        soft_cap: 8.0,
        logit_soft_cap: 8.0,
        altup_floor: 0.000_01,
        routed_scale: 1.0,
        dynamic_context: 2.0,
        yarn_mscale: 1.0,
        normalize_routing: true,
        qkv_clip: 0.0,
        expert_alpha: 1.702,
        expert_limit: 7.0,
        time_step_low: 0.0,
        time_step_high: 100.0,
        attention_floor_scale: 8192.0,
        attention_temperature_scale: 0.1,
    };
}

/// The integer nearest `value`, with ties away from zero, clamped into
/// `-limit..=limit`. A binary search over the reachable levels keeps the
/// conversion exact on every input the codecs reach.
fn nearest(value: f32, limit: i16) -> i16 {
    if !value.is_finite() || limit <= 0 {
        return 0;
    }
    let magnitude = value.abs() + 0.5;
    let mut low = 0_i16;
    let mut high = limit;
    while low < high {
        let step = (high - low + 1) / 2;
        let middle = low + step;
        if f32::from(middle) <= magnitude {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    if value < 0.0 {
        -low
    } else {
        low
    }
}

/// Two raised to `exponent`, for the exponents a block scale reaches.
fn power_of_two(exponent: i32) -> f32 {
    let biased = exponent + 127;
    match u32::try_from(biased.clamp(0, 255)) {
        Ok(field) => f32::from_bits(field << 23),
        Err(_) => 0.0,
    }
}

/// The base-two exponent of `value`, taken from its binary32 exponent field.
fn exponent_of(value: f32) -> i32 {
    let field = (value.abs().to_bits() >> 23) & 0xff;
    match i32::try_from(field) {
        Ok(biased) => biased - 127,
        Err(_) => 0,
    }
}

/// One binary16 encoding of `value`, rounding to nearest with ties to even.
fn to_f16(value: f32) -> u16 {
    let bits = value.to_bits();
    let sign = (bits >> 16) & 0x8000;
    let magnitude = bits & 0x7fff_ffff;
    let encoded = if magnitude > 0x7f80_0000 {
        0x7e00
    } else if magnitude >= 0x4780_0000 {
        0x7c00
    } else if magnitude >= 0x3880_0000 {
        let shifted = magnitude - 0x3800_0000;
        (shifted + 0x0fff + ((shifted >> 13) & 1)) >> 13
    } else if magnitude >= 0x3300_0000 {
        let field = magnitude >> 23;
        let shift = 126_u32.saturating_sub(field).min(24);
        let significand = u64::from((magnitude & 0x007f_ffff) | 0x0080_0000);
        let step = 1_u64 << (u64::from(shift) + 13);
        let quotient = significand / step;
        let remainder = significand % step;
        let rounded = if remainder * 2 > step
            || (remainder * 2 == step && quotient % 2 == 1)
        {
            quotient + 1
        } else {
            quotient
        };
        u32::try_from(rounded).unwrap_or(0)
    } else {
        0
    };
    u16::try_from(sign | encoded).unwrap_or(0)
}

/// The binary32 value one binary16 encoding carries.
fn from_f16(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let field = u32::from((bits >> 10) & 0x1f);
    let significand = u32::from(bits & 0x03ff);
    let value = if field == 0x1f {
        sign | 0x7f80_0000 | (significand << 13)
    } else if field == 0 {
        if significand == 0 {
            sign
        } else {
            let shift = significand.leading_zeros() - 21;
            sign | ((113 - shift) << 23)
                | ((significand << (13 + shift)) & 0x007f_ffff)
        }
    } else {
        sign | ((field + 112) << 23) | (significand << 13)
    };
    f32::from_bits(value)
}

/// One brain float encoding of `value`, rounding to nearest with ties to even.
fn to_bf16(value: f32) -> u16 {
    let bits = value.to_bits();
    let carry = (bits >> 16) & 1;
    let rounded = bits.wrapping_add(0x7fff + carry);
    u16::try_from(rounded >> 16).unwrap_or(0)
}

/// The binary32 value one brain float encoding carries.
fn from_bf16(bits: u16) -> f32 {
    f32::from_bits(u32::from(bits) << 16)
}

/// The eight magnitudes a four-bit float with two exponent bits and one
/// mantissa bit reaches, indexed by the low three bits of its code.
const MICRO_FLOAT_LEVELS: [f32; 8] = [0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0];

/// The four-bit float code nearest `value`, with ties away from zero.
fn micro_float_code(value: f32) -> u8 {
    if !value.is_finite() {
        return 0;
    }
    let magnitude = value.abs();
    let mut best = 0_usize;
    let mut distance = f32::INFINITY;
    for (index, level) in MICRO_FLOAT_LEVELS.iter().enumerate() {
        let gap = (magnitude - level).abs();
        if gap < distance {
            distance = gap;
            best = index;
        }
    }
    let sign = if value.is_sign_negative() { 8 } else { 0 };
    u8::try_from(best).unwrap_or(0) | sign
}

/// The value one four-bit float code carries.
fn micro_float_value(code: u8) -> f32 {
    let level = MICRO_FLOAT_LEVELS[usize::from(code & 7)];
    if code & 8 == 0 {
        level
    } else {
        -level
    }
}

/// Pack two four-bit codes for elements `low` and `low + 16` into one byte.
fn pack_nibbles(low: u8, high: u8) -> u8 {
    (low & 0x0f) | ((high & 0x0f) << 4)
}

/// The six-bit scale and minimum a four-bit superblock carries for sub-block
/// `index`, read from the twelve packed bytes.
fn superblock_pair(packed: &[u8; 12], index: usize) -> (u8, u8) {
    if index < 4 {
        (packed[index] & 63, packed[index + 4] & 63)
    } else {
        let scale =
            (packed[index + 4] & 0x0f) | ((packed[index - 4] >> 6) << 4);
        let minimum = (packed[index + 4] >> 4) | ((packed[index] >> 6) << 4);
        (scale, minimum)
    }
}

/// Write the six-bit scale and minimum for sub-block `index` into the twelve
/// packed bytes, in the layout `superblock_pair` reads.
fn set_superblock_pair(
    packed: &mut [u8; 12],
    index: usize,
    scale: u8,
    minimum: u8,
) {
    if index < 4 {
        packed[index] |= scale & 63;
        packed[index + 4] |= minimum & 63;
    } else {
        packed[index + 4] |= scale & 0x0f;
        packed[index - 4] |= (scale >> 4) << 6;
        packed[index + 4] |= (minimum & 0x0f) << 4;
        packed[index] |= (minimum >> 4) << 6;
    }
}

/// Encode one block of at most `encoding.block_values()` values, appending the
/// encoded bytes to `out`. The block reads zero for elements past `block`.
fn encode_block(
    encoding: CheckpointEncoding,
    block: &[f32],
    out: &mut Vec<u8>,
) -> Result<()> {
    let width = encoding.block_values();
    if block.len() > width {
        return Err(Error::Invalid("encoded block is wide"));
    }
    let mut padded = vec![0.0_f32; width];
    padded[..block.len()].copy_from_slice(block);
    match encoding {
        CheckpointEncoding::Float16 => {
            out.extend_from_slice(&to_f16(padded[0]).to_le_bytes());
        }
        CheckpointEncoding::BrainFloat16 => {
            out.extend_from_slice(&to_bf16(padded[0]).to_le_bytes());
        }
        CheckpointEncoding::Q8Block => {
            let peak = padded.iter().fold(0.0_f32, |best, v| best.max(v.abs()));
            let bits = to_f16(peak / 127.0);
            let step = from_f16(bits);
            out.extend_from_slice(&bits.to_le_bytes());
            for value in &padded {
                let level = if step == 0.0 {
                    0
                } else {
                    nearest(value / step, 127)
                };
                let byte = i8::try_from(level)
                    .map_err(|_| Error::Invalid("block level out of range"))?;
                out.push(byte.to_le_bytes()[0]);
            }
        }
        CheckpointEncoding::Q4Block => {
            let mut extreme = 0.0_f32;
            for value in &padded {
                if value.abs() > extreme.abs() {
                    extreme = *value;
                }
            }
            let bits = to_f16(extreme / -8.0);
            let step = from_f16(bits);
            out.extend_from_slice(&bits.to_le_bytes());
            let mut codes = [0_u8; 32];
            for (code, value) in codes.iter_mut().zip(&padded) {
                let level = if step == 0.0 {
                    8
                } else {
                    (nearest(value / step, 15) + 8).clamp(0, 15)
                };
                *code = u8::try_from(level)
                    .map_err(|_| Error::Invalid("block level out of range"))?;
            }
            for index in 0..16 {
                out.push(pack_nibbles(codes[index], codes[index + 16]));
            }
        }
        CheckpointEncoding::Mxfp4Block => {
            let peak = padded.iter().fold(0.0_f32, |best, v| best.max(v.abs()));
            let exponent =
                if peak == 0.0 { 0 } else { exponent_of(peak) - 2 };
            let biased = (exponent + 127).clamp(0, 255);
            out.push(u8::try_from(biased).unwrap_or(0));
            let scale = power_of_two(biased - 127);
            let mut codes = [0_u8; 32];
            for (code, value) in codes.iter_mut().zip(&padded) {
                *code = if scale == 0.0 {
                    0
                } else {
                    micro_float_code(value / scale)
                };
            }
            for index in 0..16 {
                out.push(pack_nibbles(codes[index], codes[index + 16]));
            }
        }
        CheckpointEncoding::Q4KBlock => {
            let mut floors = [0.0_f32; 8];
            let mut spans = [0.0_f32; 8];
            for (index, part) in padded.chunks(32).enumerate() {
                let low = part.iter().fold(0.0_f32, |best, v| best.min(*v));
                let high = part.iter().fold(low, |best, v| best.max(*v));
                floors[index] = low;
                spans[index] = (high - low) / 15.0;
            }
            let widest = spans.iter().fold(0.0_f32, |best, v| best.max(*v));
            let deepest = floors.iter().fold(0.0_f32, |best, v| best.min(*v));
            let scale_bits = to_f16(widest / 63.0);
            let floor_bits = to_f16(-deepest / 63.0);
            let scale = from_f16(scale_bits);
            let floor = from_f16(floor_bits);
            out.extend_from_slice(&scale_bits.to_le_bytes());
            out.extend_from_slice(&floor_bits.to_le_bytes());
            let mut packed = [0_u8; 12];
            let mut codes = [0_u8; 256];
            for index in 0..8 {
                let span = if scale == 0.0 {
                    0
                } else {
                    nearest(spans[index] / scale, 63).clamp(0, 63)
                };
                let depth = if floor == 0.0 {
                    0
                } else {
                    nearest(-floors[index] / floor, 63).clamp(0, 63)
                };
                let span_code = u8::try_from(span)
                    .map_err(|_| Error::Invalid("block scale out of range"))?;
                let depth_code = u8::try_from(depth)
                    .map_err(|_| Error::Invalid("block floor out of range"))?;
                set_superblock_pair(&mut packed, index, span_code, depth_code);
                let step = scale * f32::from(span);
                let base = -floor * f32::from(depth);
                for offset in 0..32 {
                    let value = padded[index * 32 + offset];
                    let level = if step == 0.0 {
                        0
                    } else {
                        nearest((value - base) / step, 15).clamp(0, 15)
                    };
                    codes[index * 32 + offset] = u8::try_from(level)
                        .map_err(|_| {
                            Error::Invalid("block level out of range")
                        })?;
                }
            }
            out.extend_from_slice(&packed);
            for pair in 0..4 {
                for offset in 0..32 {
                    out.push(pack_nibbles(
                        codes[pair * 64 + offset],
                        codes[pair * 64 + 32 + offset],
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Decode one encoded block into `encoding.block_values()` values.
fn decode_block(
    encoding: CheckpointEncoding,
    bytes: &[u8],
) -> Result<Vec<f32>> {
    if bytes.len() < encoding.block_bytes() {
        return Err(Error::Invalid("encoded block is short"));
    }
    let pair = |index: usize| u16::from_le_bytes([bytes[index], bytes[index + 1]]);
    Ok(match encoding {
        CheckpointEncoding::Float16 => vec![from_f16(pair(0))],
        CheckpointEncoding::BrainFloat16 => vec![from_bf16(pair(0))],
        CheckpointEncoding::Q8Block => {
            let step = from_f16(pair(0));
            (0..32)
                .map(|index| {
                    let level = i8::from_le_bytes([bytes[2 + index]]);
                    step * f32::from(level)
                })
                .collect()
        }
        CheckpointEncoding::Q4Block => {
            let step = from_f16(pair(0));
            let mut values = vec![0.0_f32; 32];
            for index in 0..16 {
                let byte = bytes[2 + index];
                values[index] = step * (f32::from(byte & 0x0f) - 8.0);
                values[index + 16] = step * (f32::from(byte >> 4) - 8.0);
            }
            values
        }
        CheckpointEncoding::Mxfp4Block => {
            let biased = i32::from(bytes[0]);
            let scale = power_of_two(biased - 127);
            let mut values = vec![0.0_f32; 32];
            for index in 0..16 {
                let byte = bytes[1 + index];
                values[index] = scale * micro_float_value(byte & 0x0f);
                values[index + 16] = scale * micro_float_value(byte >> 4);
            }
            values
        }
        CheckpointEncoding::Q4KBlock => {
            let scale = from_f16(pair(0));
            let floor = from_f16(pair(2));
            let mut packed = [0_u8; 12];
            packed.copy_from_slice(&bytes[4..16]);
            let mut values = vec![0.0_f32; 256];
            for index in 0..8 {
                let (span, depth) = superblock_pair(&packed, index);
                let step = scale * f32::from(span);
                let base = -floor * f32::from(depth);
                let pair_index = index / 2;
                let high = index % 2 == 1;
                for offset in 0..32 {
                    let byte = bytes[16 + pair_index * 32 + offset];
                    let code = if high { byte >> 4 } else { byte & 0x0f };
                    values[index * 32 + offset] =
                        step * f32::from(code) + base;
                }
            }
            values
        }
    })
}

/// Encode a whole tensor, block by block. The trailing block reads zero for
/// the elements past the tensor length, so a tensor of any length encodes.
pub fn encode_tensor(
    encoding: CheckpointEncoding,
    values: &[f32],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(encoding.encoded_bytes(values.len()));
    for block in values.chunks(encoding.block_values()) {
        encode_block(encoding, block, &mut out)?;
    }
    Ok(out)
}

/// Decode `count` values from an encoded tensor, dropping the padding the
/// trailing block carries.
pub fn decode_tensor(
    encoding: CheckpointEncoding,
    bytes: &[u8],
    count: usize,
) -> Result<Vec<f32>> {
    if bytes.len() != encoding.encoded_bytes(count) {
        return Err(Error::Invalid("encoded tensor length disagrees"));
    }
    let mut values = Vec::with_capacity(count);
    for block in bytes.chunks(encoding.block_bytes()) {
        values.extend(decode_block(encoding, block)?);
    }
    values.truncate(count);
    Ok(values)
}

/// Byte length of the encoded-checkpoint receipt a probe case publishes to
/// caller-owned device memory.
pub const RECEIPT_BYTES: usize = 256;

/// Byte length of the witness the receipt carries from the packed stream.
pub const WITNESS_BYTES: usize = 192;

/// A deterministic tiny checkpoint for one architecture, stored in one of the
/// checkpoint encodings the catalog ships. Every source value lands on a
/// multiple of one eighth inside a unit interval, and each tensor holds the
/// values its encoding reproduces, so a comparison against a software model
/// isolates the architecture's arithmetic under that encoding.
pub struct SyntheticCheckpoint {
    architecture: &'static Architecture,
    encoding: CheckpointEncoding,
    dimensions: Dimensions,
    tensors: BTreeMap<String, Vec<f32>>,
    packed: BTreeMap<String, Vec<u8>>,
}

/// Deterministic value stream. The mixing function is the public SplitMix64
/// finalizer, so a checkpoint reproduces from its name alone.
fn mix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut value = *state;
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// Seed one tensor from its checkpoint name with a Fowler-Noll-Vo hash.
fn seed(architecture: &str, tensor: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in architecture.bytes().chain(b"/".iter().copied()).chain(tensor.bytes())
    {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// One weight value, a multiple of one eighth inside [-0.5, 0.5].
fn weight_value(bits: u64) -> Result<f32> {
    let step = i8::try_from(bits % 9)
        .map_err(|_| Error::Invalid("synthetic weight step overflow"))?;
    Ok(f32::from(step - 4) / 8.0)
}

/// One normalization weight, a multiple of one sixteenth around one.
fn norm_value(bits: u64) -> Result<f32> {
    Ok(1.0 + weight_value(bits)? / 2.0)
}

impl SyntheticCheckpoint {
    /// Build every tensor the architecture reads, in a fixed order, storing
    /// the weights in the brain float encoding.
    pub fn build(architecture: &'static Architecture) -> Result<Self> {
        Self::build_encoded(architecture, CheckpointEncoding::BrainFloat16)
    }

    /// Build every tensor the architecture reads, in a fixed order, storing
    /// the weights in `encoding`. Each tensor holds the values that encoding
    /// reproduces from its packed bytes, so the forward pass reads exactly
    /// what a published checkpoint in that encoding delivers.
    pub fn build_encoded(
        architecture: &'static Architecture,
        encoding: CheckpointEncoding,
    ) -> Result<Self> {
        let dimensions = Dimensions::tiny(architecture);
        let mut checkpoint = Self {
            architecture,
            encoding,
            dimensions,
            tensors: BTreeMap::new(),
            packed: BTreeMap::new(),
        };
        let d = dimensions;
        checkpoint.fill("embed_tokens", d.vocab * d.hidden, false)?;
        checkpoint.fill("lm_head", d.vocab * d.hidden, false)?;
        if architecture.rotary == Rotary::LearnedAbsolute {
            checkpoint.fill(
                "position_embedding",
                d.max_positions * d.hidden,
                false,
            )?;
        }
        if architecture.embedding.segments() {
            checkpoint.fill(
                "token_type_embedding",
                d.segments * d.hidden,
                false,
            )?;
            checkpoint.fill("embedding_norm.weight", d.hidden, true)?;
            if architecture.normalization.offsets() {
                checkpoint.fill("embedding_norm.bias", d.hidden, false)?;
            }
        }
        if architecture.vocabulary_head == VocabularyHead::TransformProjection
        {
            checkpoint.fill(
                "head_transform.weight",
                d.hidden * d.hidden,
                false,
            )?;
            checkpoint.fill("head_transform.bias", d.hidden, false)?;
        }
        if architecture.residual == model::ResidualForm::AltUpPerLayer {
            checkpoint.fill(
                "per_layer_embedding",
                d.vocab_per_layer * d.per_layer_width(),
                false,
            )?;
            checkpoint.fill(
                "per_layer_projection_in.weight",
                d.per_layer_width() * d.hidden,
                false,
            )?;
            checkpoint.fill(
                "per_layer_projection_norm.weight",
                d.per_layer_hidden,
                true,
            )?;
            for slot in 0..d.altup_inputs.saturating_sub(1) {
                checkpoint.fill(
                    &format!("altup_projection.{slot}.weight"),
                    d.hidden * d.hidden,
                    false,
                )?;
                checkpoint.fill(
                    &format!("altup_unembed.{slot}.weight"),
                    d.hidden * d.hidden,
                    false,
                )?;
            }
        }
        checkpoint.norm_pair("final_norm")?;
        for layer in 0..d.layers {
            checkpoint.layer(layer)?;
        }
        Ok(checkpoint)
    }

    /// The tensors one published mixer reads, for the leading block of a
    /// stack whose family names a mixer beside softmax attention.
    fn mixer(&mut self, prefix: &str) -> Result<()> {
        let d = self.dimensions;
        match self.architecture.mixer {
            Mixer::Attention => {}
            Mixer::GatedDelta => {
                self.fill(
                    &format!("{prefix}.linear.qkvz.weight"),
                    d.linear_qkvz_width() * d.hidden,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.linear.ba.weight"),
                    d.linear_ba_width() * d.hidden,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.linear.conv.weight"),
                    d.linear_conv_width() * d.conv_kernel,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.linear.a_log"),
                    d.linear_value_heads,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.linear.dt_bias"),
                    d.linear_value_heads,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.linear.norm.weight"),
                    d.linear_value_head_dim,
                    true,
                )?;
                self.fill(
                    &format!("{prefix}.linear.out.weight"),
                    d.hidden * d.linear_value_width(),
                    false,
                )?;
            }
            Mixer::SelectiveScan => {
                self.fill(
                    &format!("{prefix}.scan.in.weight"),
                    d.scan_input_width() * d.hidden,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.scan.conv.weight"),
                    d.scan_conv_width() * d.conv_kernel,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.scan.conv.bias"),
                    d.scan_conv_width(),
                    false,
                )?;
                for part in ["a_log", "d", "dt_bias"] {
                    self.fill(
                        &format!("{prefix}.scan.{part}"),
                        d.linear_value_heads,
                        false,
                    )?;
                }
                self.fill(
                    &format!("{prefix}.scan.norm.weight"),
                    d.linear_value_width() / d.state_groups.max(1),
                    true,
                )?;
                self.fill(
                    &format!("{prefix}.scan.out.weight"),
                    d.hidden * d.linear_value_width(),
                    false,
                )?;
            }
            Mixer::ShortConv => {
                self.fill(
                    &format!("{prefix}.short_conv.in.weight"),
                    3 * d.hidden * d.hidden,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.short_conv.kernel.weight"),
                    d.hidden * d.conv_kernel,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.short_conv.out.weight"),
                    d.hidden * d.hidden,
                    false,
                )?;
            }
            Mixer::CrossAttention => {
                self.fill(
                    &format!("{prefix}.cross.q_proj.weight"),
                    d.query_width() * d.hidden,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.cross.k_proj.weight"),
                    d.key_width() * d.hidden,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.cross.v_proj.weight"),
                    d.value_width() * d.hidden,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.cross.o_proj.weight"),
                    d.hidden * d.context_width(),
                    false,
                )?;
                for part in ["q_norm", "k_norm"] {
                    self.fill(
                        &format!("{prefix}.cross.{part}.weight"),
                        d.head_dim,
                        true,
                    )?;
                }
                for part in ["attention_gate", "branch_gate"] {
                    self.fill(&format!("{prefix}.cross.{part}"), 1, false)?;
                }
            }
        }
        Ok(())
    }

    fn layer(&mut self, layer: usize) -> Result<()> {
        let d = self.dimensions;
        let architecture = self.architecture;
        let prefix = format!("layers.{layer}");
        // The published hybrid stacks lead with the mixer the family names,
        // which the plan places on the first block.
        if layer == 0 {
            self.mixer(&prefix)?;
        }
        for name in [
            "input_norm",
            "post_attention_norm",
            "pre_feedforward_norm",
            "post_feedforward_norm",
        ] {
            self.norm_pair(&format!("{prefix}.{name}"))?;
        }
        let bias = architecture.projection_bias;
        match architecture.attention {
            AttentionShape::GatedRecurrent => {
                for gate in ["forget", "input", "value", "gate"] {
                    self.fill(
                        &format!("{prefix}.{gate}.weight"),
                        d.hidden * d.hidden,
                        false,
                    )?;
                }
            }
            AttentionShape::MultiHeadLatent => {
                self.fill(
                    &format!("{prefix}.q_proj.weight"),
                    d.query_width() * d.hidden,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.kv_a.weight"),
                    d.latent * d.hidden,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.kv_a_norm.weight"),
                    d.latent,
                    true,
                )?;
                self.fill(
                    &format!("{prefix}.kv_b_key.weight"),
                    d.heads * d.latent_nope() * d.latent,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.kv_b_value.weight"),
                    d.heads * d.value_dim * d.latent,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.k_rope.weight"),
                    d.rope_dim * d.hidden,
                    false,
                )?;
            }
            AttentionShape::MultiHead
            | AttentionShape::GroupedQuery
            | AttentionShape::MultiQuery => {
                self.fill(
                    &format!("{prefix}.q_proj.weight"),
                    d.query_width() * d.hidden,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.k_proj.weight"),
                    d.key_width() * d.hidden,
                    false,
                )?;
                self.fill(
                    &format!("{prefix}.v_proj.weight"),
                    d.value_width() * d.hidden,
                    false,
                )?;
                if bias.attention() {
                    self.fill(
                        &format!("{prefix}.q_proj.bias"),
                        d.query_width(),
                        false,
                    )?;
                    self.fill(
                        &format!("{prefix}.k_proj.bias"),
                        d.key_width(),
                        false,
                    )?;
                    self.fill(
                        &format!("{prefix}.v_proj.bias"),
                        d.value_width(),
                        false,
                    )?;
                }
            }
        }
        if architecture.attention != AttentionShape::GatedRecurrent {
            self.fill(
                &format!("{prefix}.o_proj.weight"),
                d.hidden * d.context_width(),
                false,
            )?;
            if bias.everywhere() {
                self.fill(&format!("{prefix}.o_proj.bias"), d.hidden, false)?;
            }
        }
        if architecture.head_norm != HeadNorm::Absent {
            for name in ["q_norm", "k_norm"] {
                self.fill(
                    &format!("{prefix}.{name}.weight"),
                    d.head_dim,
                    true,
                )?;
                if architecture.head_norm == HeadNorm::LayerNorm {
                    self.fill(
                        &format!("{prefix}.{name}.bias"),
                        d.head_dim,
                        false,
                    )?;
                }
            }
        }
        if architecture.residual == model::ResidualForm::AltUpPerLayer {
            self.fill(
                &format!("{prefix}.altup.router.weight"),
                d.altup_inputs * d.hidden,
                false,
            )?;
            self.fill(
                &format!("{prefix}.altup.router_norm.weight"),
                d.hidden,
                true,
            )?;
            self.fill(
                &format!("{prefix}.altup.prediction.weight"),
                d.altup_inputs * d.altup_inputs * d.altup_inputs,
                false,
            )?;
            self.fill(
                &format!("{prefix}.altup.correction.weight"),
                d.altup_inputs * d.altup_inputs,
                false,
            )?;
            self.fill(&format!("{prefix}.altup.output_scale"), d.hidden, true)?;
            self.fill(
                &format!("{prefix}.laurel.down.weight"),
                d.laurel_rank * d.hidden,
                false,
            )?;
            self.fill(
                &format!("{prefix}.laurel.up.weight"),
                d.hidden * d.laurel_rank,
                false,
            )?;
            self.fill(&format!("{prefix}.laurel.norm.weight"), d.hidden, true)?;
            self.fill(
                &format!("{prefix}.per_layer_gate.weight"),
                d.per_layer_hidden * d.hidden,
                false,
            )?;
            self.fill(
                &format!("{prefix}.per_layer_out.weight"),
                d.hidden * d.per_layer_hidden,
                false,
            )?;
            self.fill(
                &format!("{prefix}.per_layer_norm.weight"),
                d.hidden,
                true,
            )?;
        }
        if architecture.attention_logits
            == super::model::AttentionLogits::Sink
        {
            self.fill(&format!("{prefix}.sink"), d.heads, false)?;
        }
        if architecture.feed_forward.routed() {
            self.fill(
                &format!("{prefix}.router.weight"),
                d.experts * d.hidden,
                false,
            )?;
            self.fill(&format!("{prefix}.router.bias"), d.experts, false)?;
            for expert in 0..d.experts {
                self.branch(&format!("{prefix}.expert.{expert}"))?;
            }
            if architecture.feed_forward.shared_expert() {
                self.branch(&format!("{prefix}.shared"))?;
            }
        } else {
            self.branch(&prefix)?;
        }
        Ok(())
    }

    fn branch(&mut self, prefix: &str) -> Result<()> {
        let d = self.dimensions;
        let gated = !self.architecture.feed_forward.ungated();
        if gated {
            self.fill(
                &format!("{prefix}.gate.weight"),
                d.intermediate * d.hidden,
                false,
            )?;
        }
        self.fill(
            &format!("{prefix}.up.weight"),
            d.intermediate * d.hidden,
            false,
        )?;
        self.fill(
            &format!("{prefix}.down.weight"),
            d.hidden * d.intermediate,
            false,
        )?;
        if self.architecture.projection_bias == ProjectionBias::All {
            self.fill(&format!("{prefix}.up.bias"), d.intermediate, false)?;
            self.fill(&format!("{prefix}.down.bias"), d.hidden, false)?;
            if gated {
                self.fill(
                    &format!("{prefix}.gate.bias"),
                    d.intermediate,
                    false,
                )?;
            }
        }
        Ok(())
    }

    fn norm_pair(&mut self, prefix: &str) -> Result<()> {
        let d = self.dimensions;
        self.fill(&format!("{prefix}.weight"), d.hidden, true)?;
        if self.architecture.normalization.offsets() {
            self.fill(&format!("{prefix}.bias"), d.hidden, false)?;
        }
        Ok(())
    }

    fn fill(&mut self, name: &str, length: usize, unit: bool) -> Result<()> {
        if length == 0 || length > 1 << 20 {
            return Err(Error::Invalid("synthetic tensor length out of range"));
        }
        let mut state = seed(self.architecture.name, name);
        let mut values = Vec::with_capacity(length);
        for _ in 0..length {
            let bits = mix(&mut state);
            values.push(if unit {
                norm_value(bits)?
            } else {
                weight_value(bits)?
            });
        }
        let packed = encode_tensor(self.encoding, &values)?;
        // The accelerator holds weights as brain floats, so the checkpoint
        // keeps the brain float rendering of what the encoding reproduces.
        // That rendering is what a forward pass on the chip reads for a
        // published checkpoint in this encoding.
        let reproduced: Vec<f32> = decode_tensor(self.encoding, &packed, length)?
            .into_iter()
            .map(|value| from_bf16(to_bf16(value)))
            .collect();
        self.packed.insert(name.to_owned(), packed);
        self.tensors.insert(name.to_owned(), reproduced);
        Ok(())
    }

    /// The architecture this checkpoint serves.
    pub fn architecture(&self) -> &'static Architecture {
        self.architecture
    }

    /// The encoding this checkpoint stores its weights in.
    pub const fn encoding(&self) -> CheckpointEncoding {
        self.encoding
    }

    /// The packed bytes of one tensor, as the encoding stores them.
    pub fn packed(&self, name: &str) -> Result<&[u8]> {
        self.packed
            .get(name)
            .map(Vec::as_slice)
            .ok_or(Error::Invalid("synthetic checkpoint tensor is absent"))
    }

    /// The packed bytes of every tensor, concatenated in name order. This is
    /// the byte stream a published checkpoint in this encoding delivers.
    pub fn stream(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for block in self.packed.values() {
            bytes.extend_from_slice(block);
        }
        bytes
    }

    /// Count of bytes the packed stream occupies.
    pub fn encoded_bytes(&self) -> usize {
        self.packed.values().map(Vec::len).sum()
    }

    /// The four-lane digest of the packed stream. Lane `k` absorbs the stream
    /// bytes whose index leaves remainder `k` on division by four, under the
    /// Fowler-Noll-Vo mixing the checkpoint seeds use, so a single changed
    /// byte moves the digest.
    pub fn digest(&self) -> [u8; 32] {
        let mut lanes = [0xcbf2_9ce4_8422_2325_u64; 4];
        for (index, byte) in self.stream().iter().enumerate() {
            let lane = &mut lanes[index % 4];
            *lane = (*lane ^ u64::from(*byte))
                .wrapping_mul(0x0000_0100_0000_01b3);
        }
        let mut record = [0; 32];
        for (slot, lane) in record.as_chunks_mut::<8>().0.iter_mut().zip(lanes)
        {
            slot.copy_from_slice(&lane.to_le_bytes());
        }
        record
    }

    /// The 256-byte receipt a probe case publishes to caller-owned device
    /// memory: the identity record, the packed-stream digest, and the leading
    /// witness bytes of the packed stream itself. The chip therefore holds
    /// both the architecture identity and the encoded checkpoint bytes.
    pub fn receipt(
        &self,
        identity: &[u8; super::model::IDENTITY_BYTES],
    ) -> [u8; RECEIPT_BYTES] {
        let mut record = [0; RECEIPT_BYTES];
        record[..identity.len()].copy_from_slice(identity);
        let digest = self.digest();
        record[identity.len()..identity.len() + digest.len()]
            .copy_from_slice(&digest);
        let stream = self.stream();
        let witness = stream.len().min(WITNESS_BYTES);
        let start = identity.len() + digest.len();
        record[start..start + witness].copy_from_slice(&stream[..witness]);
        record
    }

    /// The shapes this checkpoint uses.
    pub fn dimensions(&self) -> Dimensions {
        self.dimensions
    }

    /// The named tensor, or an error naming an absent tensor.
    pub fn tensor(&self, name: &str) -> Result<&[f32]> {
        self.tensors
            .get(name)
            .map(Vec::as_slice)
            .ok_or(Error::Invalid("synthetic checkpoint tensor is absent"))
    }

    /// The named tensor when the architecture carries it.
    pub fn optional(&self, name: &str) -> Option<&[f32]> {
        self.tensors.get(name).map(Vec::as_slice)
    }

    /// Every tensor name this checkpoint carries, in sorted order.
    pub fn names(&self) -> impl ExactSizeIterator<Item = &str> {
        self.tensors.keys().map(String::as_str)
    }

    /// Count of scalar values across every tensor.
    pub fn values(&self) -> usize {
        self.tensors.values().map(Vec::len).sum()
    }

    /// The prompt token identifiers the probe decodes, derived from the
    /// architecture name so each case reads its own prompt.
    pub fn prompt(&self) -> Vec<usize> {
        let mut state = seed(self.architecture.name, "prompt");
        (0..self.dimensions.positions)
            .map(|_| {
                let bits = mix(&mut state);
                usize::try_from(bits % 16).unwrap_or(0)
                    % self.dimensions.vocab
            })
            .collect()
    }
}
