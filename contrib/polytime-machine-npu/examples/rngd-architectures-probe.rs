//! Run every decoder architecture and every checkpoint encoding the crate
//! covers on RNGD in one session.
//!
//! The Ollama catalog groups 240 published models into architecture families
//! and stores each of them in one of six checkpoint encodings.
//! `model::ARCHITECTURES` names the decoder configurations those families
//! decode through, spread across thirteen axes: head layout, per-head
//! normalization, hidden normalization, residual arrangement, feed-forward
//! branch, position encoding, attention mask, score treatment, score scale,
//! logit policy, projection bias, embedding join and vocabulary head.
//! `model::CheckpointEncoding` names the fourteenth axis: the file type the weights arrive in, one of binary16, brain
//! float, thirty-two-value signed blocks, thirty-two-value four-bit blocks,
//! two-hundred-fifty-six-value four-bit superblocks, and micro-scaled
//! four-bit floats. `model::cases()` pairs the two axes into `CASE_COUNT`
//! cases: every architecture under a rotating encoding, followed by one case
//! per encoding that holds the architecture fixed. One run decodes a tiny
//! synthetic checkpoint for each case on the accelerator, recomputes the same
//! case from an independent software model inside this example, and prints
//! one JSON line carrying both logit vectors and their agreement.
//!
//! The run prints one row per case in `model::cases()` order and prints every
//! row it reaches. A case whose host side declines, a case whose accelerator
//! run declines and a case that agrees with its model each carry their answer
//! in the row, so the row count a run prints equals `model::CASE_COUNT` and a
//! single refusing architecture leaves the rest of the sweep intact.
//!
//! Every linear projection runs through `Session::matvec_large`, so the DPE
//! carries the contractions. Every normalization, activation, softmax, gate
//! and residual sum runs through `compute::Program`, so the floating-point
//! cluster carries the elementwise arithmetic. Each case also publishes a
//! 256-byte receipt through a native Tensor DMA task into a caller-owned DRAM
//! window and reads it back. The receipt carries the architecture identity
//! record, the digest of the packed checkpoint stream and the leading bytes
//! of that stream, so the chip holds the encoded checkpoint that ran.
use polytime_machine_npu::arch::furiosa::rngd::{
    decoder::{self, selection, Plan, Weights},
    model::{
        self, AttentionLogits, AttentionShape, EmbeddingJoin,
        FeedForward, HeadNorm, LogitPolicy, Mixer, Normalization,
        ResidualForm, Rotary, VocabularyHead,
    },
    runtime::Session,
    task,
    tensor::{self, Constants, Dimensions, LongRope, SyntheticCheckpoint},
};
use polytime_machine_npu::{Error as NpuError, Result as NpuResult};
use std::{
    collections::BTreeMap, error::Error, thread::sleep, time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const REOPEN_ATTEMPTS: u32 = 40;
const REOPEN_PAUSE: Duration = Duration::from_millis(1500);
/// Agreement bound between the device logits and the software model. The
/// pipeline rounds activations to BF16 at every contraction boundary, so a
/// logit lands inside a few units in the last place of that encoding.
const TOLERANCE: f32 = 1.0 / 64.0;
/// Stabilizer the gated delta unit normalization carries, which stands apart
/// from the hidden-state stabilizer the block reads.
const UNIT_NORM_EPSILON: f64 = 1e-6;

fn open(chip: u8, boot: &[u8], firmware: &[u8]) -> Result<Session> {
    let mut last = None;
    for attempt in 0..REOPEN_ATTEMPTS {
        match Session::open(chip, boot, firmware, Duration::from_secs(5)) {
            Ok(session) => return Ok(session),
            Err(error) => {
                eprintln!("chip {chip} reopen attempt {attempt}: {error}");
                last = Some(error);
                sleep(REOPEN_PAUSE);
            }
        }
    }
    Err(last.map_or_else(|| "no reopen attempt ran".into(), Box::<dyn Error>::from))
}

/// Round one float to the nearest BF16 value, ties to even.
fn round_bf16(value: f32) -> f32 {
    let bits = value.to_bits();
    let carry = (bits >> 16) & 1;
    let rounded = bits.wrapping_add(0x7fff + carry);
    f32::from_bits(rounded & 0xffff_0000)
}

/// Narrow one double to the nearest float through its decimal form.
fn narrow(value: f64) -> f32 {
    format!("{value:e}").parse().unwrap_or(f32::NAN)
}

/// Round one double to the BF16 grid the accelerator pipeline uses.
fn grid(value: f64) -> f64 {
    f64::from(round_bf16(narrow(value)))
}

/// Widen an index into a double.
fn count(value: usize) -> Result<f64> {
    Ok(f64::from(u16::try_from(value)?))
}

/// The Gauss error function, from its Taylor series inside the range the
/// Gaussian-error unit reaches and from its limit beyond that range.
fn erf(x: f64) -> f64 {
    if x.abs() >= 4.0 {
        return x.signum();
    }
    let mut term = x;
    let mut sum = x;
    for k in 1..80 {
        let k = f64::from(k);
        term *= -x * x / k;
        sum += term / (2.0 * k + 1.0);
    }
    sum * 2.0 / std::f64::consts::PI.sqrt()
}

/// The Gaussian-error unit the accelerator builds from the error function:
/// `0.5*x*(1+erf(x/sqrt(2)))`.
fn gelu(x: f64) -> f64 {
    0.5 * x * (1.0 + erf(x / std::f64::consts::SQRT_2))
}

/// The tanh-approximated Gaussian-error unit the accelerator builds:
/// `0.5*x*(1+tanh(sqrt(2/pi)*(x+0.044715*x^3)))`. The two coefficients carry
/// the float widths `compute::Program::gelu_tanh` programs, so the software
/// model reads the constants the device reads.
fn gelu_tanh(x: f64) -> f64 {
    let cubic = f64::from(0.044_715_f32);
    let root = f64::from(0.797_884_56_f32);
    0.5 * x * (1.0 + (root * (x + cubic * x * x * x)).tanh())
}

/// The sigmoid-linear unit: `x/(1+exp(-x))`.
fn silu(x: f64) -> f64 {
    x / (1.0 + (-x).exp())
}

/// The logistic sigmoid: `1/(1+exp(-x))`.
fn logistic(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

/// The learned weight a projection-wide head normalization reads. That
/// operator divides one whole projection by its own root mean square, so it
/// reads one weight per projected entry, and the checkpoint's head-wide row
/// repeats across the heads that projection carries.
fn projection_norm_weight(
    checkpoint: &SyntheticCheckpoint,
    name: &str,
) -> Option<Vec<f32>> {
    if !checkpoint.architecture().head_norm.projection_wide() {
        return None;
    }
    let d = checkpoint.dimensions();
    let heads = if name.ends_with(".q_norm.weight") {
        d.heads
    } else if name.ends_with(".k_norm.weight") {
        d.kv_heads
    } else {
        return None;
    };
    let row = checkpoint.tensor(name).ok()?;
    if row.len() != d.head_dim {
        return None;
    }
    Some(row.repeat(heads))
}

/// A synthetic checkpoint together with the brain float rows the accelerator
/// converted once for this case. The decoder reads both through one trait, so
/// the same forward pass serves probe cases and published checkpoints.
struct CachedCheckpoint<'a> {
    checkpoint: &'a SyntheticCheckpoint,
    rows: BTreeMap<String, Vec<u16>>,
}

impl<'a> CachedCheckpoint<'a> {
    /// Convert every checkpoint tensor to BF16 on the accelerator once.
    fn build(
        session: &mut Session,
        checkpoint: &'a SyntheticCheckpoint,
    ) -> Result<Self> {
        let names: Vec<String> = checkpoint.names().map(str::to_owned).collect();
        let mut rows = BTreeMap::new();
        for name in names {
            let values = checkpoint.tensor(&name)?;
            rows.insert(name, session.to_bf16(values)?);
        }
        Ok(Self { checkpoint, rows })
    }
}

impl Weights for CachedCheckpoint<'_> {
    fn tensor(&mut self, name: &str) -> NpuResult<Vec<f32>> {
        if let Some(widened) = projection_norm_weight(self.checkpoint, name) {
            return Ok(widened);
        }
        self.checkpoint.tensor(name).map(<[f32]>::to_vec)
    }

    fn optional(&mut self, name: &str) -> NpuResult<Option<Vec<f32>>> {
        Ok(self.checkpoint.optional(name).map(<[f32]>::to_vec))
    }

    fn rows(&mut self, name: &str) -> NpuResult<Vec<u16>> {
        self.rows.get(name).cloned().ok_or(NpuError::Invalid(
            "the case carries every projection the architecture reads",
        ))
    }

    fn embedding(&mut self, token: usize, hidden: usize) -> NpuResult<Vec<f32>> {
        let table = self.checkpoint.tensor("embed_tokens")?;
        let start = token * hidden;
        table.get(start..start + hidden).map(<[f32]>::to_vec).ok_or(
            NpuError::Invalid("the prompt token indexes the embedding table"),
        )
    }

    fn position(
        &mut self,
        position: usize,
        hidden: usize,
    ) -> NpuResult<Vec<f32>> {
        let table = self.checkpoint.tensor("position_embedding")?;
        let start = position * hidden;
        table.get(start..start + hidden).map(<[f32]>::to_vec).ok_or(
            NpuError::Invalid("the prompt position indexes the learned table"),
        )
    }

    fn per_layer_embedding(
        &mut self,
        token: usize,
        width: usize,
    ) -> NpuResult<Vec<f32>> {
        let table = self.checkpoint.tensor("per_layer_embedding")?;
        let start = token * width;
        table.get(start..start + width).map(<[f32]>::to_vec).ok_or(
            NpuError::Invalid(
                "the prompt token indexes the per-layer input table",
            ),
        )
    }

    fn segment(
        &mut self,
        segment: usize,
        hidden: usize,
    ) -> NpuResult<Vec<f32>> {
        let table = self.checkpoint.tensor("token_type_embedding")?;
        let start = segment * hidden;
        table.get(start..start + hidden).map(<[f32]>::to_vec).ok_or(
            NpuError::Invalid("the segment identifier indexes the type table"),
        )
    }
}

/// Contract one row-major matrix with a vector, carrying the activation as
/// the two brain float terms the accelerator contraction splits it into.
fn contract(weights: &[f32], input: &[f64], rows: usize) -> Vec<f64> {
    let columns = input.len();
    let encoded: Vec<f64> = input
        .iter()
        .map(|value| {
            let high = grid(*value);
            high + grid(f64::from(narrow(*value)) - high)
        })
        .collect();
    (0..rows)
        .map(|row| {
            let mut sum = 0.0;
            for (column, value) in encoded.iter().enumerate() {
                sum += f64::from(round_bf16(weights[row * columns + column]))
                    * value;
            }
            sum
        })
        .collect()
}

/// Root mean square scaling by a learned weight in the software model.
fn model_rms(values: &[f64], weight: &[f32], epsilon: f64) -> Vec<f64> {
    let width = values.len().max(1);
    let scale = f64::from(u16::try_from(width).unwrap_or(1));
    let mean = values.iter().map(|value| value * value).sum::<f64>() / scale;
    let deviation = (mean + epsilon).sqrt();
    values
        .iter()
        .zip(weight)
        .map(|(value, learned)| value / deviation * f64::from(*learned))
        .collect()
}

/// Hidden-state normalization in the software model.
fn model_normalize(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    values: &[f64],
    prefix: &str,
) -> Result<Vec<f64>> {
    let weight = checkpoint.tensor(&format!("{prefix}.weight"))?;
    let offset = checkpoint.optional(&format!("{prefix}.bias"));
    let epsilon = f64::from(plan.constants.epsilon);
    let width = count(values.len())?;
    Ok(match plan.architecture.normalization {
        Normalization::RmsNorm | Normalization::RmsNormUnitOffset => {
            let mean =
                values.iter().map(|value| value * value).sum::<f64>() / width;
            let deviation = (mean + epsilon).sqrt();
            let unit = plan.architecture.normalization
                == Normalization::RmsNormUnitOffset;
            values
                .iter()
                .zip(weight)
                .map(|(value, learned)| {
                    let scaled = value / deviation;
                    let product = scaled * f64::from(*learned);
                    if unit {
                        product + scaled
                    } else {
                        product
                    }
                })
                .collect()
        }
        Normalization::LayerNorm
        | Normalization::LayerNormWithoutBias
        | Normalization::LayerNormUnitOffset => {
            let mean = values.iter().sum::<f64>() / width;
            let centered: Vec<f64> =
                values.iter().map(|value| value - mean).collect();
            let variance =
                centered.iter().map(|value| value * value).sum::<f64>() / width;
            let deviation = (variance + epsilon).sqrt();
            let unit = plan.architecture.normalization
                == Normalization::LayerNormUnitOffset;
            let bias_terms = if plan.architecture.normalization.offsets() {
                offset
            } else {
                None
            };
            centered
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    let scaled = value / deviation;
                    let learned = scaled * f64::from(weight[index]);
                    let product =
                        if unit { learned + scaled } else { learned };
                    match bias_terms {
                        Some(terms) => product + f64::from(terms[index]),
                        None => product,
                    }
                })
                .collect()
        }
    })
}

/// Per-head normalization in the software model.
fn model_normalize_heads(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    values: &[f64],
    heads: usize,
    prefix: &str,
) -> Result<Vec<f64>> {
    if plan.architecture.head_norm == HeadNorm::Absent {
        return Ok(values.to_vec());
    }
    if plan.architecture.head_norm.projection_wide() {
        // One root mean square covers the whole projection, and the learned
        // weight carries one entry per projected value.
        let name = format!("{prefix}.weight");
        let weight = projection_norm_weight(checkpoint, &name)
            .ok_or("a projection-wide head normalization names its weight")?;
        let width = heads * plan.dimensions.head_dim;
        return Ok(model_rms(
            &values[..width],
            &weight,
            f64::from(plan.constants.epsilon),
        ));
    }
    let weight = checkpoint.tensor(&format!("{prefix}.weight"))?;
    let offset = checkpoint.optional(&format!("{prefix}.bias"));
    let epsilon = f64::from(plan.constants.epsilon);
    let head_dim = plan.dimensions.head_dim;
    let width = count(head_dim)?;
    let mut output = Vec::with_capacity(values.len());
    for head in 0..heads {
        let slice = &values[head * head_dim..head * head_dim + head_dim];
        match plan.architecture.head_norm {
            HeadNorm::Absent | HeadNorm::RmsNormProjection => {
                output.extend_from_slice(slice)
            }
            HeadNorm::RmsNormUnweighted => {
                let mean =
                    slice.iter().map(|value| value * value).sum::<f64>()
                        / width;
                let deviation = (mean + epsilon).sqrt();
                for value in slice {
                    output.push(value / deviation);
                }
            }
            HeadNorm::RmsNorm | HeadNorm::RmsNormWithValue => {
                let mean =
                    slice.iter().map(|value| value * value).sum::<f64>() / width;
                let deviation = (mean + epsilon).sqrt();
                for (index, value) in slice.iter().enumerate() {
                    output.push(value / deviation * f64::from(weight[index]));
                }
            }
            HeadNorm::LayerNorm => {
                let mean = slice.iter().sum::<f64>() / width;
                let centered: Vec<f64> =
                    slice.iter().map(|value| value - mean).collect();
                let variance = centered
                    .iter()
                    .map(|value| value * value)
                    .sum::<f64>()
                    / width;
                let deviation = (variance + epsilon).sqrt();
                for (index, value) in centered.iter().enumerate() {
                    let product =
                        value / deviation * f64::from(weight[index]);
                    output.push(match offset {
                        Some(terms) => product + f64::from(terms[index]),
                        None => product,
                    });
                }
            }
            HeadNorm::RmsNormUnitOffset => {
                let mean =
                    slice.iter().map(|value| value * value).sum::<f64>() / width;
                let deviation = (mean + epsilon).sqrt();
                for (index, value) in slice.iter().enumerate() {
                    let unit = value / deviation;
                    output.push(unit * f64::from(weight[index]) + unit);
                }
            }
        }
    }
    Ok(output)
}

/// Scale-free per-head normalization of the value heads, which the head
/// normalization that carries a value term applies with a weight of ones.
fn model_normalize_value_heads(
    plan: &Plan,
    values: &[f64],
    heads: usize,
) -> Vec<f64> {
    if !plan.architecture.head_norm.normalizes_values() {
        return values.to_vec();
    }
    let width = plan.dimensions.head_dim;
    let epsilon = f64::from(plan.constants.epsilon);
    let unit = vec![1.0_f32; width];
    let mut output = Vec::with_capacity(values.len());
    for head in 0..heads {
        let slice = &values[head * width..head * width + width];
        output.extend(model_rms(slice, &unit, epsilon));
    }
    output
}

/// Max-subtracted softmax in the software model.
fn model_softmax(values: &[f64]) -> Vec<f64> {
    let peak = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let exponentials: Vec<f64> =
        values.iter().map(|value| (value - peak).exp()).collect();
    let total: f64 = exponentials.iter().sum();
    exponentials.iter().map(|value| value / total).collect()
}

/// Rotate the leading entries of every head in the software model.
#[expect(clippy::too_many_arguments, reason = "one rotation descriptor")]
fn model_rotate(
    values: &[f64],
    heads: usize,
    head_dim: usize,
    offset: usize,
    rope_dim: usize,
    cosines: &[f32],
    sines: &[f32],
    adjacent: bool,
) -> Vec<f64> {
    let pairs = rope_dim / 2;
    let mut output = values.to_vec();
    for head in 0..heads {
        let start = head * head_dim + offset;
        for pair in 0..pairs {
            let (first, second) = if adjacent {
                (start + 2 * pair, start + 2 * pair + 1)
            } else {
                (start + pair, start + pairs + pair)
            };
            let low = values[first];
            let high = values[second];
            let cosine = f64::from(cosines[pair]);
            let sine = f64::from(sines[pair]);
            output[first] = low * cosine - high * sine;
            output[second] = high * cosine + low * sine;
        }
    }
    output
}

/// One feed-forward branch in the software model.
fn model_branch(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    input: &[f64],
    prefix: &str,
    interior: usize,
) -> Result<Vec<f64>> {
    let d = plan.dimensions;
    let kind = plan.architecture.feed_forward;
    let everywhere = plan.architecture.projection_bias.everywhere();
    let mut up = contract(
        checkpoint.tensor(&format!("{prefix}.up.weight"))?,
        input,
        interior,
    );
    if everywhere {
        let terms = checkpoint.tensor(&format!("{prefix}.up.bias"))?;
        for (value, term) in up.iter_mut().zip(terms) {
            *value += f64::from(*term);
        }
    }
    // The match names every branch the axis carries, so a branch the crate
    // adds later reaches this model through the compiler rather than through
    // a wildcard that reads a gate projection the checkpoint never holds.
    let hidden: Vec<f64> = match kind {
        FeedForward::Mlp => up.iter().copied().map(gelu).collect(),
        FeedForward::MlpGeluTanh => {
            up.iter().copied().map(gelu_tanh).collect()
        }
        FeedForward::MlpSquaredRelu
        | FeedForward::MixtureSigmoidSharedRelu => {
            up.iter().map(|value| value.max(0.0).powi(2)).collect()
        }
        FeedForward::MixtureClampedSwiglu => {
            let limit = f64::from(plan.constants.expert_limit);
            let alpha = f64::from(plan.constants.expert_alpha);
            let mut gate = contract(
                checkpoint.tensor(&format!("{prefix}.gate.weight"))?,
                input,
                interior,
            );
            if everywhere {
                let terms =
                    checkpoint.tensor(&format!("{prefix}.gate.bias"))?;
                for (value, term) in gate.iter_mut().zip(terms) {
                    *value += f64::from(*term);
                }
            }
            gate.iter()
                .zip(&up)
                .map(|(left, right)| {
                    let bounded = left.min(limit);
                    let held = right.min(limit).max(-limit);
                    let opened = logistic(bounded * alpha);
                    (held + 1.0) * bounded * opened
                })
                .collect()
        }
        FeedForward::GatedSilu
        | FeedForward::GatedGelu
        | FeedForward::MixtureSoftmaxTopK
        | FeedForward::MixtureSoftmaxShared
        | FeedForward::MixtureSigmoid
        | FeedForward::MixtureSigmoidTopOneShared
        | FeedForward::MixtureSigmoidShared => {
            let gate = contract(
                checkpoint.tensor(&format!("{prefix}.gate.weight"))?,
                input,
                interior,
            );
            let activated: Vec<f64> = if kind == FeedForward::GatedGelu {
                gate.iter().copied().map(gelu_tanh).collect()
            } else {
                gate.iter().copied().map(silu).collect()
            };
            activated
                .iter()
                .zip(&up)
                .map(|(left, right)| left * right)
                .collect()
        }
    };
    let mut down = contract(
        checkpoint.tensor(&format!("{prefix}.down.weight"))?,
        &hidden,
        d.hidden,
    );
    if everywhere {
        let terms = checkpoint.tensor(&format!("{prefix}.down.bias"))?;
        for (value, term) in down.iter_mut().zip(terms) {
            *value += f64::from(*term);
        }
    }
    Ok(down)
}

/// The always-on shared branch a routed layer adds beside its experts. The
/// shared width stands on its own dimension, so a configuration that widens
/// the shared branch reads that width here.
fn model_shared_branch(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    input: &[f64],
    layer: usize,
) -> Result<Vec<f64>> {
    let d = plan.dimensions;
    let interior = if d.shared_intermediate > 0 {
        d.shared_intermediate
    } else {
        plan.branch_width(layer)
    };
    let mut shared = model_branch(
        plan,
        checkpoint,
        input,
        &format!("layers.{layer}.shared"),
        interior,
    )?;
    if let Some(row) = checkpoint.optional(&format!("layers.{layer}.shared_gate"))
    {
        let raw = contract(row, input, 1);
        let factor = logistic(raw[0]);
        for value in &mut shared {
            *value *= factor;
        }
    }
    Ok(shared)
}

/// The feed-forward output for one position in the software model. The
/// router reads its learned offsets, the selected weights divide by their own
/// sum when the configuration names that normalization, and the combined
/// expert output reads the routed multiplier the configuration names.
fn model_feed_forward(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    input: &[f64],
    layer: usize,
) -> Result<Vec<f64>> {
    let d = plan.dimensions;
    let c = plan.constants;
    let kind = plan.branch_kind(layer);
    let interior = plan.branch_width(layer);
    let prefix = format!("layers.{layer}");
    if !plan.routes(layer) {
        return model_branch(plan, checkpoint, input, &prefix, interior);
    }
    let logits = contract(
        checkpoint.tensor(&format!("{prefix}.router.weight"))?,
        input,
        d.experts,
    );
    let offsets = checkpoint.optional(&format!("{prefix}.router.bias"));
    if kind.top_one() {
        // The single-expert router weights its one expert by the logistic of
        // that expert's own logit and reads no normalization.
        let narrowed: Vec<f32> =
            logits.iter().map(|value| narrow(*value)).collect();
        let chosen = selection(&narrowed, 1);
        let expert =
            *chosen.first().ok_or("a single-expert router selects one")?;
        let factor = logistic(logits[expert]);
        let produced = model_branch(
            plan,
            checkpoint,
            input,
            &format!("{prefix}.expert.{expert}"),
            interior,
        )?;
        let mut output: Vec<f64> =
            produced.iter().map(|value| value * factor).collect();
        let routed = f64::from(c.routed_scale);
        if c.routed_scale != 1.0 {
            for value in &mut output {
                *value *= routed;
            }
        }
        if kind.shared_expert() {
            let shared =
                model_shared_branch(plan, checkpoint, input, layer)?;
            for (value, term) in output.iter_mut().zip(&shared) {
                *value += term;
            }
        }
        return Ok(output);
    }
    let (weights, scores) = if kind.sigmoid_router() {
        // The logistic router weights its experts by the logistic of each
        // logit and selects them by those weights shifted by the offsets.
        let gated: Vec<f64> = logits.iter().copied().map(logistic).collect();
        let scores: Vec<f64> = match offsets {
            Some(terms) => gated
                .iter()
                .zip(terms)
                .map(|(value, term)| value + f64::from(*term))
                .collect(),
            None => gated.clone(),
        };
        (gated, scores)
    } else {
        // The softmax router carries its offsets in the logits, so the
        // selection and the weights both read the shifted values.
        let shifted: Vec<f64> = match offsets {
            Some(terms) => logits
                .iter()
                .zip(terms)
                .map(|(value, term)| value + f64::from(*term))
                .collect(),
            None => logits.clone(),
        };
        let probabilities = model_softmax(&shifted);
        let scores = probabilities.clone();
        (probabilities, scores)
    };
    let narrowed: Vec<f32> = scores.iter().map(|value| narrow(*value)).collect();
    let chosen = selection(&narrowed, d.top_k);
    let selected: Vec<f64> =
        chosen.iter().map(|index| weights[*index]).collect();
    let normalized: Vec<f64> = if c.normalize_routing {
        let total: f64 = selected.iter().sum::<f64>() + 1e-20;
        selected.iter().map(|value| value / total).collect()
    } else {
        selected.clone()
    };
    let mut output = vec![0.0; d.hidden];
    for (slot, expert) in chosen.iter().enumerate() {
        let produced = model_branch(
            plan,
            checkpoint,
            input,
            &format!("{prefix}.expert.{expert}"),
            interior,
        )?;
        for (value, term) in output.iter_mut().zip(&produced) {
            *value += normalized[slot] * term;
        }
    }
    if c.routed_scale != 1.0 {
        let routed = f64::from(c.routed_scale);
        for value in &mut output {
            *value *= routed;
        }
    }
    if kind.shared_expert() {
        let shared = model_shared_branch(plan, checkpoint, input, layer)?;
        for (value, term) in output.iter_mut().zip(&shared) {
            *value += term;
        }
    }
    Ok(output)
}

/// The softplus the accelerator builds: `max(x,0) + ln(1+exp(-|x|))`.
fn softplus(x: f64) -> f64 {
    x.max(0.0) + (1.0 + (-x.abs()).exp()).ln()
}

/// One causal depthwise convolution over the last `kernel` positions of a
/// ring buffer, in the software model. `history` holds the most recent rows
/// oldest first, and a run shorter than the kernel reads zero for the
/// positions ahead of it.
fn model_depthwise(
    history: &[Vec<f64>],
    weight: &[f32],
    channels: usize,
    kernel: usize,
) -> Vec<f64> {
    let mut outputs = Vec::with_capacity(channels);
    for channel in 0..channels {
        let mut sum = 0.0;
        for slot in 0..kernel {
            let depth = kernel - slot;
            let value = match history.len().checked_sub(depth) {
                Some(index) => history[index][channel],
                None => 0.0,
            };
            sum += value * f64::from(weight[channel * kernel + slot]);
        }
        outputs.push(sum);
    }
    outputs
}

/// Push one row into a ring buffer that keeps the last `kernel` positions.
fn model_push(history: &mut Vec<Vec<f64>>, row: Vec<f64>, kernel: usize) {
    history.push(row);
    while history.len() > kernel {
        history.remove(0);
    }
}

/// Divide each head by the square root of its own sum of squares plus a
/// stabilizer, in the software model.
fn model_l2(values: &[f64], heads: usize, width: usize, epsilon: f64) -> Vec<f64> {
    let mut outputs = Vec::with_capacity(values.len());
    for head in 0..heads {
        let slice = &values[head * width..head * width + width];
        let sum: f64 = slice.iter().map(|value| value * value).sum();
        let length = (sum + epsilon).sqrt();
        for value in slice {
            outputs.push(value / length);
        }
    }
    outputs
}

/// Gate each group by the sigmoid-linear unit of its own gate, divide by the
/// root mean square of that product and scale by a learned weight, in the
/// software model.
fn model_gated_rms(
    values: &[f64],
    gate: &[f64],
    weight: &[f32],
    groups: usize,
    epsilon: f64,
) -> Result<Vec<f64>> {
    let width = values.len() / groups.max(1);
    let scale = count(width)?;
    let mut outputs = Vec::with_capacity(values.len());
    for group in 0..groups {
        let base = group * width;
        let gated: Vec<f64> = (0..width)
            .map(|entry| values[base + entry] * silu(gate[base + entry]))
            .collect();
        let mean =
            gated.iter().map(|value| value * value).sum::<f64>() / scale;
        let deviation = (mean + epsilon).sqrt();
        for (entry, value) in gated.iter().enumerate() {
            outputs.push(value / deviation * f64::from(weight[entry]));
        }
    }
    Ok(outputs)
}

/// The gated delta recurrence one linear-attention block runs, for one
/// position, in the software model.
fn model_gated_delta(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    input: &[f64],
    layer: usize,
    state: &mut Vec<f64>,
    history: &mut Vec<Vec<f64>>,
) -> Result<Vec<f64>> {
    let d = plan.dimensions;
    let prefix = format!("layers.{layer}");
    let keys = d.linear_key_heads;
    let values = d.linear_value_heads;
    let group = d.linear_group();
    let key_dim = d.linear_key_head_dim;
    let value_dim = d.linear_value_head_dim;
    let span = value_dim * key_dim;
    if state.len() != values * span {
        state.clear();
        state.resize(values * span, 0.0);
    }
    let fused = contract(
        checkpoint.tensor(&format!("{prefix}.linear.qkvz.weight"))?,
        input,
        d.linear_qkvz_width(),
    );
    let scalars = contract(
        checkpoint.tensor(&format!("{prefix}.linear.ba.weight"))?,
        input,
        d.linear_ba_width(),
    );
    let stride = d.linear_group_width();
    let mut stream = Vec::with_capacity(d.linear_conv_width());
    let mut gate = Vec::with_capacity(values * value_dim);
    for head in 0..keys {
        let base = head * stride;
        stream.extend_from_slice(&fused[base..base + key_dim]);
    }
    for head in 0..keys {
        let base = head * stride + key_dim;
        stream.extend_from_slice(&fused[base..base + key_dim]);
    }
    for head in 0..keys {
        let base = head * stride + 2 * key_dim;
        stream.extend_from_slice(&fused[base..base + group * value_dim]);
    }
    for head in 0..keys {
        let base = head * stride + 2 * key_dim + group * value_dim;
        gate.extend_from_slice(&fused[base..base + group * value_dim]);
    }
    model_push(history, stream, d.conv_kernel);
    let kernel = checkpoint.tensor(&format!("{prefix}.linear.conv.weight"))?;
    let mixed = model_depthwise(
        history,
        kernel,
        d.linear_conv_width(),
        d.conv_kernel,
    );
    let mixed: Vec<f64> = mixed.iter().copied().map(silu).collect();
    let key_width = keys * key_dim;
    let query = model_l2(&mixed[..key_width], keys, key_dim, UNIT_NORM_EPSILON);
    let key = model_l2(
        &mixed[key_width..2 * key_width],
        keys,
        key_dim,
        UNIT_NORM_EPSILON,
    );
    let carried = mixed[2 * key_width..].to_vec();
    let mut raw_gate = Vec::with_capacity(values);
    let mut raw_decay = Vec::with_capacity(values);
    for head in 0..keys {
        let base = head * 2 * group;
        raw_gate.extend_from_slice(&scalars[base..base + group]);
        raw_decay.extend_from_slice(&scalars[base + group..base + 2 * group]);
    }
    let beta: Vec<f64> = raw_gate.iter().copied().map(logistic).collect();
    let logarithm = checkpoint.tensor(&format!("{prefix}.linear.a_log"))?;
    let offset = checkpoint.tensor(&format!("{prefix}.linear.dt_bias"))?;
    let decay: Vec<f64> = (0..values)
        .map(|head| {
            let step = softplus(raw_decay[head] + f64::from(offset[head]));
            (-(f64::from(logarithm[head]).exp() * step)).exp()
        })
        .collect();
    let mut answer = Vec::with_capacity(values * value_dim);
    for head in 0..values {
        let source = head / group;
        let held: Vec<f64> = state[head * span..head * span + span]
            .iter()
            .map(|value| value * decay[head])
            .collect();
        let mut fresh = Vec::with_capacity(span);
        for row in 0..value_dim {
            let mut recalled = 0.0;
            for column in 0..key_dim {
                recalled +=
                    held[row * key_dim + column] * key[source * key_dim + column];
            }
            let delta = (carried[head * value_dim + row] - recalled) * beta[head];
            for column in 0..key_dim {
                fresh.push(
                    held[row * key_dim + column]
                        + delta * key[source * key_dim + column],
                );
            }
            let mut read = 0.0;
            for column in 0..key_dim {
                read += fresh[row * key_dim + column]
                    * query[source * key_dim + column];
            }
            answer.push(read);
        }
        state[head * span..head * span + span].copy_from_slice(&fresh);
    }
    let weight = checkpoint.tensor(&format!("{prefix}.linear.norm.weight"))?;
    let normalized = model_gated_rms(
        &answer,
        &gate,
        weight,
        values,
        f64::from(plan.constants.epsilon),
    )?;
    Ok(contract(
        checkpoint.tensor(&format!("{prefix}.linear.out.weight"))?,
        &normalized,
        d.hidden,
    ))
}

/// The selective scan one published state-space block runs, for one
/// position, in the software model.
fn model_selective_scan(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    input: &[f64],
    layer: usize,
    state: &mut Vec<f64>,
    history: &mut Vec<Vec<f64>>,
) -> Result<Vec<f64>> {
    let d = plan.dimensions;
    let c = plan.constants;
    let prefix = format!("layers.{layer}");
    let heads = d.linear_value_heads;
    let head_dim = d.linear_value_head_dim;
    let size = d.state_size;
    let groups = d.state_groups.max(1);
    let span = head_dim * size;
    if state.len() != heads * span {
        state.clear();
        state.resize(heads * span, 0.0);
    }
    let fused = contract(
        checkpoint.tensor(&format!("{prefix}.scan.in.weight"))?,
        input,
        d.scan_input_width(),
    );
    let inner = d.linear_value_width();
    let gate = fused[..inner].to_vec();
    let stream = fused[inner..inner + d.scan_conv_width()].to_vec();
    let step = fused[inner + d.scan_conv_width()..].to_vec();
    model_push(history, stream, d.conv_kernel);
    let kernel = checkpoint.tensor(&format!("{prefix}.scan.conv.weight"))?;
    let mut mixed =
        model_depthwise(history, kernel, d.scan_conv_width(), d.conv_kernel);
    if let Some(terms) = checkpoint.optional(&format!("{prefix}.scan.conv.bias"))
    {
        for (value, term) in mixed.iter_mut().zip(terms) {
            *value += f64::from(*term);
        }
    }
    let mixed: Vec<f64> = mixed.iter().copied().map(silu).collect();
    let carried = mixed[..inner].to_vec();
    let intake = mixed[inner..inner + groups * size].to_vec();
    let readout = mixed[inner + groups * size..].to_vec();
    let offset = checkpoint.tensor(&format!("{prefix}.scan.dt_bias"))?;
    let logarithm = checkpoint.tensor(&format!("{prefix}.scan.a_log"))?;
    let skip = checkpoint.tensor(&format!("{prefix}.scan.d"))?;
    let low = f64::from(c.time_step_low);
    let high = f64::from(c.time_step_high);
    let steps: Vec<f64> = (0..heads)
        .map(|head| {
            softplus(step[head] + f64::from(offset[head])).max(low).min(high)
        })
        .collect();
    let fade: Vec<f64> = (0..heads)
        .map(|head| (-(f64::from(logarithm[head]).exp() * steps[head])).exp())
        .collect();
    let per_group = heads / groups;
    let mut answer = Vec::with_capacity(inner);
    for head in 0..heads {
        let group = head / per_group;
        let mut fresh = Vec::with_capacity(span);
        for row in 0..head_dim {
            let driven = steps[head] * carried[head * head_dim + row];
            let mut read = 0.0;
            for column in 0..size {
                let value = state[head * span + row * size + column]
                    * fade[head]
                    + driven * intake[group * size + column];
                fresh.push(value);
                read += value * readout[group * size + column];
            }
            answer.push(
                read + f64::from(skip[head]) * carried[head * head_dim + row],
            );
        }
        state[head * span..head * span + span].copy_from_slice(&fresh);
    }
    let weight = checkpoint.tensor(&format!("{prefix}.scan.norm.weight"))?;
    let normalized = model_gated_rms(
        &answer,
        &gate,
        weight,
        groups,
        f64::from(plan.constants.epsilon),
    )?;
    Ok(contract(
        checkpoint.tensor(&format!("{prefix}.scan.out.weight"))?,
        &normalized,
        d.hidden,
    ))
}

/// The short convolution one published convolution block runs, for one
/// position, in the software model.
fn model_short_conv(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    input: &[f64],
    layer: usize,
    history: &mut Vec<Vec<f64>>,
) -> Result<Vec<f64>> {
    let d = plan.dimensions;
    let prefix = format!("layers.{layer}");
    let fused = contract(
        checkpoint.tensor(&format!("{prefix}.short_conv.in.weight"))?,
        input,
        3 * d.hidden,
    );
    let intake = &fused[..d.hidden];
    let readout = &fused[d.hidden..2 * d.hidden];
    let carried = &fused[2 * d.hidden..];
    let gated: Vec<f64> = intake
        .iter()
        .zip(carried)
        .map(|(left, right)| left * right)
        .collect();
    model_push(history, gated, d.conv_kernel);
    let kernel =
        checkpoint.tensor(&format!("{prefix}.short_conv.kernel.weight"))?;
    let mut mixed =
        model_depthwise(history, kernel, d.hidden, d.conv_kernel);
    if let Some(terms) =
        checkpoint.optional(&format!("{prefix}.short_conv.kernel.bias"))
    {
        for (value, term) in mixed.iter_mut().zip(terms) {
            *value += f64::from(*term);
        }
    }
    let released: Vec<f64> = readout
        .iter()
        .zip(&mixed)
        .map(|(left, right)| left * right)
        .collect();
    Ok(contract(
        checkpoint.tensor(&format!("{prefix}.short_conv.out.weight"))?,
        &released,
        d.hidden,
    ))
}

/// Token mixing for one layer in the software model.
fn model_mix(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    inputs: &[Vec<f64>],
    layer: usize,
) -> Result<Vec<Vec<f64>>> {
    let d = plan.dimensions;
    let a = plan.architecture;
    let prefix = format!("layers.{layer}");
    // A recurrent mixer walks the prompt one position at a time, carrying
    // its own state, so this model performs the arithmetic the decoder
    // performs position by position.
    match plan.mixes(layer) {
        Some(Mixer::GatedDelta) => {
            let mut state = Vec::new();
            let mut history = Vec::new();
            let mut outputs = Vec::with_capacity(inputs.len());
            for input in inputs {
                outputs.push(model_gated_delta(
                    plan,
                    checkpoint,
                    input,
                    layer,
                    &mut state,
                    &mut history,
                )?);
            }
            return Ok(outputs);
        }
        Some(Mixer::SelectiveScan) => {
            let mut state = Vec::new();
            let mut history = Vec::new();
            let mut outputs = Vec::with_capacity(inputs.len());
            for input in inputs {
                outputs.push(model_selective_scan(
                    plan,
                    checkpoint,
                    input,
                    layer,
                    &mut state,
                    &mut history,
                )?);
            }
            return Ok(outputs);
        }
        Some(Mixer::ShortConv) => {
            let mut history = Vec::new();
            let mut outputs = Vec::with_capacity(inputs.len());
            for input in inputs {
                outputs.push(model_short_conv(
                    plan, checkpoint, input, layer, &mut history,
                )?);
            }
            return Ok(outputs);
        }
        Some(Mixer::CrossAttention) => {
            return Err("a cross-attention block reads image encoder states"
                .into());
        }
        None => return Ok(vec![vec![0.0; d.hidden]; inputs.len()]),
        Some(Mixer::Attention) => {}
    }
    if a.attention == AttentionShape::GatedRecurrent {
        let mut state = vec![0.0; d.hidden];
        let mut outputs = Vec::with_capacity(inputs.len());
        for input in inputs {
            let gate = |name: &str| -> Result<Vec<f64>> {
                Ok(contract(
                    checkpoint.tensor(&format!("{prefix}.{name}.weight"))?,
                    input,
                    d.hidden,
                ))
            };
            let logistic = |values: Vec<f64>| -> Vec<f64> {
                values
                    .iter()
                    .map(|value| 1.0 / (1.0 + (-value).exp()))
                    .collect()
            };
            let forget = logistic(gate("forget")?);
            let intake = logistic(gate("input")?);
            let carried = gate("value")?;
            let release = logistic(gate("gate")?);
            for index in 0..d.hidden {
                state[index] = forget[index] * state[index]
                    + intake[index] * carried[index];
            }
            outputs.push(
                release
                    .iter()
                    .zip(&state)
                    .map(|(left, right)| left * right)
                    .collect(),
            );
        }
        return Ok(outputs);
    }
    let heads = d.heads;
    let kv = plan.key_heads();
    let group = plan.group();
    let mut queries = Vec::with_capacity(inputs.len());
    let mut keys = Vec::with_capacity(inputs.len());
    let mut values = Vec::with_capacity(inputs.len());
    for (position, input) in inputs.iter().enumerate() {
        let mut query = contract(
            checkpoint.tensor(&format!("{prefix}.q_proj.weight"))?,
            input,
            d.query_width(),
        );
        let (key, value) = if a.attention == AttentionShape::MultiHeadLatent {
            let latent = contract(
                checkpoint.tensor(&format!("{prefix}.kv_a.weight"))?,
                input,
                d.latent,
            );
            // The compressed latent reads its learned per-channel scale
            // before the key and value projections.
            let latent = model_rms(
                &latent,
                checkpoint.tensor(&format!("{prefix}.kv_a_norm.weight"))?,
                f64::from(plan.constants.epsilon),
            );
            let nope = contract(
                checkpoint.tensor(&format!("{prefix}.kv_b_key.weight"))?,
                &latent,
                heads * d.latent_nope(),
            );
            let value = contract(
                checkpoint.tensor(&format!("{prefix}.kv_b_value.weight"))?,
                &latent,
                heads * d.value_dim,
            );
            let shared = contract(
                checkpoint.tensor(&format!("{prefix}.k_rope.weight"))?,
                input,
                d.rope_dim,
            );
            let (cosines, sines) = plan.coefficients(layer, position)?;
            let shared = model_rotate(
                &shared,
                1,
                d.rope_dim,
                0,
                d.rope_dim,
                &cosines,
                &sines,
                a.rotary.adjacent_pairs(),
            );
            // The published head order carries the unrotated block first.
            let mut key = Vec::with_capacity(heads * d.head_dim);
            for head in 0..heads {
                let start = head * d.latent_nope();
                key.extend_from_slice(&nope[start..start + d.latent_nope()]);
                key.extend_from_slice(&shared);
            }
            (key, value)
        } else {
            let mut key = contract(
                checkpoint.tensor(&format!("{prefix}.k_proj.weight"))?,
                input,
                d.key_width(),
            );
            let mut value = contract(
                checkpoint.tensor(&format!("{prefix}.v_proj.weight"))?,
                input,
                d.value_width(),
            );
            value = model_normalize_value_heads(plan, &value, kv);
            if a.projection_bias.attention() {
                let terms =
                    checkpoint.tensor(&format!("{prefix}.k_proj.bias"))?;
                for (entry, term) in key.iter_mut().zip(terms) {
                    *entry += f64::from(*term);
                }
                let terms =
                    checkpoint.tensor(&format!("{prefix}.v_proj.bias"))?;
                for (entry, term) in value.iter_mut().zip(terms) {
                    *entry += f64::from(*term);
                }
            }
            key = model_normalize_heads(
                plan,
                checkpoint,
                &key,
                kv,
                &format!("{prefix}.k_norm"),
            )?;
            if plan.rotates(layer) {
                let (cosines, sines) = plan.coefficients(layer, position)?;
                key = model_rotate(
                    &key,
                    kv,
                    d.head_dim,
                    0,
                    d.rope_dim,
                    &cosines,
                    &sines,
                    a.rotary.adjacent_pairs(),
                );
            }
            (key, value)
        };
        if a.projection_bias.attention()
            && a.attention != AttentionShape::MultiHeadLatent
        {
            let terms = checkpoint.tensor(&format!("{prefix}.q_proj.bias"))?;
            for (entry, term) in query.iter_mut().zip(terms) {
                *entry += f64::from(*term);
            }
        }
        query = model_normalize_heads(
            plan,
            checkpoint,
            &query,
            heads,
            &format!("{prefix}.q_norm"),
        )?;
        if plan.rotates(layer) {
            let (cosines, sines) = plan.coefficients(layer, position)?;
            let offset = if a.attention == AttentionShape::MultiHeadLatent {
                d.head_dim - d.rope_dim
            } else {
                0
            };
            query = model_rotate(
                &query,
                heads,
                d.head_dim,
                offset,
                d.rope_dim,
                &cosines,
                &sines,
                a.rotary.adjacent_pairs(),
            );
        }
        queries.push(query);
        keys.push(key);
        values.push(value);
    }
    let scale_factor = f64::from(plan.score_scale()?);
    let cap = f64::from(plan.constants.soft_cap);
    let sinks = checkpoint.optional(&format!("{prefix}.sink"));
    let mut outputs = Vec::with_capacity(inputs.len());
    for position in 0..inputs.len() {
        let (start, end) = plan.span(layer, position, inputs.len());
        let mut context = Vec::with_capacity(heads * d.value_dim);
        for head in 0..heads {
            let source = head / group;
            let query = &queries[position]
                [head * d.head_dim..head * d.head_dim + d.head_dim];
            let mut matrix = Vec::with_capacity((end - start) * d.head_dim);
            for step in start..end {
                let base = source * d.head_dim;
                matrix.extend(
                    keys[step][base..base + d.head_dim]
                        .iter()
                        .map(|value| narrow(*value)),
                );
            }
            let mut scores: Vec<f64> = contract(&matrix, query, end - start)
                .iter()
                .map(|value| value * scale_factor)
                .collect();
            if a.attention_logits == AttentionLogits::SoftCap {
                scores = scores
                    .iter()
                    .map(|value| cap * (value / cap).tanh())
                    .collect();
            }
            if a.attention_logits == AttentionLogits::Sink {
                let sinks = sinks
                    .ok_or("the sink architecture carries per-head sinks")?;
                scores.push(f64::from(sinks[head]));
            }
            let probabilities = model_softmax(&scores);
            let mut transposed =
                Vec::with_capacity((end - start) * d.value_dim);
            for entry in 0..d.value_dim {
                for step in start..end {
                    transposed.push(narrow(
                        values[step][source * d.value_dim + entry],
                    ));
                }
            }
            context.extend(contract(
                &transposed,
                &probabilities[..end - start],
                d.value_dim,
            ));
        }
        let mut projected = contract(
            checkpoint.tensor(&format!("{prefix}.o_proj.weight"))?,
            &context,
            d.hidden,
        );
        if a.projection_bias.everywhere() {
            let terms = checkpoint.tensor(&format!("{prefix}.o_proj.bias"))?;
            for (value, term) in projected.iter_mut().zip(terms) {
                *value += f64::from(*term);
            }
        }
        outputs.push(projected);
    }
    Ok(outputs)
}

/// Mean of the squares of one vector in the software model.
fn model_mean_square(values: &[f64]) -> Result<f64> {
    let width = count(values.len().max(1))?;
    Ok(values.iter().map(|value| value * value).sum::<f64>() / width)
}

/// The parallel hidden streams one alternating update starts a token with.
/// Each projected stream matches the magnitude of the active stream.
fn model_altup_expand(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    state: &[f64],
) -> Result<Vec<Vec<f64>>> {
    let d = plan.dimensions;
    let floor = f64::from(plan.constants.altup_floor);
    let target = model_mean_square(state)?.max(0.0).sqrt();
    let mut streams = Vec::with_capacity(d.altup_inputs);
    streams.push(state.to_vec());
    for index in 1..d.altup_inputs {
        let slot = index - 1;
        let projected = contract(
            checkpoint.tensor(&format!("altup_projection.{slot}.weight"))?,
            state,
            d.hidden,
        );
        let magnitude = model_mean_square(&projected)?.max(floor).sqrt();
        let factor = target / magnitude;
        streams.push(projected.iter().map(|value| value * factor).collect());
    }
    Ok(streams)
}

/// The one hidden state the parallel streams fold back into.
fn model_altup_unembed(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    streams: &[Vec<f64>],
) -> Result<Vec<f64>> {
    let d = plan.dimensions;
    let floor = f64::from(plan.constants.altup_floor);
    let first = streams.first().ok_or("the stream list carries a stream")?;
    let target = model_mean_square(first)?.max(0.0).sqrt();
    let mut total = first.clone();
    for index in 1..streams.len() {
        let slot = index - 1;
        let projected = contract(
            checkpoint.tensor(&format!("altup_unembed.{slot}.weight"))?,
            &streams[index],
            d.hidden,
        );
        let magnitude = model_mean_square(&projected)?.max(floor).sqrt();
        let factor = target / magnitude;
        for (value, term) in total.iter_mut().zip(&projected) {
            *value += term * factor;
        }
    }
    let share = 1.0 / count(streams.len())?;
    Ok(total.iter().map(|value| value * share).collect())
}

/// The modality vector the alternating-update router answers with.
fn model_altup_modalities(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    values: &[f64],
    prefix: &str,
) -> Result<Vec<f64>> {
    let d = plan.dimensions;
    let weight =
        checkpoint.tensor(&format!("{prefix}.altup.router_norm.weight"))?;
    let normalized =
        model_rms(values, weight, f64::from(plan.constants.epsilon));
    let share = 1.0 / count(d.hidden)?;
    let scaled: Vec<f64> =
        normalized.iter().map(|value| value * share).collect();
    let routed = contract(
        checkpoint.tensor(&format!("{prefix}.altup.router.weight"))?,
        &scaled,
        d.altup_inputs,
    );
    Ok(routed.iter().map(|value| value.tanh()).collect())
}

/// The block input every parallel stream predicts.
fn model_altup_predict(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    streams: &[Vec<f64>],
    prefix: &str,
) -> Result<Vec<Vec<f64>>> {
    let width = streams.len();
    let active = streams.first().ok_or("the stream list carries a stream")?;
    let modalities =
        model_altup_modalities(plan, checkpoint, active, prefix)?;
    let coefficients = contract(
        checkpoint.tensor(&format!("{prefix}.altup.prediction.weight"))?,
        &modalities,
        width * width,
    );
    let mut predictions = Vec::with_capacity(width);
    for row in 0..width {
        let mut total = streams[row].clone();
        for column in 0..width {
            let factor = coefficients[row * width + column];
            for (value, term) in total.iter_mut().zip(&streams[column]) {
                *value += term * factor;
            }
        }
        predictions.push(total);
    }
    Ok(predictions)
}

/// Every prediction corrected against the block output.
fn model_altup_correct(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    predictions: &[Vec<f64>],
    activated: &[f64],
    prefix: &str,
) -> Result<Vec<Vec<f64>>> {
    let width = predictions.len();
    let modalities =
        model_altup_modalities(plan, checkpoint, activated, prefix)?;
    let coefficients = contract(
        checkpoint.tensor(&format!("{prefix}.altup.correction.weight"))?,
        &modalities,
        width,
    );
    let first = predictions.first().ok_or("the stream list carries a stream")?;
    let innovation: Vec<f64> = activated
        .iter()
        .zip(first)
        .map(|(left, right)| left - right)
        .collect();
    let mut corrected = Vec::with_capacity(width);
    for index in 0..width {
        let factor = coefficients[index] + 1.0;
        corrected.push(
            predictions[index]
                .iter()
                .zip(&innovation)
                .map(|(base, term)| base + term * factor)
                .collect(),
        );
    }
    Ok(corrected)
}

/// The low-rank branch that joins the attention output.
fn model_laurel(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    values: &[f64],
    prefix: &str,
) -> Result<Vec<f64>> {
    let d = plan.dimensions;
    let low = contract(
        checkpoint.tensor(&format!("{prefix}.laurel.down.weight"))?,
        values,
        d.laurel_rank,
    );
    let wide = contract(
        checkpoint.tensor(&format!("{prefix}.laurel.up.weight"))?,
        &low,
        d.hidden,
    );
    let weight = checkpoint.tensor(&format!("{prefix}.laurel.norm.weight"))?;
    let normalized =
        model_rms(&wide, weight, f64::from(plan.constants.epsilon));
    Ok(values
        .iter()
        .zip(&normalized)
        .map(|(left, right)| left + right)
        .collect())
}

/// The per-layer input rows one token carries, one row per layer.
fn model_per_layer_inputs(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    token: usize,
    embedding: &[f64],
) -> Result<Vec<Vec<f64>>> {
    let d = plan.dimensions;
    let width = d.per_layer_width();
    let per = d.per_layer_hidden;
    if per == 0 || width == 0 {
        return Err("an alternating update carries a per-layer width".into());
    }
    let rows = checkpoint.tensor("per_layer_embedding")?;
    let start = token * width;
    let spread = f64::from(round_bf16(narrow(count(per)?.sqrt())));
    let table: Vec<f64> = rows
        .get(start..start + width)
        .ok_or("the prompt token indexes the per-layer input table")?
        .iter()
        .map(|value| f64::from(*value) * spread)
        .collect();
    let projected = contract(
        checkpoint.tensor("per_layer_projection_in.weight")?,
        embedding,
        width,
    );
    let share = f64::from(round_bf16(narrow(1.0 / count(d.hidden)?.sqrt())));
    let projected: Vec<f64> =
        projected.iter().map(|value| value * share).collect();
    let weight = checkpoint.tensor("per_layer_projection_norm.weight")?;
    let folded =
        f64::from(round_bf16(narrow(1.0 / std::f64::consts::SQRT_2)));
    let epsilon = f64::from(plan.constants.epsilon);
    let mut inputs = Vec::with_capacity(d.layers);
    for layer in 0..d.layers {
        let base = layer * per;
        let normalized =
            model_rms(&projected[base..base + per], weight, epsilon);
        inputs.push(
            normalized
                .iter()
                .zip(&table[base..base + per])
                .map(|(left, right)| (left + right) * folded)
                .collect(),
        );
    }
    Ok(inputs)
}

/// The gated per-layer contribution, added into every stream but the active
/// one.
fn model_per_layer_inject(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    corrected: &mut [Vec<f64>],
    input: &[f64],
    prefix: &str,
) -> Result<()> {
    let d = plan.dimensions;
    let first = corrected
        .first()
        .ok_or("the stream list carries an active stream")?
        .clone();
    let term = checkpoint.tensor(&format!("{prefix}.altup.output_scale"))?;
    let scaled: Vec<f64> = first
        .iter()
        .zip(term)
        .map(|(value, factor)| value * f64::from(*factor))
        .collect();
    let gate = contract(
        checkpoint.tensor(&format!("{prefix}.per_layer_gate.weight"))?,
        &scaled,
        d.per_layer_hidden,
    );
    let gated: Vec<f64> = gate
        .iter()
        .copied()
        .map(gelu_tanh)
        .zip(input)
        .map(|(left, right)| left * right)
        .collect();
    let wide = contract(
        checkpoint.tensor(&format!("{prefix}.per_layer_out.weight"))?,
        &gated,
        d.hidden,
    );
    let weight = checkpoint.tensor(&format!("{prefix}.per_layer_norm.weight"))?;
    let normalized =
        model_rms(&wide, weight, f64::from(plan.constants.epsilon));
    for stream in corrected.iter_mut().skip(1) {
        for (value, term) in stream.iter_mut().zip(&normalized) {
            *value += term;
        }
    }
    Ok(())
}

/// Decode the synthetic checkpoint through the alternating-update
/// arrangement in the software model. Each token walks the whole stack
/// before the next token starts, so the block reads the prefix through the
/// same key and value history the accelerator caches.
fn model_altup_logits(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
) -> Result<Vec<f64>> {
    let d = plan.dimensions;
    let c = plan.constants;
    let prompt = checkpoint.prompt();
    let embedding = checkpoint.tensor("embed_tokens")?;
    let folded =
        f64::from(round_bf16(narrow(1.0 / std::f64::consts::SQRT_2)));
    let mut history: Vec<Vec<Vec<f64>>> = vec![Vec::new(); d.layers];
    let mut streams = Vec::new();
    for token in &prompt {
        let start = token * d.hidden;
        let mut state: Vec<f64> = embedding[start..start + d.hidden]
            .iter()
            .map(|value| f64::from(*value))
            .collect();
        if c.embedding_multiplier != 1.0 {
            let factor = f64::from(c.embedding_multiplier);
            state = state.iter().map(|value| value * factor).collect();
        }
        let inputs =
            model_per_layer_inputs(plan, checkpoint, *token, &state)?;
        streams = model_altup_expand(plan, checkpoint, &state)?;
        for layer in 0..d.layers {
            let prefix = format!("layers.{layer}");
            let predictions =
                model_altup_predict(plan, checkpoint, &streams, &prefix)?;
            let active = predictions
                .first()
                .ok_or("the stream list carries an active stream")?
                .clone();
            let normalized = model_normalize(
                plan,
                checkpoint,
                &active,
                &format!("{prefix}.input_norm"),
            )?;
            let branch =
                model_laurel(plan, checkpoint, &normalized, &prefix)?;
            history[layer].push(normalized);
            let mixed = model_mix(plan, checkpoint, &history[layer], layer)?;
            let mixed = mixed
                .last()
                .ok_or("the mixer answers the latest position")?
                .clone();
            let attention = model_normalize(
                plan,
                checkpoint,
                &mixed,
                &format!("{prefix}.post_attention_norm"),
            )?;
            let joined: Vec<f64> = active
                .iter()
                .zip(&attention)
                .zip(&branch)
                .map(|((base, left), right)| (base + left + right) * folded)
                .collect();
            let source = model_normalize(
                plan,
                checkpoint,
                &joined,
                &format!("{prefix}.pre_feedforward_norm"),
            )?;
            let produced =
                model_feed_forward(plan, checkpoint, &source, layer)?;
            let contribution = model_normalize(
                plan,
                checkpoint,
                &produced,
                &format!("{prefix}.post_feedforward_norm"),
            )?;
            let activated: Vec<f64> = joined
                .iter()
                .zip(&contribution)
                .map(|(left, right)| left + right)
                .collect();
            let mut corrected = model_altup_correct(
                plan,
                checkpoint,
                &predictions,
                &activated,
                &prefix,
            )?;
            let input = inputs
                .get(layer)
                .ok_or("the per-layer input list covers the stack")?;
            model_per_layer_inject(
                plan,
                checkpoint,
                &mut corrected,
                input,
                &prefix,
            )?;
            streams = corrected;
        }
    }
    model_altup_unembed(plan, checkpoint, &streams)
}

/// Decode the synthetic checkpoint in the software model and return the
/// logits for the final prompt position.
fn model_logits(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    let a = plan.architecture;
    let c = plan.constants;
    let prompt = checkpoint.prompt();
    if a.residual == ResidualForm::AltUpPerLayer {
        // The alternating update carries one set of parallel streams per
        // token, so the whole prompt walks the stack token by token.
        let state = model_altup_logits(plan, checkpoint)?;
        let normalized =
            model_normalize(plan, checkpoint, &state, "final_norm")?;
        let logits =
            contract(checkpoint.tensor("lm_head")?, &normalized, d.vocab);
        return Ok(model_logit_policy(plan, logits));
    }
    let embedding = checkpoint.tensor("embed_tokens")?;
    let mut states: Vec<Vec<f64>> = Vec::with_capacity(prompt.len());
    for (position, token) in prompt.iter().enumerate() {
        let start = token * d.hidden;
        let mut state: Vec<f64> = embedding[start..start + d.hidden]
            .iter()
            .map(|value| f64::from(*value))
            .collect();
        // The configuration names one embedding multiplier, and every
        // architecture reads it. A multiplier of one leaves the row alone.
        if c.embedding_multiplier != 1.0 {
            let factor = f64::from(c.embedding_multiplier);
            state = state.iter().map(|value| value * factor).collect();
        }
        if a.rotary == Rotary::LearnedAbsolute {
            let table = checkpoint.tensor("position_embedding")?;
            let base = position * d.hidden;
            for (index, value) in state.iter_mut().enumerate() {
                *value += f64::from(table[base + index]);
            }
        }
        if a.embedding == EmbeddingJoin::SegmentAndNorm {
            let table = checkpoint.tensor("token_type_embedding")?;
            for (index, value) in state.iter_mut().enumerate() {
                *value += f64::from(table[index]);
            }
            state =
                model_normalize(plan, checkpoint, &state, "embedding_norm")?;
        }
        states.push(state);
    }
    for layer in 0..d.layers {
        // A cross-attention block reads its keys and values from an image
        // encoder. A prompt that carries no image state leaves the block
        // answering its own input.
        if plan.mixes(layer) == Some(Mixer::CrossAttention) {
            continue;
        }
        let mut inputs = Vec::with_capacity(states.len());
        for state in &states {
            inputs.push(match a.residual {
                ResidualForm::PostNorm | ResidualForm::PostNormSum => {
                    state.clone()
                }
                _ => model_normalize(
                    plan,
                    checkpoint,
                    state,
                    &format!("layers.{layer}.input_norm"),
                )?,
            });
        }
        let mixed = model_mix(plan, checkpoint, &inputs, layer)?;
        let residual_factor = f64::from(c.residual_multiplier);
        for position in 0..states.len() {
            let attention = match a.residual {
                ResidualForm::PreNorm
                | ResidualForm::PostNormSum
                | ResidualForm::ParallelBlock
                | ResidualForm::ParallelBlockSplitNorm => {
                    mixed[position].clone()
                }
                ResidualForm::PreNormScaled => mixed[position]
                    .iter()
                    .map(|value| value * residual_factor)
                    .collect(),
                ResidualForm::SandwichNorm | ResidualForm::PostNorm => {
                    model_normalize(
                        plan,
                        checkpoint,
                        &mixed[position],
                        &format!("layers.{layer}.post_attention_norm"),
                    )?
                }
                ResidualForm::AltUpPerLayer => mixed[position].clone(),
            };
            let joined: Vec<f64> = states[position]
                .iter()
                .zip(&attention)
                .map(|(left, right)| left + right)
                .collect();
            let carried: Vec<f64> = match a.residual {
                ResidualForm::ParallelBlock
                | ResidualForm::ParallelBlockSplitNorm => {
                    states[position].clone()
                }
                // The encoder joins the branch output first and reads one
                // normalization over the sum.
                ResidualForm::PostNormSum => model_normalize(
                    plan,
                    checkpoint,
                    &joined,
                    &format!("layers.{layer}.post_attention_norm"),
                )?,
                _ => joined,
            };
            let source = match a.residual {
                ResidualForm::ParallelBlock => inputs[position].clone(),
                ResidualForm::ParallelBlockSplitNorm => model_normalize(
                    plan,
                    checkpoint,
                    &states[position],
                    &format!("layers.{layer}.pre_feedforward_norm"),
                )?,
                ResidualForm::PostNorm | ResidualForm::PostNormSum => {
                    carried.clone()
                }
                _ => model_normalize(
                    plan,
                    checkpoint,
                    &carried,
                    &format!("layers.{layer}.pre_feedforward_norm"),
                )?,
            };
            let produced =
                model_feed_forward(plan, checkpoint, &source, layer)?;
            let contribution = match a.residual {
                ResidualForm::PreNorm
                | ResidualForm::PostNormSum
                | ResidualForm::ParallelBlock
                | ResidualForm::ParallelBlockSplitNorm => produced,
                ResidualForm::PreNormScaled => produced
                    .iter()
                    .map(|value| value * residual_factor)
                    .collect(),
                ResidualForm::AltUpPerLayer => produced.clone(),
                ResidualForm::SandwichNorm | ResidualForm::PostNorm => {
                    model_normalize(
                        plan,
                        checkpoint,
                        &produced,
                        &format!("layers.{layer}.post_feedforward_norm"),
                    )?
                }
            };
            let total: Vec<f64> = carried
                .iter()
                .zip(&contribution)
                .map(|(left, right)| left + right)
                .collect();
            states[position] = match a.residual {
                ResidualForm::ParallelBlock
                | ResidualForm::ParallelBlockSplitNorm => states[position]
                    .iter()
                    .zip(&attention)
                    .zip(&contribution)
                    .map(|((base, left), right)| base + left + right)
                    .collect(),
                ResidualForm::PostNormSum => model_normalize(
                    plan,
                    checkpoint,
                    &total,
                    &format!("layers.{layer}.post_feedforward_norm"),
                )?,
                _ => total,
            };
        }
    }
    let last = states.last().ok_or("the prompt carries a final position")?;
    let transformed = if a.vocabulary_head
        == VocabularyHead::TransformProjection
    {
        let dense = contract(
            checkpoint.tensor("head_transform.weight")?,
            last,
            d.hidden,
        );
        let bias = checkpoint.tensor("head_transform.bias")?;
        dense
            .iter()
            .zip(bias)
            .map(|(value, term)| gelu(value + f64::from(*term)))
            .collect()
    } else {
        last.clone()
    };
    let normalized =
        model_normalize(plan, checkpoint, &transformed, "final_norm")?;
    let logits = contract(checkpoint.tensor("lm_head")?, &normalized, d.vocab);
    Ok(model_logit_policy(plan, logits))
}

/// The treatment the architecture gives the vocabulary projection output.
fn model_logit_policy(plan: &Plan, logits: Vec<f64>) -> Vec<f32> {
    let c = plan.constants;
    let cap = f64::from(c.logit_soft_cap);
    let scaled: Vec<f64> = match plan.architecture.logit_policy {
        LogitPolicy::Plain => logits,
        LogitPolicy::Scaled => logits
            .iter()
            .map(|value| value * f64::from(c.logit_scale))
            .collect(),
        LogitPolicy::TanhSoftCap => {
            logits.iter().map(|value| cap * (value / cap).tanh()).collect()
        }
    };
    scaled.iter().map(|value| narrow(*value)).collect()
}

/// The index of the largest logit, with the lowest index breaking a tie.
fn argmax(values: &[f32]) -> usize {
    values
        .iter()
        .enumerate()
        .fold((0, f32::NEG_INFINITY), |best, (index, value)| {
            if *value > best.1 {
                (index, *value)
            } else {
                best
            }
        })
        .0
}

/// Lowercase hexadecimal spelling evidence rows carry for a byte record.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Publish the case receipt to caller-owned DRAM through a native Tensor DMA
/// task, then decode the checkpoint on the accelerator. The receipt carries
/// the architecture identity, the packed-stream digest and the leading
/// witness bytes of the encoded checkpoint, so the chip holds the encoded
/// bytes the published checkpoint format delivers.
fn run_case(
    session: &mut Session,
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    receipt: &[u8; tensor::RECEIPT_BYTES],
) -> Result<(Vec<f32>, bool)> {
    let cleared = [0_u8; tensor::RECEIPT_BYTES];
    let mut readback = [0_u8; tensor::RECEIPT_BYTES];
    let rows = u16::try_from(tensor::RECEIPT_BYTES / 32)?;
    let code = task::dma_copy_rows(
        model::ARCHITECTURE_PROBE_SOURCE,
        model::ARCHITECTURE_PROBE_RESULT,
        rows,
    )?;
    unsafe {
        session.execute_task(
            &code,
            &[
                (model::ARCHITECTURE_PROBE_SOURCE, receipt),
                (model::ARCHITECTURE_PROBE_RESULT, &cleared),
            ],
            model::ARCHITECTURE_PROBE_RESULT,
            &mut readback,
        )?;
    }
    let published = readback == *receipt;
    let mut cached = CachedCheckpoint::build(session, checkpoint)?;
    let logits = decoder::logits(session, plan, &mut cached, &checkpoint.prompt())?;
    Ok((logits, published))
}

/// The per-pair factor vectors a long rotary architecture reads. The
/// synthetic checkpoint carries weights alone, so the probe supplies these
/// factors beside `Constants::PROBE`: the short vector leaves the trained
/// band unstretched, the long vector stretches each higher pair one step
/// further toward the interpolation factor, and the attention factor keeps
/// the amplitude the trained context carries. Both the software model and the
/// accelerator decoder read this one scheme, so the case compares the same
/// rotary geometry on both sides.
fn long_rope_scheme(pairs: usize) -> LongRope {
    let step = (Constants::PROBE.factor - 1.0) / 8.0;
    let mut long = Vec::with_capacity(pairs);
    let mut factor = 1.0;
    for _ in 0..pairs {
        long.push(factor);
        factor += step;
    }
    LongRope {
        short: vec![1.0; pairs],
        long,
        attention_factor: 1.0,
    }
}

/// The plan one case runs under. Every per-layer answer follows the
/// architecture axes, and a long rotary architecture carries the factor
/// vectors its scheme reads.
fn case_plan(architecture: &'static model::Architecture) -> Plan {
    let dimensions = Dimensions::tiny(architecture);
    let mut plan = Plan::uniform(architecture, dimensions, Constants::PROBE);
    if architecture.rotary == Rotary::LongRope {
        plan.long_rope = Some(long_rope_scheme(dimensions.rope_dim / 2));
    }
    plan
}

/// Everything one case builds on the host before the accelerator runs it.
struct Prepared {
    plan: Plan,
    checkpoint: SyntheticCheckpoint,
    expected: Vec<f32>,
    identity: [u8; model::IDENTITY_BYTES],
    receipt: [u8; tensor::RECEIPT_BYTES],
}

/// Build the host side of one case: the plan, the synthetic checkpoint, the
/// software model logits and the receipt the case publishes. Each failure
/// answers as a value, so a case the software model declines leaves every
/// later case in the sweep free to run.
fn prepare(case: &model::Case, index: usize) -> Result<Prepared> {
    let architecture = case.architecture;
    let plan = case_plan(architecture);
    let checkpoint =
        SyntheticCheckpoint::build_encoded(architecture, case.encoding)?;
    let expected = model_logits(&plan, &checkpoint)?;
    let identity = case.identity(u8::try_from(index)?);
    let receipt = checkpoint.receipt(&identity);
    Ok(Prepared {
        plan,
        checkpoint,
        expected,
        identity,
        receipt,
    })
}

/// The row seed one case carries before anything runs. The identity of a
/// case stands on the case alone, so every case in the table prints its row,
/// including a case whose host side or whose accelerator run answers with an
/// error.
fn case_row(case: &model::Case, index: usize) -> serde_json::Value {
    let architecture = case.architecture;
    let mut axes = serde_json::Map::new();
    for (name, label) in model::AXIS_NAMES
        .iter()
        .copied()
        .chain([model::ENCODING_AXIS_NAME])
        .zip(case.axis_labels())
    {
        axes.insert(name.to_owned(), serde_json::json!(label));
    }
    serde_json::json!({
        "case": case.name,
        "architecture": architecture.name,
        "index": index,
        "axes": axes,
        "catalog_families": architecture.catalog_families,
        "checkpoint_encoding": case.encoding.label(),
        "checkpoint_file_type": case.encoding.file_type(),
        "tolerance": TOLERANCE,
    })
}

/// Record the host side of one prepared case in its row.
fn record_preparation(row: &mut serde_json::Value, prepared: &Prepared) {
    row["identity"] = serde_json::json!(hex(&prepared.identity));
    row["encoded_bytes"] =
        serde_json::json!(prepared.checkpoint.encoded_bytes());
    row["checkpoint_digest"] =
        serde_json::json!(hex(&prepared.checkpoint.digest()));
    row["receipt"] = serde_json::json!(hex(&prepared.receipt));
    row["prompt"] = serde_json::json!(prepared.checkpoint.prompt());
    row["tensors"] = serde_json::json!(prepared.checkpoint.names().len());
    row["checkpoint_values"] =
        serde_json::json!(prepared.checkpoint.values());
    row["model_logits"] = serde_json::json!(prepared.expected);
}

/// The argument that asks for the host half of the sweep alone.
const REHEARSE: &str = "--rehearse";

/// Run the host half of every case and print one row per case. The rows carry
/// the case identity, the packed checkpoint and the software model logits,
/// and each one carries `rehearsal`, so a reader tells this run from an
/// accelerator run at a glance. A workstation with no accelerator therefore
/// establishes that every case in the table prepares, while the accelerator
/// run alone establishes agreement.
fn rehearse() -> Result<()> {
    let mut failures = 0_u32;
    for (index, case) in model::cases().into_iter().enumerate() {
        let mut row = case_row(&case, index);
        row["rehearsal"] = serde_json::json!(true);
        match prepare(&case, index) {
            Ok(prepared) => record_preparation(&mut row, &prepared),
            Err(error) => {
                row["error"] = serde_json::json!(error.to_string());
                failures += 1;
            }
        }
        println!("{row}");
    }
    if failures > 0 {
        return Err(format!("{failures} cases carry no software model").into());
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == REHEARSE {
        return rehearse();
    }
    if args.len() != 3 {
        return Err(format!(
            "usage: rngd-architectures-probe CHIP BOOT FIRMWARE, \
             or rngd-architectures-probe {REHEARSE}"
        )
        .into());
    }
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let mut session = open(chip, &boot, &firmware)?;
    let mut failures = 0_u32;
    for (index, case) in model::cases().into_iter().enumerate() {
        let mut row = case_row(&case, index);
        let mut ran = false;
        match prepare(&case, index) {
            Ok(prepared) => {
                record_preparation(&mut row, &prepared);
                let Prepared {
                    plan,
                    checkpoint,
                    expected,
                    receipt,
                    ..
                } = prepared;
                ran = true;
                match run_case(&mut session, &plan, &checkpoint, &receipt) {
                    Ok((observed, published)) => {
                        let peak = expected
                            .iter()
                            .fold(0.0_f32, |best, value| best.max(value.abs()));
                        let difference = observed
                            .iter()
                            .zip(&expected)
                            .fold(0.0_f32, |best, (left, right)| {
                                best.max((left - right).abs())
                            });
                        let finite =
                            observed.iter().all(|value| value.is_finite());
                        let matched = published
                            && finite
                            && observed.len() == expected.len()
                            && difference <= TOLERANCE * (1.0 + peak)
                            && argmax(&observed) == argmax(&expected);
                        row["logits"] = serde_json::json!(observed);
                        row["identity_published"] =
                            serde_json::json!(published);
                        row["receipt_published"] =
                            serde_json::json!(published);
                        row["max_absolute_difference"] =
                            serde_json::json!(difference);
                        row["argmax"] = serde_json::json!(argmax(&observed));
                        row["model_argmax"] =
                            serde_json::json!(argmax(&expected));
                        row["matches_model"] = serde_json::json!(matched);
                        failures += u32::from(!matched);
                    }
                    Err(error) => {
                        row["error"] = serde_json::json!(error.to_string());
                        failures += 1;
                    }
                }
            }
            Err(error) => {
                row["error"] = serde_json::json!(error.to_string());
                failures += 1;
            }
        }
        let clean = row.get("error").is_none();
        println!("{row}");
        if ran && !clean {
            // A held task occupies the queue, so the chip reboots before the
            // next architecture publishes its checkpoint.
            drop(session);
            session = open(chip, &boot, &firmware)?;
        }
    }
    if failures > 0 {
        return Err(format!("{failures} cases miss their model").into());
    }
    Ok(())
}
