//! Run every decoder architecture and every checkpoint encoding the crate
//! covers on RNGD in one session.
//!
//! The Ollama catalog groups 240 published models into architecture families
//! and stores each of them in one of six checkpoint encodings.
//! `model::ARCHITECTURES` names the thirty decoder configurations those
//! families decode through, spread across eleven axes: head layout, per-head
//! normalization, hidden normalization, residual arrangement, feed-forward
//! branch, position encoding, attention mask, score treatment, score scale,
//! logit policy and projection bias. `model::CheckpointEncoding` names the
//! twelfth axis: the file type the weights arrive in, one of binary16, brain
//! float, thirty-two-value signed blocks, thirty-two-value four-bit blocks,
//! two-hundred-fifty-six-value four-bit superblocks, and micro-scaled
//! four-bit floats. `model::cases()` pairs the two axes into thirty-six
//! cases: every architecture under a rotating encoding, followed by one case
//! per encoding that holds the architecture fixed. One run decodes a tiny
//! synthetic checkpoint for each case on the accelerator, recomputes the same
//! case from an independent software model inside this example, and prints
//! one JSON line carrying both logit vectors and their agreement.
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
        self, AttentionLogits, AttentionShape,
        FeedForward, HeadNorm, LogitPolicy, Normalization, ResidualForm,
        Rotary,
    },
    runtime::Session,
    task,
    tensor::{self, Constants, Dimensions, SyntheticCheckpoint},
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
    format!("{value:e}")
        .parse()
        .expect("a double prints and parses as a float")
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
}

/// Contract one row-major matrix with a vector, rounding both operands onto
/// the BF16 grid the accelerator contraction uses.
fn contract(weights: &[f32], input: &[f64], rows: usize) -> Vec<f64> {
    let columns = input.len();
    let encoded: Vec<f64> = input.iter().map(|value| grid(*value)).collect();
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
        Normalization::LayerNorm | Normalization::LayerNormWithoutBias => {
            let mean = values.iter().sum::<f64>() / width;
            let centered: Vec<f64> =
                values.iter().map(|value| value - mean).collect();
            let variance =
                centered.iter().map(|value| value * value).sum::<f64>() / width;
            let deviation = (variance + epsilon).sqrt();
            let bias_terms = if plan.architecture.normalization
                == Normalization::LayerNorm
            {
                offset
            } else {
                None
            };
            centered
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    let product =
                        value / deviation * f64::from(weight[index]);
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
    let weight = checkpoint.tensor(&format!("{prefix}.weight"))?;
    let offset = checkpoint.optional(&format!("{prefix}.bias"));
    let epsilon = f64::from(plan.constants.epsilon);
    let head_dim = plan.dimensions.head_dim;
    let width = count(head_dim)?;
    let mut output = Vec::with_capacity(values.len());
    for head in 0..heads {
        let slice = &values[head * head_dim..head * head_dim + head_dim];
        match plan.architecture.head_norm {
            HeadNorm::Absent => output.extend_from_slice(slice),
            HeadNorm::RmsNorm => {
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
        }
    }
    Ok(output)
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
fn model_rotate(
    values: &[f64],
    heads: usize,
    head_dim: usize,
    rope_dim: usize,
    cosines: &[f32],
    sines: &[f32],
) -> Vec<f64> {
    let pairs = rope_dim / 2;
    let mut output = values.to_vec();
    for head in 0..heads {
        let base = head * head_dim;
        for pair in 0..pairs {
            let low = values[base + pair];
            let high = values[base + pairs + pair];
            let cosine = f64::from(cosines[pair]);
            let sine = f64::from(sines[pair]);
            output[base + pair] = low * cosine - high * sine;
            output[base + pairs + pair] = high * cosine + low * sine;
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
) -> Result<Vec<f64>> {
    let d = plan.dimensions;
    let kind = plan.architecture.feed_forward;
    let everywhere = plan.architecture.projection_bias.everywhere();
    let mut up = contract(
        checkpoint.tensor(&format!("{prefix}.up.weight"))?,
        input,
        d.intermediate,
    );
    if everywhere {
        let terms = checkpoint.tensor(&format!("{prefix}.up.bias"))?;
        for (value, term) in up.iter_mut().zip(terms) {
            *value += f64::from(*term);
        }
    }
    let hidden: Vec<f64> = match kind {
        FeedForward::Mlp => up
            .iter()
            .map(|value| {
                0.5 * value * (1.0 + erf(value / std::f64::consts::SQRT_2))
            })
            .collect(),
        FeedForward::MlpSquaredRelu => {
            up.iter().map(|value| value.max(0.0).powi(2)).collect()
        }
        _ => {
            let gate = contract(
                checkpoint.tensor(&format!("{prefix}.gate.weight"))?,
                input,
                d.intermediate,
            );
            let activated: Vec<f64> = if kind == FeedForward::GatedGelu {
                gate.iter()
                    .map(|value| {
                        0.5 * value
                            * (1.0 + erf(value / std::f64::consts::SQRT_2))
                    })
                    .collect()
            } else {
                gate.iter()
                    .map(|value| value / (1.0 + (-value).exp()))
                    .collect()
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

/// The feed-forward output for one position in the software model.
fn model_feed_forward(
    plan: &Plan,
    checkpoint: &SyntheticCheckpoint,
    input: &[f64],
    layer: usize,
) -> Result<Vec<f64>> {
    let d = plan.dimensions;
    let kind = plan.architecture.feed_forward;
    let prefix = format!("layers.{layer}");
    if !kind.routed() {
        return model_branch(plan, checkpoint, input, &prefix);
    }
    let logits = contract(
        checkpoint.tensor(&format!("{prefix}.router.weight"))?,
        input,
        d.experts,
    );
    let (weights, scores) = if kind == FeedForward::MixtureSigmoidShared {
        let gated: Vec<f64> = logits
            .iter()
            .map(|value| 1.0 / (1.0 + (-value).exp()))
            .collect();
        let offsets = checkpoint.tensor(&format!("{prefix}.router.bias"))?;
        let scores: Vec<f64> = gated
            .iter()
            .zip(offsets)
            .map(|(value, term)| value + f64::from(*term))
            .collect();
        (gated, scores)
    } else {
        let probabilities = model_softmax(&logits);
        let scores = probabilities.clone();
        (probabilities, scores)
    };
    let narrowed: Vec<f32> = scores.iter().map(|value| narrow(*value)).collect();
    let chosen = selection(&narrowed, d.top_k);
    let selected: Vec<f64> =
        chosen.iter().map(|index| weights[*index]).collect();
    let total: f64 = selected.iter().sum();
    let mut output = vec![0.0; d.hidden];
    for (slot, expert) in chosen.iter().enumerate() {
        let produced = model_branch(
            plan,
            checkpoint,
            input,
            &format!("{prefix}.expert.{expert}"),
        )?;
        let weight = selected[slot] / total;
        for (value, term) in output.iter_mut().zip(&produced) {
            *value += weight * term;
        }
    }
    if kind.shared_expert() {
        let produced =
            model_branch(plan, checkpoint, input, &format!("{prefix}.shared"))?;
        for (value, term) in output.iter_mut().zip(&produced) {
            *value += term;
        }
    }
    Ok(output)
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
            let nope = contract(
                checkpoint.tensor(&format!("{prefix}.kv_b_key.weight"))?,
                &latent,
                heads * d.latent_nope(),
            );
            let value = contract(
                checkpoint.tensor(&format!("{prefix}.kv_b_value.weight"))?,
                &latent,
                heads * d.head_dim,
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
                d.rope_dim,
                &cosines,
                &sines,
            );
            let mut key = Vec::with_capacity(heads * d.head_dim);
            for head in 0..heads {
                key.extend_from_slice(&shared);
                let start = head * d.latent_nope();
                key.extend_from_slice(&nope[start..start + d.latent_nope()]);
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
                d.key_width(),
            );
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
            if a.rotary.rotates() {
                let (cosines, sines) = plan.coefficients(layer, position)?;
                key = model_rotate(
                    &key,
                    kv,
                    d.head_dim,
                    d.rope_dim,
                    &cosines,
                    &sines,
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
        if a.rotary.rotates() {
            let (cosines, sines) = plan.coefficients(layer, position)?;
            query = model_rotate(
                &query,
                heads,
                d.head_dim,
                d.rope_dim,
                &cosines,
                &sines,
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
        let (start, end) = plan.span(layer, position, d.positions);
        let mut context = Vec::with_capacity(heads * d.head_dim);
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
            let mut transposed = Vec::with_capacity((end - start) * d.head_dim);
            for entry in 0..d.head_dim {
                for step in start..end {
                    transposed.push(narrow(
                        values[step][source * d.head_dim + entry],
                    ));
                }
            }
            context.extend(contract(
                &transposed,
                &probabilities[..end - start],
                d.head_dim,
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
    let embedding = checkpoint.tensor("embed_tokens")?;
    let mut states: Vec<Vec<f64>> = Vec::with_capacity(prompt.len());
    for (position, token) in prompt.iter().enumerate() {
        let start = token * d.hidden;
        let mut state: Vec<f64> = embedding[start..start + d.hidden]
            .iter()
            .map(|value| f64::from(*value))
            .collect();
        if a.residual == ResidualForm::PreNormScaled {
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
        states.push(state);
    }
    for layer in 0..d.layers {
        let mut inputs = Vec::with_capacity(states.len());
        for state in &states {
            inputs.push(match a.residual {
                ResidualForm::PostNorm => state.clone(),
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
                ResidualForm::PreNorm | ResidualForm::ParallelBlock => {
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
            };
            let carried: Vec<f64> = match a.residual {
                ResidualForm::ParallelBlock => states[position].clone(),
                _ => states[position]
                    .iter()
                    .zip(&attention)
                    .map(|(left, right)| left + right)
                    .collect(),
            };
            let source = match a.residual {
                ResidualForm::ParallelBlock => inputs[position].clone(),
                ResidualForm::PostNorm => carried.clone(),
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
                ResidualForm::PreNorm | ResidualForm::ParallelBlock => produced,
                ResidualForm::PreNormScaled => produced
                    .iter()
                    .map(|value| value * residual_factor)
                    .collect(),
                ResidualForm::SandwichNorm | ResidualForm::PostNorm => {
                    model_normalize(
                        plan,
                        checkpoint,
                        &produced,
                        &format!("layers.{layer}.post_feedforward_norm"),
                    )?
                }
            };
            states[position] = match a.residual {
                ResidualForm::ParallelBlock => states[position]
                    .iter()
                    .zip(&attention)
                    .zip(&contribution)
                    .map(|((base, left), right)| base + left + right)
                    .collect(),
                _ => carried
                    .iter()
                    .zip(&contribution)
                    .map(|(left, right)| left + right)
                    .collect(),
            };
        }
    }
    let last = states.last().ok_or("the prompt carries a final position")?;
    let normalized = model_normalize(plan, checkpoint, last, "final_norm")?;
    let logits = contract(checkpoint.tensor("lm_head")?, &normalized, d.vocab);
    let cap = f64::from(c.soft_cap);
    let scaled: Vec<f64> = match a.logit_policy {
        LogitPolicy::Plain => logits,
        LogitPolicy::Scaled => logits
            .iter()
            .map(|value| value * f64::from(c.logit_scale))
            .collect(),
        LogitPolicy::TanhSoftCap => {
            logits.iter().map(|value| cap * (value / cap).tanh()).collect()
        }
    };
    Ok(scaled.iter().map(|value| narrow(*value)).collect())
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

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err(
            "usage: rngd-architectures-probe CHIP BOOT FIRMWARE".into()
        );
    }
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let mut session = open(chip, &boot, &firmware)?;
    let mut failures = 0_u32;
    for (index, case) in model::cases().into_iter().enumerate() {
        let architecture = case.architecture;
        let plan = Plan {
            architecture,
            dimensions: Dimensions::tiny(architecture),
            constants: Constants::PROBE,
        };
        let checkpoint =
            SyntheticCheckpoint::build_encoded(architecture, case.encoding)?;
        let expected = model_logits(&plan, &checkpoint)?;
        let index_byte = u8::try_from(index)?;
        let identity = case.identity(index_byte);
        let receipt = checkpoint.receipt(&identity);
        let mut axes = serde_json::Map::new();
        for (name, label) in model::AXIS_NAMES
            .iter()
            .copied()
            .chain([model::ENCODING_AXIS_NAME])
            .zip(case.axis_labels())
        {
            axes.insert(name.to_owned(), serde_json::json!(label));
        }
        let mut row = serde_json::json!({
            "case": case.name,
            "architecture": architecture.name,
            "index": index,
            "axes": axes,
            "catalog_families": architecture.catalog_families,
            "identity": hex(&identity),
            "checkpoint_encoding": case.encoding.label(),
            "checkpoint_file_type": case.encoding.file_type(),
            "encoded_bytes": checkpoint.encoded_bytes(),
            "checkpoint_digest": hex(&checkpoint.digest()),
            "receipt": hex(&receipt),
            "prompt": checkpoint.prompt(),
            "tensors": checkpoint.names().len(),
            "checkpoint_values": checkpoint.values(),
            "model_logits": expected,
            "tolerance": TOLERANCE,
        });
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
                let finite = observed.iter().all(|value| value.is_finite());
                let matched = published
                    && finite
                    && observed.len() == expected.len()
                    && difference <= TOLERANCE * (1.0 + peak)
                    && argmax(&observed) == argmax(&expected);
                row["logits"] = serde_json::json!(observed);
                row["identity_published"] = serde_json::json!(published);
                row["receipt_published"] = serde_json::json!(published);
                row["max_absolute_difference"] = serde_json::json!(difference);
                row["argmax"] = serde_json::json!(argmax(&observed));
                row["model_argmax"] = serde_json::json!(argmax(&expected));
                row["matches_model"] = serde_json::json!(matched);
                failures += u32::from(!matched);
            }
            Err(error) => {
                row["error"] = serde_json::json!(error.to_string());
                failures += 1;
            }
        }
        let clean = row.get("error").is_none();
        println!("{row}");
        if !clean {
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
