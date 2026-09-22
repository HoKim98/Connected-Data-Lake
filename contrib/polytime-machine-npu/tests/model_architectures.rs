//! The architecture table must group every published catalog model, reach
//! every enumerated axis value, and agree with an independent recomputation
//! of each architecture on its pinned hardware run.
//!
//! The recomputation here shares no code with the probe: it decodes the whole
//! prompt as a batch in double precision and applies no BF16 rounding, so an
//! agreement between it and the recorded accelerator logits establishes the
//! architecture's arithmetic rather than one program's rounding schedule.
use polytime_machine_npu::arch::furiosa::rngd::{
    model::{
        self, Architecture, AttentionLogits, AttentionScale, AttentionShape,
        FeedForward, HeadNorm, LogitPolicy, Mask, Normalization,
        ProjectionBias, ResidualForm, Rotary,
    },
    tensor::{self, Constants, Dimensions, SyntheticCheckpoint},
};

/// Agreement bound between the recorded accelerator logits and the full
/// precision model. The accelerator pipeline rounds every contraction operand
/// to BF16, whose relative precision is one part in 256, and a decoder block
/// chains several of those contractions.
const TOLERANCE: f64 = 1.0 / 16.0;

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-architectures.json"))
        .expect("pinned architecture evidence")
}

fn established() -> bool {
    evidence()["architectures_verified"].as_bool() == Some(true)
}

fn catalog() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/ollama-catalog.json"))
        .expect("pinned catalog inventory")
}

fn manifests() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "reference/ollama-model-manifests.json"
    ))
    .expect("pinned catalog manifests")
}

/// Count of enumerated values across the eleven axes.
fn axis_value_count() -> usize {
    AttentionShape::ALL.len()
        + HeadNorm::ALL.len()
        + Normalization::ALL.len()
        + ResidualForm::ALL.len()
        + FeedForward::ALL.len()
        + Rotary::ALL.len()
        + Mask::ALL.len()
        + AttentionLogits::ALL.len()
        + AttentionScale::ALL.len()
        + LogitPolicy::ALL.len()
        + ProjectionBias::ALL.len()
}

fn widen(value: usize) -> f64 {
    f64::from(u16::try_from(value).expect("probe shapes stay small"))
}

fn narrow(value: f64) -> f32 {
    format!("{value:e}").parse().expect("a double prints and parses")
}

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

fn gelu(value: f64) -> f64 {
    0.5 * value * (1.0 + erf(value / std::f64::consts::SQRT_2))
}

fn logistic(value: f64) -> f64 {
    1.0 / (1.0 + (-value).exp())
}

fn softmax(values: &[f64]) -> Vec<f64> {
    let peak = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let exponentials: Vec<f64> =
        values.iter().map(|value| (value - peak).exp()).collect();
    let total: f64 = exponentials.iter().sum();
    exponentials.iter().map(|value| value / total).collect()
}

/// Batched row-major projection over every position at once.
fn project(
    weights: &[f32],
    rows: usize,
    inputs: &[Vec<f64>],
) -> Vec<Vec<f64>> {
    inputs
        .iter()
        .map(|input| {
            let columns = input.len();
            (0..rows)
                .map(|row| {
                    (0..columns)
                        .map(|column| {
                            f64::from(weights[row * columns + column])
                                * input[column]
                        })
                        .sum()
                })
                .collect()
        })
        .collect()
}

struct Model {
    architecture: &'static Architecture,
    dimensions: Dimensions,
    constants: Constants,
    checkpoint: SyntheticCheckpoint,
}

impl Model {
    fn build(architecture: &'static Architecture) -> Self {
        Self {
            architecture,
            dimensions: Dimensions::tiny(architecture),
            constants: Constants::PROBE,
            checkpoint: SyntheticCheckpoint::build(architecture)
                .expect("the synthetic checkpoint builds"),
        }
    }

    fn tensor(&self, name: &str) -> Vec<f64> {
        self.checkpoint
            .tensor(name)
            .expect("the checkpoint carries this tensor")
            .iter()
            .map(|value| f64::from(*value))
            .collect()
    }

    fn raw(&self, name: &str) -> &[f32] {
        self.checkpoint
            .tensor(name)
            .expect("the checkpoint carries this tensor")
    }

    fn key_heads(&self) -> usize {
        match self.architecture.attention {
            AttentionShape::MultiHeadLatent => self.dimensions.heads,
            _ => self.dimensions.kv_heads,
        }
    }

    fn normalize(&self, values: &[f64], prefix: &str) -> Vec<f64> {
        let weight = self.tensor(&format!("{prefix}.weight"));
        let epsilon = f64::from(self.constants.epsilon);
        let width = widen(values.len());
        match self.architecture.normalization {
            Normalization::RmsNorm | Normalization::RmsNormUnitOffset => {
                let unit = self.architecture.normalization
                    == Normalization::RmsNormUnitOffset;
                let power: f64 =
                    values.iter().map(|value| value * value).sum::<f64>()
                        / width;
                let deviation = (power + epsilon).sqrt();
                values
                    .iter()
                    .enumerate()
                    .map(|(index, value)| {
                        let unitized = value / deviation;
                        unitized * weight[index]
                            + if unit { unitized } else { 0.0 }
                    })
                    .collect()
            }
            Normalization::LayerNorm
            | Normalization::LayerNormWithoutBias => {
                let mean = values.iter().sum::<f64>() / width;
                let spread: f64 = values
                    .iter()
                    .map(|value| (value - mean) * (value - mean))
                    .sum::<f64>()
                    / width;
                let deviation = (spread + epsilon).sqrt();
                let offset = if self.architecture.normalization
                    == Normalization::LayerNorm
                {
                    Some(self.tensor(&format!("{prefix}.bias")))
                } else {
                    None
                };
                values
                    .iter()
                    .enumerate()
                    .map(|(index, value)| {
                        (value - mean) / deviation * weight[index]
                            + offset.as_ref().map_or(0.0, |terms| terms[index])
                    })
                    .collect()
            }
        }
    }

    fn normalize_heads(
        &self,
        values: &[f64],
        heads: usize,
        prefix: &str,
    ) -> Vec<f64> {
        if self.architecture.head_norm == HeadNorm::Absent {
            return values.to_vec();
        }
        let weight = self.tensor(&format!("{prefix}.weight"));
        let epsilon = f64::from(self.constants.epsilon);
        let width = self.dimensions.head_dim;
        let scale = widen(width);
        let mut output = Vec::with_capacity(values.len());
        for head in 0..heads {
            let slice = &values[head * width..head * width + width];
            match self.architecture.head_norm {
                HeadNorm::Absent => output.extend_from_slice(slice),
                HeadNorm::RmsNorm => {
                    let power: f64 =
                        slice.iter().map(|value| value * value).sum::<f64>()
                            / scale;
                    let deviation = (power + epsilon).sqrt();
                    for (index, value) in slice.iter().enumerate() {
                        output.push(value / deviation * weight[index]);
                    }
                }
                HeadNorm::LayerNorm => {
                    let offset = self.tensor(&format!("{prefix}.bias"));
                    let mean = slice.iter().sum::<f64>() / scale;
                    let spread: f64 = slice
                        .iter()
                        .map(|value| (value - mean) * (value - mean))
                        .sum::<f64>()
                        / scale;
                    let deviation = (spread + epsilon).sqrt();
                    for (index, value) in slice.iter().enumerate() {
                        output.push(
                            (value - mean) / deviation * weight[index]
                                + offset[index],
                        );
                    }
                }
            }
        }
        output
    }

    fn frequencies(&self, layer: usize) -> Vec<f64> {
        let c = self.constants;
        let width = widen(self.dimensions.rope_dim);
        let pairs = self.dimensions.rope_dim / 2;
        let base = match self.architecture.rotary {
            Rotary::LocalGlobal if self.architecture.mask.windowed(layer) => {
                f64::from(c.local_theta)
            }
            Rotary::DynamicNtk => {
                let sequence = widen(self.dimensions.positions);
                let context = f64::from(c.dynamic_context);
                let factor = f64::from(c.factor);
                if sequence > context && width > 2.0 {
                    f64::from(c.theta)
                        * (factor * sequence / context - (factor - 1.0))
                            .powf(width / (width - 2.0))
                } else {
                    f64::from(c.theta)
                }
            }
            _ => f64::from(c.theta),
        };
        let mut values: Vec<f64> = (0..pairs)
            .map(|pair| 1.0 / base.powf(2.0 * widen(pair) / width))
            .collect();
        let factor = f64::from(c.factor);
        match self.architecture.rotary {
            Rotary::Llama3 => {
                let low = f64::from(c.original_context / c.low_frequency_factor);
                let high =
                    f64::from(c.original_context / c.high_frequency_factor);
                for value in &mut values {
                    let length = 2.0 * std::f64::consts::PI / *value;
                    if length > low {
                        *value /= factor;
                    } else if length > high {
                        let smooth = (f64::from(c.original_context) / length
                            - f64::from(c.low_frequency_factor))
                            / f64::from(
                                c.high_frequency_factor
                                    - c.low_frequency_factor,
                            );
                        *value =
                            (1.0 - smooth) * *value / factor + smooth * *value;
                    }
                }
            }
            Rotary::YaRN => {
                let correction = |rotations: f64| {
                    width
                        * (f64::from(c.original_context)
                            / (rotations * 2.0 * std::f64::consts::PI))
                            .ln()
                        / (2.0 * base.ln())
                };
                let low = correction(f64::from(c.beta_fast)).floor().max(0.0);
                let high = correction(f64::from(c.beta_slow))
                    .ceil()
                    .min(widen(pairs.saturating_sub(1)))
                    .max(low + 1.0);
                for (index, value) in values.iter_mut().enumerate() {
                    let ramp =
                        ((widen(index) - low) / (high - low)).clamp(0.0, 1.0);
                    *value = *value / factor * ramp + *value * (1.0 - ramp);
                }
            }
            _ => {}
        }
        values
    }

    fn rotate(
        &self,
        values: &[f64],
        heads: usize,
        head_dim: usize,
        layer: usize,
        position: usize,
    ) -> Vec<f64> {
        let c = self.constants;
        let rope_dim = self.dimensions.rope_dim;
        let pairs = rope_dim / 2;
        let mut place = widen(position);
        if self.architecture.rotary == Rotary::Linear {
            place /= f64::from(c.factor);
        }
        let attention = if self.architecture.rotary == Rotary::YaRN {
            0.1 * f64::from(c.factor).ln() + 1.0
        } else {
            1.0
        };
        let frequencies = self.frequencies(layer);
        let mut output = values.to_vec();
        for head in 0..heads {
            let base = head * head_dim;
            for pair in 0..pairs {
                let angle = place * frequencies[pair];
                let cosine = f64::from(narrow(angle.cos() * attention));
                let sine = f64::from(narrow(angle.sin() * attention));
                let low = values[base + pair];
                let high = values[base + pairs + pair];
                output[base + pair] = low * cosine - high * sine;
                output[base + pairs + pair] = high * cosine + low * sine;
            }
        }
        output
    }

    fn branch(&self, input: &[f64], prefix: &str) -> Vec<f64> {
        let d = self.dimensions;
        let kind = self.architecture.feed_forward;
        let everywhere = self.architecture.projection_bias.everywhere();
        let batch = [input.to_vec()];
        let mut up = project(
            self.raw(&format!("{prefix}.up.weight")),
            d.intermediate,
            &batch,
        )
        .remove(0);
        if everywhere {
            let terms = self.tensor(&format!("{prefix}.up.bias"));
            for (value, term) in up.iter_mut().zip(&terms) {
                *value += term;
            }
        }
        let hidden: Vec<f64> = match kind {
            FeedForward::Mlp => up.iter().map(|value| gelu(*value)).collect(),
            FeedForward::MlpSquaredRelu => {
                up.iter().map(|value| value.max(0.0).powi(2)).collect()
            }
            _ => {
                let gate = project(
                    self.raw(&format!("{prefix}.gate.weight")),
                    d.intermediate,
                    &batch,
                )
                .remove(0);
                gate.iter()
                    .zip(&up)
                    .map(|(left, right)| {
                        let activated = if kind == FeedForward::GatedGelu {
                            gelu(*left)
                        } else {
                            left * logistic(*left)
                        };
                        activated * right
                    })
                    .collect()
            }
        };
        let mut down = project(
            self.raw(&format!("{prefix}.down.weight")),
            d.hidden,
            &[hidden],
        )
        .remove(0);
        if everywhere {
            let terms = self.tensor(&format!("{prefix}.down.bias"));
            for (value, term) in down.iter_mut().zip(&terms) {
                *value += term;
            }
        }
        down
    }

    fn feed_forward(&self, input: &[f64], layer: usize) -> Vec<f64> {
        let d = self.dimensions;
        let kind = self.architecture.feed_forward;
        let prefix = format!("layers.{layer}");
        if !kind.routed() {
            return self.branch(input, &prefix);
        }
        let logits = project(
            self.raw(&format!("{prefix}.router.weight")),
            d.experts,
            &[input.to_vec()],
        )
        .remove(0);
        let (weights, scores) = if kind == FeedForward::MixtureSigmoidShared {
            let gated: Vec<f64> =
                logits.iter().map(|value| logistic(*value)).collect();
            let offsets = self.tensor(&format!("{prefix}.router.bias"));
            let scores: Vec<f64> = gated
                .iter()
                .zip(&offsets)
                .map(|(value, term)| value + term)
                .collect();
            (gated, scores)
        } else {
            let probabilities = softmax(&logits);
            let scores = probabilities.clone();
            (probabilities, scores)
        };
        let mut order: Vec<usize> = (0..scores.len()).collect();
        order.sort_by(|left, right| {
            scores[*right]
                .total_cmp(&scores[*left])
                .then_with(|| left.cmp(right))
        });
        order.truncate(d.top_k);
        let total: f64 = order.iter().map(|index| weights[*index]).sum();
        let mut output = vec![0.0; d.hidden];
        for expert in &order {
            let produced =
                self.branch(input, &format!("{prefix}.expert.{expert}"));
            let weight = weights[*expert] / total;
            for (value, term) in output.iter_mut().zip(&produced) {
                *value += weight * term;
            }
        }
        if kind.shared_expert() {
            let produced = self.branch(input, &format!("{prefix}.shared"));
            for (value, term) in output.iter_mut().zip(&produced) {
                *value += term;
            }
        }
        output
    }

    fn mix(&self, inputs: &[Vec<f64>], layer: usize) -> Vec<Vec<f64>> {
        let d = self.dimensions;
        let a = self.architecture;
        let prefix = format!("layers.{layer}");
        if a.attention == AttentionShape::GatedRecurrent {
            let forget = project(
                self.raw(&format!("{prefix}.forget.weight")),
                d.hidden,
                inputs,
            );
            let intake = project(
                self.raw(&format!("{prefix}.input.weight")),
                d.hidden,
                inputs,
            );
            let carried = project(
                self.raw(&format!("{prefix}.value.weight")),
                d.hidden,
                inputs,
            );
            let release = project(
                self.raw(&format!("{prefix}.gate.weight")),
                d.hidden,
                inputs,
            );
            let mut state = vec![0.0; d.hidden];
            let mut outputs = Vec::with_capacity(inputs.len());
            for position in 0..inputs.len() {
                for index in 0..d.hidden {
                    state[index] = logistic(forget[position][index])
                        * state[index]
                        + logistic(intake[position][index])
                            * carried[position][index];
                }
                outputs.push(
                    (0..d.hidden)
                        .map(|index| {
                            logistic(release[position][index]) * state[index]
                        })
                        .collect(),
                );
            }
            return outputs;
        }
        let heads = d.heads;
        let kv = self.key_heads();
        let group = heads / kv.max(1);
        let mut queries = project(
            self.raw(&format!("{prefix}.q_proj.weight")),
            d.query_width(),
            inputs,
        );
        let (keys, values) = if a.attention
            == AttentionShape::MultiHeadLatent
        {
            let latents = project(
                self.raw(&format!("{prefix}.kv_a.weight")),
                d.latent,
                inputs,
            );
            let nope = project(
                self.raw(&format!("{prefix}.kv_b_key.weight")),
                heads * d.latent_nope(),
                &latents,
            );
            let values = project(
                self.raw(&format!("{prefix}.kv_b_value.weight")),
                heads * d.head_dim,
                &latents,
            );
            let shared = project(
                self.raw(&format!("{prefix}.k_rope.weight")),
                d.rope_dim,
                inputs,
            );
            let mut keys = Vec::with_capacity(inputs.len());
            for position in 0..inputs.len() {
                let rotated = self.rotate(
                    &shared[position],
                    1,
                    d.rope_dim,
                    layer,
                    position,
                );
                let mut key = Vec::with_capacity(heads * d.head_dim);
                for head in 0..heads {
                    key.extend_from_slice(&rotated);
                    let start = head * d.latent_nope();
                    key.extend_from_slice(
                        &nope[position][start..start + d.latent_nope()],
                    );
                }
                keys.push(key);
            }
            (keys, values)
        } else {
            let mut keys = project(
                self.raw(&format!("{prefix}.k_proj.weight")),
                d.key_width(),
                inputs,
            );
            let mut values = project(
                self.raw(&format!("{prefix}.v_proj.weight")),
                d.key_width(),
                inputs,
            );
            if a.projection_bias.attention() {
                let key_bias = self.tensor(&format!("{prefix}.k_proj.bias"));
                let value_bias = self.tensor(&format!("{prefix}.v_proj.bias"));
                for position in 0..inputs.len() {
                    for index in 0..d.key_width() {
                        keys[position][index] += key_bias[index];
                        values[position][index] += value_bias[index];
                    }
                }
            }
            for position in 0..inputs.len() {
                keys[position] = self.normalize_heads(
                    &keys[position],
                    kv,
                    &format!("{prefix}.k_norm"),
                );
                if a.rotary.rotates() {
                    keys[position] = self.rotate(
                        &keys[position],
                        kv,
                        d.head_dim,
                        layer,
                        position,
                    );
                }
            }
            (keys, values)
        };
        if a.projection_bias.attention()
            && a.attention != AttentionShape::MultiHeadLatent
        {
            let query_bias = self.tensor(&format!("{prefix}.q_proj.bias"));
            for row in queries.iter_mut() {
                for index in 0..d.query_width() {
                    row[index] += query_bias[index];
                }
            }
        }
        for position in 0..inputs.len() {
            queries[position] = self.normalize_heads(
                &queries[position],
                heads,
                &format!("{prefix}.q_norm"),
            );
            if a.rotary.rotates() {
                queries[position] = self.rotate(
                    &queries[position],
                    heads,
                    d.head_dim,
                    layer,
                    position,
                );
            }
        }
        let scale = match a.attention_scale {
            AttentionScale::InverseSqrtHead => 1.0 / widen(d.head_dim).sqrt(),
            AttentionScale::Explicit => {
                f64::from(self.constants.attention_multiplier)
            }
            AttentionScale::InverseSqrtQueryScalar => {
                1.0 / f64::from(self.constants.query_pre_attention_scalar).sqrt()
            }
        };
        let cap = f64::from(self.constants.soft_cap);
        let mut outputs = Vec::with_capacity(inputs.len());
        for position in 0..inputs.len() {
            let (start, end) = if a.mask == Mask::Bidirectional {
                (0, inputs.len())
            } else {
                let end = position + 1;
                (
                    if a.mask.windowed(layer) {
                        end.saturating_sub(d.window)
                    } else {
                        0
                    },
                    end,
                )
            };
            let mut context = Vec::with_capacity(heads * d.head_dim);
            for head in 0..heads {
                let source = head / group;
                let mut scores: Vec<f64> = (start..end)
                    .map(|step| {
                        (0..d.head_dim)
                            .map(|entry| {
                                queries[position][head * d.head_dim + entry]
                                    * keys[step][source * d.head_dim + entry]
                            })
                            .sum::<f64>()
                            * scale
                    })
                    .collect();
                if a.attention_logits == AttentionLogits::SoftCap {
                    scores = scores
                        .iter()
                        .map(|value| cap * (value / cap).tanh())
                        .collect();
                }
                if a.attention_logits == AttentionLogits::Sink {
                    let sinks = self.tensor(&format!("{prefix}.sink"));
                    scores.push(sinks[head]);
                }
                let probabilities = softmax(&scores);
                for entry in 0..d.head_dim {
                    context.push(
                        (start..end)
                            .enumerate()
                            .map(|(slot, step)| {
                                probabilities[slot]
                                    * values[step][source * d.head_dim + entry]
                            })
                            .sum(),
                    );
                }
            }
            let mut projected = project(
                self.raw(&format!("{prefix}.o_proj.weight")),
                d.hidden,
                &[context],
            )
            .remove(0);
            if a.projection_bias.everywhere() {
                let terms = self.tensor(&format!("{prefix}.o_proj.bias"));
                for (value, term) in projected.iter_mut().zip(&terms) {
                    *value += term;
                }
            }
            outputs.push(projected);
        }
        outputs
    }

    fn logits(&self) -> Vec<f64> {
        let d = self.dimensions;
        let a = self.architecture;
        let c = self.constants;
        let prompt = self.checkpoint.prompt();
        let embedding = self.tensor("embed_tokens");
        let mut states: Vec<Vec<f64>> = prompt
            .iter()
            .enumerate()
            .map(|(position, token)| {
                let start = token * d.hidden;
                let mut state = embedding[start..start + d.hidden].to_vec();
                if a.residual == ResidualForm::PreNormScaled {
                    let factor = f64::from(c.embedding_multiplier);
                    state = state.iter().map(|value| value * factor).collect();
                }
                if a.rotary == Rotary::LearnedAbsolute {
                    let table = self.tensor("position_embedding");
                    let base = position * d.hidden;
                    for (index, value) in state.iter_mut().enumerate() {
                        *value += table[base + index];
                    }
                }
                state
            })
            .collect();
        for layer in 0..d.layers {
            let inputs: Vec<Vec<f64>> = states
                .iter()
                .map(|state| match a.residual {
                    ResidualForm::PostNorm => state.clone(),
                    _ => self.normalize(
                        state,
                        &format!("layers.{layer}.input_norm"),
                    ),
                })
                .collect();
            let mixed = self.mix(&inputs, layer);
            let factor = f64::from(c.residual_multiplier);
            for position in 0..states.len() {
                let attention = match a.residual {
                    ResidualForm::PreNorm | ResidualForm::ParallelBlock => {
                        mixed[position].clone()
                    }
                    ResidualForm::PreNormScaled => mixed[position]
                        .iter()
                        .map(|value| value * factor)
                        .collect(),
                    ResidualForm::SandwichNorm | ResidualForm::PostNorm => self
                        .normalize(
                            &mixed[position],
                            &format!("layers.{layer}.post_attention_norm"),
                        ),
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
                    _ => self.normalize(
                        &carried,
                        &format!("layers.{layer}.pre_feedforward_norm"),
                    ),
                };
                let produced = self.feed_forward(&source, layer);
                let contribution = match a.residual {
                    ResidualForm::PreNorm | ResidualForm::ParallelBlock => {
                        produced
                    }
                    ResidualForm::PreNormScaled => {
                        produced.iter().map(|value| value * factor).collect()
                    }
                    ResidualForm::SandwichNorm | ResidualForm::PostNorm => self
                        .normalize(
                            &produced,
                            &format!("layers.{layer}.post_feedforward_norm"),
                        ),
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
        let last = states.last().expect("the prompt carries a position");
        let normalized = self.normalize(last, "final_norm");
        let logits =
            project(self.raw("lm_head"), d.vocab, &[normalized]).remove(0);
        let cap = f64::from(c.soft_cap);
        match a.logit_policy {
            LogitPolicy::Plain => logits,
            LogitPolicy::Scaled => logits
                .iter()
                .map(|value| value * f64::from(c.logit_scale))
                .collect(),
            LogitPolicy::TanhSoftCap => {
                logits.iter().map(|value| cap * (value / cap).tanh()).collect()
            }
        }
    }
}

fn recorded(case: &str) -> serde_json::Value {
    evidence()["cases"]
        .as_array()
        .expect("evidence cases")
        .iter()
        .find(|row| row["case"] == serde_json::json!(case))
        .unwrap_or_else(|| panic!("the run records {case}"))
        .clone()
}

#[test]
fn every_catalog_model_names_a_covered_architecture() {
    let catalog = catalog();
    let models = catalog["models"].as_array().expect("catalog models");
    assert_eq!(models.len(), 240, "the catalog pins 240 published models");
    let manifests = manifests();
    let mut families = std::collections::BTreeMap::new();
    for entry in manifests["models"].as_array().expect("manifest rows") {
        let name = entry["name"].as_str().expect("manifest name");
        if let Some(family) = entry["config"]["model_family"].as_str() {
            families.insert(name.to_owned(), family.to_owned());
        }
    }
    for value in models {
        let name = value.as_str().expect("catalog name");
        let family = families.get(name).map(String::as_str);
        let architecture =
            model::architecture_for_catalog_entry(name, family)
                .unwrap_or_else(|| panic!("{name} names a covered architecture"));
        assert!(
            model::ARCHITECTURES
                .iter()
                .any(|entry| entry.name == architecture.name),
            "{name} maps into the architecture table"
        );
    }
}

#[test]
fn the_architecture_table_covers_every_axis_value() {
    assert_eq!(model::ARCHITECTURE_AXIS_VALUES, axis_value_count());
    assert_eq!(
        model::AXIS_VALUES,
        axis_value_count() + model::CheckpointEncoding::ALL.len()
    );
    assert_eq!(model::ARCHITECTURES.len(), 30);
    let table = &model::ARCHITECTURES;
    for value in AttentionShape::ALL {
        assert!(table.iter().any(|entry| entry.attention == value));
    }
    for value in HeadNorm::ALL {
        assert!(table.iter().any(|entry| entry.head_norm == value));
    }
    for value in Normalization::ALL {
        assert!(table.iter().any(|entry| entry.normalization == value));
    }
    for value in ResidualForm::ALL {
        assert!(table.iter().any(|entry| entry.residual == value));
    }
    for value in FeedForward::ALL {
        assert!(table.iter().any(|entry| entry.feed_forward == value));
    }
    for value in Rotary::ALL {
        assert!(table.iter().any(|entry| entry.rotary == value));
    }
    for value in Mask::ALL {
        assert!(table.iter().any(|entry| entry.mask == value));
    }
    for value in AttentionLogits::ALL {
        assert!(table.iter().any(|entry| entry.attention_logits == value));
    }
    for value in AttentionScale::ALL {
        assert!(table.iter().any(|entry| entry.attention_scale == value));
    }
    for value in LogitPolicy::ALL {
        assert!(table.iter().any(|entry| entry.logit_policy == value));
    }
    for value in ProjectionBias::ALL {
        assert!(table.iter().any(|entry| entry.projection_bias == value));
    }
}

#[test]
fn identity_records_name_their_case_uniquely() {
    let mut seen = std::collections::BTreeSet::new();
    for (index, case) in model::cases().into_iter().enumerate() {
        let index = u8::try_from(index).expect("case index fits a byte");
        let record = case.identity(index);
        assert_eq!(record[0], index);
        assert_eq!(&record[2..13], &case.architecture.axis_codes());
        assert_eq!(record[13], case.encoding.code());
        assert_eq!(&record[24..], b"ARCHPROB");
        assert!(seen.insert(record), "{} keeps its own record", case.name);
    }
}

#[test]
fn cases_span_every_architecture_and_every_encoding() {
    let cases = model::cases();
    assert_eq!(cases.len(), model::CASE_COUNT);
    for architecture in &model::ARCHITECTURES {
        assert!(
            cases.iter().any(|case| case.architecture.name == architecture.name),
            "{} runs in a case",
            architecture.name
        );
    }
    for encoding in model::CheckpointEncoding::ALL {
        assert!(
            cases.iter().any(|case| case.encoding == encoding),
            "{} runs in a case",
            encoding.label()
        );
        assert!(
            cases.iter().any(|case| case.name == encoding.case_name()),
            "{} keeps a dedicated case",
            encoding.label()
        );
    }
    let mut names: Vec<_> = cases.iter().map(|case| case.name).collect();
    names.sort_unstable();
    let count = names.len();
    names.dedup();
    assert_eq!(names.len(), count, "every case name stands alone");
}

#[test]
fn every_encoding_round_trips_its_packed_bytes() {
    for encoding in model::CheckpointEncoding::ALL {
        let values: Vec<f32> = (0..300_i16)
            .map(|index| f32::from(index % 9 - 4) / 8.0)
            .collect();
        let packed = tensor::encode_tensor(encoding, &values)
            .expect("the tensor encodes");
        assert_eq!(packed.len(), encoding.encoded_bytes(values.len()));
        let reproduced =
            tensor::decode_tensor(encoding, &packed, values.len())
                .expect("the tensor decodes");
        assert_eq!(reproduced.len(), values.len());
        let error = reproduced
            .iter()
            .zip(&values)
            .fold(0.0_f32, |best, (left, right)| best.max((left - right).abs()));
        assert!(error <= 0.25, "{} reproduces its values", encoding.label());
    }
}

#[test]
fn receipts_carry_the_identity_digest_and_witness() {
    for (index, case) in model::cases().into_iter().enumerate() {
        let index = u8::try_from(index).expect("case index fits a byte");
        let checkpoint = tensor::SyntheticCheckpoint::build_encoded(
            case.architecture,
            case.encoding,
        )
        .expect("the encoded checkpoint builds");
        assert_eq!(checkpoint.encoding(), case.encoding);
        let identity = case.identity(index);
        let receipt = checkpoint.receipt(&identity);
        assert_eq!(&receipt[..identity.len()], &identity);
        let digest = checkpoint.digest();
        assert_eq!(&receipt[identity.len()..identity.len() + 32], &digest);
        let stream = checkpoint.stream();
        assert_eq!(stream.len(), checkpoint.encoded_bytes());
        let start = identity.len() + digest.len();
        let witness = stream.len().min(tensor::WITNESS_BYTES);
        assert_eq!(&receipt[start..start + witness], &stream[..witness]);
        for name in checkpoint.names().collect::<Vec<_>>() {
            let length = checkpoint.tensor(name).expect("tensor").len();
            assert_eq!(
                checkpoint.packed(name).expect("packed tensor").len(),
                case.encoding.encoded_bytes(length)
            );
        }
    }
}

#[test]
fn synthetic_checkpoints_land_on_the_bf16_grid() {
    for architecture in &model::ARCHITECTURES {
        let checkpoint = SyntheticCheckpoint::build(architecture)
            .expect("the synthetic checkpoint builds");
        assert!(checkpoint.values() > 0);
        for name in checkpoint.names().collect::<Vec<_>>() {
            for value in checkpoint.tensor(name).expect("tensor") {
                assert!(value.is_finite());
                assert_eq!(
                    value.to_bits() & 0x0000_ffff,
                    0,
                    "{} {name} lands on the BF16 grid",
                    architecture.name
                );
            }
        }
    }
}

#[test]
fn pinned_run_covers_every_architecture_in_table_order() {
    if !established() {
        return;
    }
    let cases = evidence()["cases"].as_array().expect("cases").clone();
    assert_eq!(cases.len(), model::ARCHITECTURES.len());
    for (row, architecture) in cases.iter().zip(&model::ARCHITECTURES) {
        assert_eq!(row["case"], serde_json::json!(architecture.name));
        assert_eq!(row["matches_model"].as_bool(), Some(true));
        assert_eq!(row["identity_published"].as_bool(), Some(true));
    }
}

#[test]
fn pinned_logits_agree_with_an_independent_model() {
    if !established() {
        return;
    }
    for architecture in &model::ARCHITECTURES {
        let model = Model::build(architecture);
        let expected = model.logits();
        let row = recorded(architecture.name);
        let observed: Vec<f64> = row["logits"]
            .as_array()
            .expect("recorded logits")
            .iter()
            .map(|value| value.as_f64().expect("logit"))
            .collect();
        assert_eq!(observed.len(), expected.len(), "{}", architecture.name);
        let peak = expected.iter().fold(0.0_f64, |best, value| best.max(value.abs()));
        let bound = TOLERANCE * (1.0 + peak);
        for (index, (left, right)) in observed.iter().zip(&expected).enumerate()
        {
            assert!(
                (left - right).abs() <= bound,
                "{} logit {index} reads {left} against model {right}",
                architecture.name
            );
        }
    }
}

#[test]
fn evidence_declares_its_establishment_and_grouping() {
    let evidence = evidence();
    if !established() {
        assert_eq!(evidence["cases"].as_array().map(Vec::len), Some(0));
        return;
    }
    assert_eq!(evidence["axis_values"].as_u64(), Some(49));
    assert_eq!(evidence["catalog_models"].as_u64(), Some(240));
    assert_eq!(
        evidence["architectures"].as_u64(),
        u64::try_from(model::ARCHITECTURES.len()).ok()
    );
}
