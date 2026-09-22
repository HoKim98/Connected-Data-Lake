//! The architecture table must group every published catalog model, reach
//! every one of the fourteen axes' enumerated values, and agree with an
//! independent recomputation
//! of each architecture on its pinned hardware run.
//!
//! The recomputation here shares no code with the probe: it decodes the whole
//! prompt as a batch in double precision and applies no BF16 rounding, so an
//! agreement between it and the recorded accelerator logits establishes the
//! architecture's arithmetic rather than one program's rounding schedule.
use polytime_machine_npu::arch::furiosa::rngd::{
    model::{
        self, Architecture, AttentionLogits, AttentionScale, AttentionShape,
        EmbeddingJoin, FeedForward, HeadNorm, LogitPolicy, Mask, Mixer,
        Normalization, ProjectionBias, ResidualForm, Rotary, VocabularyHead,
    },
    tensor::{self, Constants, Dimensions, SyntheticCheckpoint},
};

/// Agreement bound between the recorded accelerator logits and the full
/// precision model. The accelerator pipeline rounds every contraction operand
/// to BF16, whose relative precision is one part in 256, and a decoder block
/// chains several of those contractions.
const TOLERANCE: f64 = 1.0 / 16.0;

/// Stabilizer the gated delta unit normalization carries, which stands apart
/// from the hidden-state stabilizer the block reads.
const UNIT_NORM_EPSILON: f64 = 1e-6;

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

/// Count of enumerated values across the fourteen axes.
fn axis_value_count() -> usize {
    AttentionShape::ALL.len()
        + EmbeddingJoin::ALL.len()
        + VocabularyHead::ALL.len()
        + Mixer::ALL.len()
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

/// The tanh-approximated Gaussian-error unit, whose two coefficients carry
/// the float widths the accelerator program reads.
fn gelu_tanh(value: f64) -> f64 {
    let cubic = f64::from(0.044_715_f32);
    let root = f64::from(0.797_884_56_f32);
    0.5 * value
        * (1.0 + (root * (value + cubic * value * value * value)).tanh())
}

fn logistic(value: f64) -> f64 {
    1.0 / (1.0 + (-value).exp())
}

fn silu(value: f64) -> f64 {
    value * logistic(value)
}

/// Softplus, as `max(x,0) + ln(1+exp(-|x|))`.
fn softplus(value: f64) -> f64 {
    value.max(0.0) + (1.0 + (-value.abs()).exp()).ln()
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

/// One row-major projection of a single vector.
fn project_one(weights: &[f32], rows: usize, input: &[f64]) -> Vec<f64> {
    project(weights, rows, &[input.to_vec()]).remove(0)
}

/// The order a router selects its experts in, highest weight first, with the
/// lowest index breaking a tie.
fn selection(scores: &[f64], top_k: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..scores.len()).collect();
    order.sort_by(|left, right| {
        narrow(scores[*right])
            .total_cmp(&narrow(scores[*left]))
            .then_with(|| left.cmp(right))
    });
    order.truncate(top_k);
    order
}

/// The state one recurrent mixer carries between positions.
#[derive(Default)]
struct Recurrence {
    state: Vec<f64>,
    history: Vec<Vec<f64>>,
}

impl Recurrence {
    /// Hold `width` state values, clearing a state of another width.
    fn hold(&mut self, width: usize) {
        if self.state.len() != width {
            self.state = vec![0.0; width];
        }
    }

    /// Keep the last `kernel` rows, oldest first.
    fn push(&mut self, row: Vec<f64>, kernel: usize) {
        self.history.push(row);
        while self.history.len() > kernel {
            self.history.remove(0);
        }
    }

    /// One causal depthwise convolution over the rows held, reading zero for
    /// the positions ahead of the run.
    fn convolve(
        &self,
        weight: &[f32],
        channels: usize,
        kernel: usize,
    ) -> Vec<f64> {
        (0..channels)
            .map(|channel| {
                (0..kernel)
                    .map(|slot| {
                        let depth = kernel - slot;
                        let value = match self.history.len().checked_sub(depth)
                        {
                            Some(index) => self.history[index][channel],
                            None => 0.0,
                        };
                        value * f64::from(weight[channel * kernel + slot])
                    })
                    .sum()
            })
            .collect()
    }
}

struct Model {
    architecture: &'static Architecture,
    dimensions: Dimensions,
    constants: Constants,
    checkpoint: SyntheticCheckpoint,
}

impl Model {
    fn build(architecture: &'static Architecture) -> Self {
        Self::build_encoded(
            architecture,
            model::CheckpointEncoding::BrainFloat16,
        )
    }

    fn build_encoded(
        architecture: &'static Architecture,
        encoding: model::CheckpointEncoding,
    ) -> Self {
        Self {
            architecture,
            dimensions: Dimensions::tiny(architecture),
            constants: Constants::PROBE,
            checkpoint: SyntheticCheckpoint::build_encoded(
                architecture,
                encoding,
            )
            .expect("the synthetic checkpoint builds"),
        }
    }

    fn tensor(&self, name: &str) -> Vec<f64> {
        self.raw(name).iter().map(|value| f64::from(*value)).collect()
    }

    fn raw(&self, name: &str) -> &[f32] {
        self.checkpoint
            .tensor(name)
            .expect("the checkpoint carries this tensor")
    }

    fn optional(&self, name: &str) -> Option<Vec<f64>> {
        self.checkpoint
            .optional(name)
            .map(|values| values.iter().map(|value| f64::from(*value)).collect())
    }

    fn key_heads(&self) -> usize {
        match self.architecture.attention {
            AttentionShape::MultiHeadLatent => self.dimensions.heads,
            _ => self.dimensions.kv_heads,
        }
    }

    /// The mixer one layer runs. The published hybrid stacks lead with the
    /// mixer the family names and attend on every later block.
    fn mixer(&self, layer: usize) -> Mixer {
        if layer == 0 {
            self.architecture.mixer
        } else {
            Mixer::Attention
        }
    }

    /// True when `layer` limits attention to its own block of positions.
    fn windowed(&self, layer: usize) -> bool {
        self.architecture.mask.windowed(layer)
    }

    /// True when `layer` rotates its queries and keys. A scheme that rotates
    /// the windowed layers alone leaves the full-attention layers unrotated.
    fn rotates(&self, layer: usize) -> bool {
        if !self.architecture.rotary.rotates() {
            return false;
        }
        if self.architecture.rotary.local_rotary_only() {
            return self.windowed(layer);
        }
        true
    }

    /// The learned weight a projection-wide head normalization reads, one
    /// entry per projected value.
    fn projection_norm(&self, prefix: &str, heads: usize) -> Vec<f64> {
        let row = self.tensor(&format!("{prefix}.weight"));
        let mut weight = Vec::with_capacity(heads * row.len());
        for _ in 0..heads {
            weight.extend_from_slice(&row);
        }
        weight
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
            | Normalization::LayerNormWithoutBias
            | Normalization::LayerNormUnitOffset => {
                let mean = values.iter().sum::<f64>() / width;
                let spread: f64 = values
                    .iter()
                    .map(|value| (value - mean) * (value - mean))
                    .sum::<f64>()
                    / width;
                let deviation = (spread + epsilon).sqrt();
                let unit = self.architecture.normalization
                    == Normalization::LayerNormUnitOffset;
                let offset = if self.architecture.normalization.offsets() {
                    Some(self.tensor(&format!("{prefix}.bias")))
                } else {
                    None
                };
                values
                    .iter()
                    .enumerate()
                    .map(|(index, value)| {
                        let centered = (value - mean) / deviation;
                        centered * weight[index]
                            + if unit { centered } else { 0.0 }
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
        let kind = self.architecture.head_norm;
        if kind == HeadNorm::Absent {
            return values.to_vec();
        }
        let width = self.dimensions.head_dim;
        if kind.projection_wide() {
            // One root mean square covers the whole projection.
            let weight = self.projection_norm(prefix, heads);
            return self.rms(&values[..heads * width], &weight);
        }
        if kind.unweighted() {
            let unit = vec![1.0; width];
            let mut output = Vec::with_capacity(values.len());
            for head in 0..heads {
                output.extend(
                    self.rms(&values[head * width..head * width + width], &unit),
                );
            }
            return output;
        }
        let weight = self.tensor(&format!("{prefix}.weight"));
        let epsilon = f64::from(self.constants.epsilon);
        let scale = widen(width);
        let mut output = Vec::with_capacity(values.len());
        for head in 0..heads {
            let slice = &values[head * width..head * width + width];
            match kind {
                HeadNorm::Absent
                | HeadNorm::RmsNormProjection
                | HeadNorm::RmsNormUnweighted => {
                    output.extend_from_slice(slice);
                }
                HeadNorm::RmsNorm | HeadNorm::RmsNormWithValue => {
                    output.extend(self.rms(slice, &weight));
                }
                HeadNorm::RmsNormUnitOffset => {
                    let power: f64 =
                        slice.iter().map(|value| value * value).sum::<f64>()
                            / scale;
                    let deviation = (power + epsilon).sqrt();
                    for (index, value) in slice.iter().enumerate() {
                        let unit = value / deviation;
                        output.push(unit * weight[index] + unit);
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

    /// Per-head normalization of the value heads, which the head
    /// normalization that carries a value term applies with a weight of ones.
    fn normalize_value_heads(&self, values: &[f64], heads: usize) -> Vec<f64> {
        if !self.architecture.head_norm.normalizes_values() {
            return values.to_vec();
        }
        let width = self.dimensions.head_dim;
        let unit = vec![1.0; width];
        let mut output = Vec::with_capacity(values.len());
        for head in 0..heads {
            output.extend(
                self.rms(&values[head * width..head * width + width], &unit),
            );
        }
        output
    }

    /// The per-pair rotary factors a long rotary scheme reads. The short
    /// vector leaves the trained band unstretched and the long vector
    /// stretches each higher pair one step further.
    fn long_rope(&self, pairs: usize) -> Vec<f64> {
        let inside = widen(self.dimensions.positions)
            <= f64::from(self.constants.original_context);
        if inside {
            return vec![1.0; pairs];
        }
        let step = (f64::from(self.constants.factor) - 1.0) / 8.0;
        let mut factors = Vec::with_capacity(pairs);
        let mut factor = 1.0;
        for _ in 0..pairs {
            factors.push(factor);
            factor += step;
        }
        factors
    }

    fn frequencies(&self, layer: usize) -> Vec<f64> {
        let c = self.constants;
        let width = widen(self.dimensions.rope_dim);
        let pairs = self.dimensions.rope_dim / 2;
        let base = match self.architecture.rotary {
            Rotary::LocalGlobal | Rotary::InterleavedLocalOnly
                if self.windowed(layer) =>
            {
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
        if self.architecture.rotary == Rotary::LongRope {
            for (value, factor) in
                values.iter_mut().zip(self.long_rope(pairs))
            {
                *value /= factor;
            }
            return values;
        }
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
            Rotary::YaRN | Rotary::YaRNInterleaved => {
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
        offset: usize,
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
        let attention = match self.architecture.rotary {
            Rotary::YaRN | Rotary::YaRNInterleaved => {
                0.1 * f64::from(c.factor).ln() + 1.0
            }
            _ => 1.0,
        };
        let frequencies = self.frequencies(layer);
        let adjacent = self.architecture.rotary.adjacent_pairs();
        let mut output = values.to_vec();
        for head in 0..heads {
            let base = head * head_dim + offset;
            for pair in 0..pairs {
                let angle = place * frequencies[pair];
                let cosine = f64::from(narrow(angle.cos() * attention));
                let sine = f64::from(narrow(angle.sin() * attention));
                let (first, second) = if adjacent {
                    (base + 2 * pair, base + 2 * pair + 1)
                } else {
                    (base + pair, base + pairs + pair)
                };
                let low = values[first];
                let high = values[second];
                output[first] = low * cosine - high * sine;
                output[second] = high * cosine + low * sine;
            }
        }
        output
    }

    /// Root mean square scaling by a learned weight.
    fn rms(&self, values: &[f64], weight: &[f64]) -> Vec<f64> {
        let epsilon = f64::from(self.constants.epsilon);
        let width = widen(values.len().max(1));
        let mean = values.iter().map(|value| value * value).sum::<f64>()
            / width;
        let deviation = (mean + epsilon).sqrt();
        values
            .iter()
            .zip(weight)
            .map(|(value, learned)| value / deviation * learned)
            .collect()
    }

    /// Gate each group by the sigmoid-linear unit of its own gate, divide by
    /// the root mean square of that product and scale by a learned weight.
    fn gated_rms(
        &self,
        values: &[f64],
        gate: &[f64],
        weight: &[f64],
        groups: usize,
    ) -> Vec<f64> {
        let width = values.len() / groups.max(1);
        let mut output = Vec::with_capacity(values.len());
        for group in 0..groups {
            let base = group * width;
            let gated: Vec<f64> = (0..width)
                .map(|entry| values[base + entry] * silu(gate[base + entry]))
                .collect();
            output.extend(self.rms(&gated, weight));
        }
        output
    }

    fn branch(&self, input: &[f64], prefix: &str, interior: usize) -> Vec<f64> {
        let d = self.dimensions;
        let kind = self.architecture.feed_forward;
        let everywhere = self.architecture.projection_bias.everywhere();
        let mut up =
            project_one(self.raw(&format!("{prefix}.up.weight")), interior, input);
        if everywhere {
            let terms = self.tensor(&format!("{prefix}.up.bias"));
            for (value, term) in up.iter_mut().zip(&terms) {
                *value += term;
            }
        }
        let hidden: Vec<f64> = match kind {
            FeedForward::Mlp => up.iter().map(|value| gelu(*value)).collect(),
            FeedForward::MlpGeluTanh => {
                up.iter().map(|value| gelu_tanh(*value)).collect()
            }
            FeedForward::MlpSquaredRelu
            | FeedForward::MixtureSigmoidSharedRelu => {
                up.iter().map(|value| value.max(0.0).powi(2)).collect()
            }
            FeedForward::MixtureClampedSwiglu => {
                let limit = f64::from(self.constants.expert_limit);
                let alpha = f64::from(self.constants.expert_alpha);
                let mut gate = project_one(
                    self.raw(&format!("{prefix}.gate.weight")),
                    interior,
                    input,
                );
                if everywhere {
                    let terms = self.tensor(&format!("{prefix}.gate.bias"));
                    for (value, term) in gate.iter_mut().zip(&terms) {
                        *value += term;
                    }
                }
                gate.iter()
                    .zip(&up)
                    .map(|(left, right)| {
                        let bounded = left.min(limit);
                        let held = right.min(limit).max(-limit);
                        (held + 1.0) * bounded * logistic(bounded * alpha)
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
                let gate = project_one(
                    self.raw(&format!("{prefix}.gate.weight")),
                    interior,
                    input,
                );
                gate.iter()
                    .zip(&up)
                    .map(|(left, right)| {
                        let activated = if kind == FeedForward::GatedGelu {
                            gelu_tanh(*left)
                        } else {
                            silu(*left)
                        };
                        activated * right
                    })
                    .collect()
            }
        };
        let mut down = project_one(
            self.raw(&format!("{prefix}.down.weight")),
            d.hidden,
            &hidden,
        );
        if everywhere {
            let terms = self.tensor(&format!("{prefix}.down.bias"));
            for (value, term) in down.iter_mut().zip(&terms) {
                *value += term;
            }
        }
        down
    }

    /// The always-on shared branch one routed layer adds beside its experts.
    fn shared_branch(&self, input: &[f64], layer: usize) -> Vec<f64> {
        let d = self.dimensions;
        let interior = if d.shared_intermediate > 0 {
            d.shared_intermediate
        } else {
            d.intermediate
        };
        let mut shared =
            self.branch(input, &format!("layers.{layer}.shared"), interior);
        if let Some(row) = self.checkpoint.optional(&format!("layers.{layer}.shared_gate"))
        {
            let factor = logistic(project_one(row, 1, input)[0]);
            for value in &mut shared {
                *value *= factor;
            }
        }
        shared
    }

    fn feed_forward(&self, input: &[f64], layer: usize) -> Vec<f64> {
        let d = self.dimensions;
        let c = self.constants;
        let kind = self.architecture.feed_forward;
        let prefix = format!("layers.{layer}");
        if !kind.routed() {
            return self.branch(input, &prefix, d.intermediate);
        }
        let logits = project_one(
            self.raw(&format!("{prefix}.router.weight")),
            d.experts,
            input,
        );
        let offsets = self.optional(&format!("{prefix}.router.bias"));
        if kind.top_one() {
            // The single-expert router weights its one expert by the
            // logistic of that expert's own logit.
            let expert = selection(&logits, 1)[0];
            let factor = logistic(logits[expert]);
            let produced = self.branch(
                input,
                &format!("{prefix}.expert.{expert}"),
                d.intermediate,
            );
            let mut output: Vec<f64> = produced
                .iter()
                .map(|value| value * factor * f64::from(c.routed_scale))
                .collect();
            if kind.shared_expert() {
                for (value, term) in
                    output.iter_mut().zip(&self.shared_branch(input, layer))
                {
                    *value += term;
                }
            }
            return output;
        }
        let (weights, scores) = if kind.sigmoid_router() {
            let gated: Vec<f64> =
                logits.iter().map(|value| logistic(*value)).collect();
            let scores: Vec<f64> = match &offsets {
                Some(terms) => gated
                    .iter()
                    .zip(terms)
                    .map(|(value, term)| value + term)
                    .collect(),
                None => gated.clone(),
            };
            (gated, scores)
        } else {
            // The softmax router carries its offsets in the logits, so the
            // selection and the weights both read the shifted values.
            let shifted: Vec<f64> = match &offsets {
                Some(terms) => logits
                    .iter()
                    .zip(terms)
                    .map(|(value, term)| value + term)
                    .collect(),
                None => logits.clone(),
            };
            let probabilities = softmax(&shifted);
            let scores = probabilities.clone();
            (probabilities, scores)
        };
        let order = selection(&scores, d.top_k);
        let total: f64 =
            order.iter().map(|index| weights[*index]).sum::<f64>() + 1e-20;
        let normalize = c.normalize_routing;
        let mut output = vec![0.0; d.hidden];
        for expert in &order {
            let produced = self.branch(
                input,
                &format!("{prefix}.expert.{expert}"),
                d.intermediate,
            );
            let weight = if normalize {
                weights[*expert] / total
            } else {
                weights[*expert]
            };
            for (value, term) in output.iter_mut().zip(&produced) {
                *value += weight * term;
            }
        }
        if c.routed_scale != 1.0 {
            for value in &mut output {
                *value *= f64::from(c.routed_scale);
            }
        }
        if kind.shared_expert() {
            for (value, term) in
                output.iter_mut().zip(&self.shared_branch(input, layer))
            {
                *value += term;
            }
        }
        output
    }

    /// The gated delta recurrence one linear-attention block runs.
    fn gated_delta(
        &self,
        input: &[f64],
        layer: usize,
        carry: &mut Recurrence,
    ) -> Vec<f64> {
        let d = self.dimensions;
        let prefix = format!("layers.{layer}");
        let keys = d.linear_key_heads;
        let values = d.linear_value_heads;
        let group = d.linear_group();
        let key_dim = d.linear_key_head_dim;
        let value_dim = d.linear_value_head_dim;
        let span = value_dim * key_dim;
        carry.hold(values * span);
        let fused = project_one(
            self.raw(&format!("{prefix}.linear.qkvz.weight")),
            d.linear_qkvz_width(),
            input,
        );
        let scalars = project_one(
            self.raw(&format!("{prefix}.linear.ba.weight")),
            d.linear_ba_width(),
            input,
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
        carry.push(stream, d.conv_kernel);
        let mixed: Vec<f64> = carry
            .convolve(
                self.raw(&format!("{prefix}.linear.conv.weight")),
                d.linear_conv_width(),
                d.conv_kernel,
            )
            .iter()
            .map(|value| silu(*value))
            .collect();
        let key_width = keys * key_dim;
        let unit = |slice: &[f64]| -> Vec<f64> {
            let mut output = Vec::with_capacity(slice.len());
            for head in 0..keys {
                let part = &slice[head * key_dim..head * key_dim + key_dim];
                let length = (part.iter().map(|v| v * v).sum::<f64>()
                    + UNIT_NORM_EPSILON)
                    .sqrt();
                output.extend(part.iter().map(|value| value / length));
            }
            output
        };
        let query = unit(&mixed[..key_width]);
        let key = unit(&mixed[key_width..2 * key_width]);
        let carried = mixed[2 * key_width..].to_vec();
        let mut raw_gate = Vec::with_capacity(values);
        let mut raw_decay = Vec::with_capacity(values);
        for head in 0..keys {
            let base = head * 2 * group;
            raw_gate.extend_from_slice(&scalars[base..base + group]);
            raw_decay.extend_from_slice(&scalars[base + group..base + 2 * group]);
        }
        let logarithm = self.tensor(&format!("{prefix}.linear.a_log"));
        let offset = self.tensor(&format!("{prefix}.linear.dt_bias"));
        let mut answer = Vec::with_capacity(values * value_dim);
        for head in 0..values {
            let source = head / group;
            let beta = logistic(raw_gate[head]);
            let decay =
                (-(logarithm[head].exp() * softplus(raw_decay[head] + offset[head])))
                    .exp();
            let held: Vec<f64> = carry.state[head * span..head * span + span]
                .iter()
                .map(|value| value * decay)
                .collect();
            let mut fresh = Vec::with_capacity(span);
            for row in 0..value_dim {
                let mut recalled = 0.0;
                for column in 0..key_dim {
                    recalled += held[row * key_dim + column]
                        * key[source * key_dim + column];
                }
                let delta =
                    (carried[head * value_dim + row] - recalled) * beta;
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
            carry.state[head * span..head * span + span]
                .copy_from_slice(&fresh);
        }
        let weight = self.tensor(&format!("{prefix}.linear.norm.weight"));
        let normalized = self.gated_rms(&answer, &gate, &weight, values);
        project_one(
            self.raw(&format!("{prefix}.linear.out.weight")),
            d.hidden,
            &normalized,
        )
    }

    /// The selective scan one published state-space block runs.
    fn selective_scan(
        &self,
        input: &[f64],
        layer: usize,
        carry: &mut Recurrence,
    ) -> Vec<f64> {
        let d = self.dimensions;
        let c = self.constants;
        let prefix = format!("layers.{layer}");
        let heads = d.linear_value_heads;
        let head_dim = d.linear_value_head_dim;
        let size = d.state_size;
        let groups = d.state_groups.max(1);
        let span = head_dim * size;
        carry.hold(heads * span);
        let fused = project_one(
            self.raw(&format!("{prefix}.scan.in.weight")),
            d.scan_input_width(),
            input,
        );
        let inner = d.linear_value_width();
        let gate = fused[..inner].to_vec();
        let stream = fused[inner..inner + d.scan_conv_width()].to_vec();
        let step = fused[inner + d.scan_conv_width()..].to_vec();
        carry.push(stream, d.conv_kernel);
        let mut mixed = carry.convolve(
            self.raw(&format!("{prefix}.scan.conv.weight")),
            d.scan_conv_width(),
            d.conv_kernel,
        );
        if let Some(terms) = self.optional(&format!("{prefix}.scan.conv.bias")) {
            for (value, term) in mixed.iter_mut().zip(&terms) {
                *value += term;
            }
        }
        let mixed: Vec<f64> = mixed.iter().map(|value| silu(*value)).collect();
        let carried = mixed[..inner].to_vec();
        let intake = mixed[inner..inner + groups * size].to_vec();
        let readout = mixed[inner + groups * size..].to_vec();
        let offset = self.tensor(&format!("{prefix}.scan.dt_bias"));
        let logarithm = self.tensor(&format!("{prefix}.scan.a_log"));
        let skip = self.tensor(&format!("{prefix}.scan.d"));
        let low = f64::from(c.time_step_low);
        let high = f64::from(c.time_step_high);
        let per_group = heads / groups;
        let mut answer = Vec::with_capacity(inner);
        for head in 0..heads {
            let group = head / per_group;
            let paced =
                softplus(step[head] + offset[head]).max(low).min(high);
            let fade = (-(logarithm[head].exp() * paced)).exp();
            let mut fresh = Vec::with_capacity(span);
            for row in 0..head_dim {
                let driven = paced * carried[head * head_dim + row];
                let mut read = 0.0;
                for column in 0..size {
                    let value = carry.state[head * span + row * size + column]
                        * fade
                        + driven * intake[group * size + column];
                    fresh.push(value);
                    read += value * readout[group * size + column];
                }
                answer.push(read + skip[head] * carried[head * head_dim + row]);
            }
            carry.state[head * span..head * span + span]
                .copy_from_slice(&fresh);
        }
        let weight = self.tensor(&format!("{prefix}.scan.norm.weight"));
        let normalized = self.gated_rms(&answer, &gate, &weight, groups);
        project_one(
            self.raw(&format!("{prefix}.scan.out.weight")),
            d.hidden,
            &normalized,
        )
    }

    /// The short convolution one published convolution block runs.
    fn short_conv(
        &self,
        input: &[f64],
        layer: usize,
        carry: &mut Recurrence,
    ) -> Vec<f64> {
        let d = self.dimensions;
        let prefix = format!("layers.{layer}");
        let fused = project_one(
            self.raw(&format!("{prefix}.short_conv.in.weight")),
            3 * d.hidden,
            input,
        );
        let gated: Vec<f64> = (0..d.hidden)
            .map(|index| fused[index] * fused[2 * d.hidden + index])
            .collect();
        carry.push(gated, d.conv_kernel);
        let mut mixed = carry.convolve(
            self.raw(&format!("{prefix}.short_conv.kernel.weight")),
            d.hidden,
            d.conv_kernel,
        );
        if let Some(terms) =
            self.optional(&format!("{prefix}.short_conv.kernel.bias"))
        {
            for (value, term) in mixed.iter_mut().zip(&terms) {
                *value += term;
            }
        }
        let released: Vec<f64> = (0..d.hidden)
            .map(|index| fused[d.hidden + index] * mixed[index])
            .collect();
        project_one(
            self.raw(&format!("{prefix}.short_conv.out.weight")),
            d.hidden,
            &released,
        )
    }

    /// The score multiplier every attention score carries.
    fn score_scale(&self) -> f64 {
        let d = self.dimensions;
        let base = match self.architecture.attention_scale {
            AttentionScale::InverseSqrtHead => 1.0 / widen(d.head_dim).sqrt(),
            AttentionScale::Explicit => {
                f64::from(self.constants.attention_multiplier)
            }
            AttentionScale::InverseSqrtQueryScalar => {
                1.0 / f64::from(self.constants.query_pre_attention_scalar).sqrt()
            }
            AttentionScale::Unit => 1.0,
        };
        if self.architecture.attention == AttentionShape::MultiHeadLatent
            && self.architecture.rotary.ramped()
        {
            let mscale = f64::from(self.constants.yarn_mscale);
            return base * mscale * mscale;
        }
        base
    }

    /// Positions the query at `position` attends to in `layer`.
    fn span(&self, layer: usize, position: usize, positions: usize)
        -> (usize, usize)
    {
        if self.architecture.mask == Mask::Bidirectional {
            return (0, positions);
        }
        let end = position + 1;
        if self.architecture.mask == Mask::Chunked {
            if !self.windowed(layer) {
                return (0, end);
            }
            let chunk = self.dimensions.chunk.max(1);
            return (position - position % chunk, end);
        }
        let start = if self.windowed(layer) {
            end.saturating_sub(self.dimensions.window)
        } else {
            0
        };
        (start, end)
    }

    fn mix(
        &self,
        inputs: &[Vec<f64>],
        layer: usize,
        carry: &mut Recurrence,
    ) -> Vec<Vec<f64>> {
        let d = self.dimensions;
        let a = self.architecture;
        let prefix = format!("layers.{layer}");
        match self.mixer(layer) {
            Mixer::GatedDelta => {
                return inputs
                    .iter()
                    .map(|input| self.gated_delta(input, layer, carry))
                    .collect();
            }
            Mixer::SelectiveScan => {
                return inputs
                    .iter()
                    .map(|input| self.selective_scan(input, layer, carry))
                    .collect();
            }
            Mixer::ShortConv => {
                return inputs
                    .iter()
                    .map(|input| self.short_conv(input, layer, carry))
                    .collect();
            }
            Mixer::CrossAttention => {
                panic!("a cross-attention block reads image encoder states")
            }
            Mixer::Attention => {}
        }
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
            let raw = project(
                self.raw(&format!("{prefix}.kv_a.weight")),
                d.latent,
                inputs,
            );
            // The compressed latent reads a learned per-channel scale before
            // the key and value projections.
            let weight = self.tensor(&format!("{prefix}.kv_a_norm.weight"));
            let latents: Vec<Vec<f64>> = raw
                .iter()
                .map(|values| self.rms(values, &weight))
                .collect();
            let nope = project(
                self.raw(&format!("{prefix}.kv_b_key.weight")),
                heads * d.latent_nope(),
                &latents,
            );
            let values = project(
                self.raw(&format!("{prefix}.kv_b_value.weight")),
                heads * d.value_dim,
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
                    0,
                    layer,
                    position,
                );
                // The published head order carries the unrotated block
                // first and the shared rotary vector last.
                let mut key = Vec::with_capacity(heads * d.head_dim);
                for head in 0..heads {
                    let start = head * d.latent_nope();
                    key.extend_from_slice(
                        &nope[position][start..start + d.latent_nope()],
                    );
                    key.extend_from_slice(&rotated);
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
                d.value_width(),
                inputs,
            );
            for row in values.iter_mut() {
                *row = self.normalize_value_heads(row, kv);
            }
            if a.projection_bias.attention() {
                let key_bias = self.tensor(&format!("{prefix}.k_proj.bias"));
                let value_bias = self.tensor(&format!("{prefix}.v_proj.bias"));
                for position in 0..inputs.len() {
                    for index in 0..d.key_width() {
                        keys[position][index] += key_bias[index];
                    }
                    for index in 0..d.value_width() {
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
                if self.rotates(layer) {
                    keys[position] = self.rotate(
                        &keys[position],
                        kv,
                        d.head_dim,
                        0,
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
            if self.rotates(layer) {
                let offset =
                    if a.attention == AttentionShape::MultiHeadLatent {
                        d.head_dim - d.rope_dim
                    } else {
                        0
                    };
                queries[position] = self.rotate(
                    &queries[position],
                    heads,
                    d.head_dim,
                    offset,
                    layer,
                    position,
                );
            }
        }
        let scale = self.score_scale();
        let cap = f64::from(self.constants.soft_cap);
        let mut outputs = Vec::with_capacity(inputs.len());
        for position in 0..inputs.len() {
            let (start, end) = self.span(layer, position, inputs.len());
            let mut context = Vec::with_capacity(heads * d.value_dim);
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
                for entry in 0..d.value_dim {
                    context.push(
                        (start..end)
                            .enumerate()
                            .map(|(slot, step)| {
                                probabilities[slot]
                                    * values[step]
                                        [source * d.value_dim + entry]
                            })
                            .sum(),
                    );
                }
            }
            let mut projected = project_one(
                self.raw(&format!("{prefix}.o_proj.weight")),
                d.hidden,
                &context,
            );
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

    /// The parallel hidden streams one alternating update starts a token
    /// with, each matched to the magnitude of the active stream.
    fn altup_expand(&self, state: &[f64]) -> Vec<Vec<f64>> {
        let d = self.dimensions;
        let floor = f64::from(self.constants.altup_floor);
        let target = mean_square(state).max(0.0).sqrt();
        let mut streams = vec![state.to_vec()];
        for index in 1..d.altup_inputs {
            let slot = index - 1;
            let projected = project_one(
                self.raw(&format!("altup_projection.{slot}.weight")),
                d.hidden,
                state,
            );
            let factor =
                target / mean_square(&projected).max(floor).sqrt();
            streams.push(projected.iter().map(|value| value * factor).collect());
        }
        streams
    }

    /// The one hidden state the parallel streams fold back into.
    fn altup_unembed(&self, streams: &[Vec<f64>]) -> Vec<f64> {
        let d = self.dimensions;
        let floor = f64::from(self.constants.altup_floor);
        let target = mean_square(&streams[0]).max(0.0).sqrt();
        let mut total = streams[0].clone();
        for index in 1..streams.len() {
            let slot = index - 1;
            let projected = project_one(
                self.raw(&format!("altup_unembed.{slot}.weight")),
                d.hidden,
                &streams[index],
            );
            let factor =
                target / mean_square(&projected).max(floor).sqrt();
            for (value, term) in total.iter_mut().zip(&projected) {
                *value += term * factor;
            }
        }
        let share = 1.0 / widen(streams.len());
        total.iter().map(|value| value * share).collect()
    }

    /// The modality vector the alternating-update router answers with.
    fn altup_modalities(&self, values: &[f64], prefix: &str) -> Vec<f64> {
        let d = self.dimensions;
        let weight =
            self.tensor(&format!("{prefix}.altup.router_norm.weight"));
        let normalized = self.rms(values, &weight);
        let share = 1.0 / widen(d.hidden);
        let scaled: Vec<f64> =
            normalized.iter().map(|value| value * share).collect();
        project_one(
            self.raw(&format!("{prefix}.altup.router.weight")),
            d.altup_inputs,
            &scaled,
        )
        .iter()
        .map(|value| value.tanh())
        .collect()
    }

    /// The block input every parallel stream predicts.
    fn altup_predict(
        &self,
        streams: &[Vec<f64>],
        prefix: &str,
    ) -> Vec<Vec<f64>> {
        let width = streams.len();
        let modalities = self.altup_modalities(&streams[0], prefix);
        let coefficients = project_one(
            self.raw(&format!("{prefix}.altup.prediction.weight")),
            width * width,
            &modalities,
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
        predictions
    }

    /// Every prediction corrected against the block output.
    fn altup_correct(
        &self,
        predictions: &[Vec<f64>],
        activated: &[f64],
        prefix: &str,
    ) -> Vec<Vec<f64>> {
        let width = predictions.len();
        let modalities = self.altup_modalities(activated, prefix);
        let coefficients = project_one(
            self.raw(&format!("{prefix}.altup.correction.weight")),
            width,
            &modalities,
        );
        let innovation: Vec<f64> = activated
            .iter()
            .zip(&predictions[0])
            .map(|(left, right)| left - right)
            .collect();
        (0..width)
            .map(|index| {
                let factor = coefficients[index] + 1.0;
                predictions[index]
                    .iter()
                    .zip(&innovation)
                    .map(|(base, term)| base + term * factor)
                    .collect()
            })
            .collect()
    }

    /// The low-rank branch that joins the attention output.
    fn laurel(&self, values: &[f64], prefix: &str) -> Vec<f64> {
        let d = self.dimensions;
        let low = project_one(
            self.raw(&format!("{prefix}.laurel.down.weight")),
            d.laurel_rank,
            values,
        );
        let wide = project_one(
            self.raw(&format!("{prefix}.laurel.up.weight")),
            d.hidden,
            &low,
        );
        let weight = self.tensor(&format!("{prefix}.laurel.norm.weight"));
        let normalized = self.rms(&wide, &weight);
        values
            .iter()
            .zip(&normalized)
            .map(|(left, right)| left + right)
            .collect()
    }

    /// The per-layer input rows one token carries, one row per layer.
    fn per_layer_inputs(&self, token: usize, embedding: &[f64]) -> Vec<Vec<f64>> {
        let d = self.dimensions;
        let width = d.per_layer_width();
        let per = d.per_layer_hidden;
        let rows = self.tensor("per_layer_embedding");
        let start = token * width;
        let spread = widen(per).sqrt();
        let table: Vec<f64> = rows[start..start + width]
            .iter()
            .map(|value| value * spread)
            .collect();
        let share = 1.0 / widen(d.hidden).sqrt();
        let projected: Vec<f64> = project_one(
            self.raw("per_layer_projection_in.weight"),
            width,
            embedding,
        )
        .iter()
        .map(|value| value * share)
        .collect();
        let weight = self.tensor("per_layer_projection_norm.weight");
        let folded = 1.0 / std::f64::consts::SQRT_2;
        (0..d.layers)
            .map(|layer| {
                let base = layer * per;
                self.rms(&projected[base..base + per], &weight)
                    .iter()
                    .zip(&table[base..base + per])
                    .map(|(left, right)| (left + right) * folded)
                    .collect()
            })
            .collect()
    }

    /// The gated per-layer contribution, added into every stream but the
    /// active one.
    fn per_layer_inject(
        &self,
        corrected: &mut [Vec<f64>],
        input: &[f64],
        prefix: &str,
    ) {
        let d = self.dimensions;
        let term = self.tensor(&format!("{prefix}.altup.output_scale"));
        let scaled: Vec<f64> = corrected[0]
            .iter()
            .zip(&term)
            .map(|(value, factor)| value * factor)
            .collect();
        let gate = project_one(
            self.raw(&format!("{prefix}.per_layer_gate.weight")),
            d.per_layer_hidden,
            &scaled,
        );
        let gated: Vec<f64> = gate
            .iter()
            .map(|value| gelu_tanh(*value))
            .zip(input)
            .map(|(left, right)| left * right)
            .collect();
        let wide = project_one(
            self.raw(&format!("{prefix}.per_layer_out.weight")),
            d.hidden,
            &gated,
        );
        let weight = self.tensor(&format!("{prefix}.per_layer_norm.weight"));
        let normalized = self.rms(&wide, &weight);
        for stream in corrected.iter_mut().skip(1) {
            for (value, term) in stream.iter_mut().zip(&normalized) {
                *value += term;
            }
        }
    }

    /// The hidden state the alternating-update arrangement answers the last
    /// prompt position with. Each token walks the whole stack before the next
    /// token starts, so every block reads the prefix the accelerator caches.
    fn altup_state(&self) -> Vec<f64> {
        let d = self.dimensions;
        let c = self.constants;
        let prompt = self.checkpoint.prompt();
        let embedding = self.tensor("embed_tokens");
        let folded = 1.0 / std::f64::consts::SQRT_2;
        let mut history: Vec<Vec<Vec<f64>>> = vec![Vec::new(); d.layers];
        let mut carry = Recurrence::default();
        let mut streams = Vec::new();
        for token in &prompt {
            let start = token * d.hidden;
            let factor = f64::from(c.embedding_multiplier);
            let state: Vec<f64> = embedding[start..start + d.hidden]
                .iter()
                .map(|value| value * factor)
                .collect();
            let inputs = self.per_layer_inputs(*token, &state);
            streams = self.altup_expand(&state);
            for layer in 0..d.layers {
                let prefix = format!("layers.{layer}");
                let predictions = self.altup_predict(&streams, &prefix);
                let active = predictions[0].clone();
                let normalized = self
                    .normalize(&active, &format!("{prefix}.input_norm"));
                let branch = self.laurel(&normalized, &prefix);
                history[layer].push(normalized);
                let mixed = self
                    .mix(&history[layer], layer, &mut carry)
                    .pop()
                    .expect("the mixer answers the latest position");
                let attention = self.normalize(
                    &mixed,
                    &format!("{prefix}.post_attention_norm"),
                );
                let joined: Vec<f64> = active
                    .iter()
                    .zip(&attention)
                    .zip(&branch)
                    .map(|((base, left), right)| (base + left + right) * folded)
                    .collect();
                let source = self.normalize(
                    &joined,
                    &format!("{prefix}.pre_feedforward_norm"),
                );
                let produced = self.feed_forward(&source, layer);
                let contribution = self.normalize(
                    &produced,
                    &format!("{prefix}.post_feedforward_norm"),
                );
                let activated: Vec<f64> = joined
                    .iter()
                    .zip(&contribution)
                    .map(|(left, right)| left + right)
                    .collect();
                let mut corrected =
                    self.altup_correct(&predictions, &activated, &prefix);
                self.per_layer_inject(&mut corrected, &inputs[layer], &prefix);
                streams = corrected;
            }
        }
        self.altup_unembed(&streams)
    }

    fn logits(&self) -> Vec<f64> {
        let d = self.dimensions;
        let a = self.architecture;
        let c = self.constants;
        if a.residual == ResidualForm::AltUpPerLayer {
            let state = self.altup_state();
            let normalized = self.normalize(&state, "final_norm");
            let logits =
                project_one(self.raw("lm_head"), d.vocab, &normalized);
            return self.logit_policy(logits);
        }
        let prompt = self.checkpoint.prompt();
        let embedding = self.tensor("embed_tokens");
        let mut states: Vec<Vec<f64>> = prompt
            .iter()
            .enumerate()
            .map(|(position, token)| {
                let start = token * d.hidden;
                let mut state = embedding[start..start + d.hidden].to_vec();
                // The configuration names one embedding multiplier, and
                // every architecture reads it.
                let factor = f64::from(c.embedding_multiplier);
                state = state.iter().map(|value| value * factor).collect();
                if a.rotary == Rotary::LearnedAbsolute {
                    let table = self.tensor("position_embedding");
                    let base = position * d.hidden;
                    for (index, value) in state.iter_mut().enumerate() {
                        *value += table[base + index];
                    }
                }
                if a.embedding == EmbeddingJoin::SegmentAndNorm {
                    let table = self.tensor("token_type_embedding");
                    for (index, value) in state.iter_mut().enumerate() {
                        *value += table[index];
                    }
                    state = self.normalize(&state, "embedding_norm");
                }
                state
            })
            .collect();
        let mut carry = Recurrence::default();
        for layer in 0..d.layers {
            // A cross-attention block reads its keys and values from an
            // image encoder, and a text prompt leaves the block answering
            // its own input.
            if self.mixer(layer) == Mixer::CrossAttention {
                continue;
            }
            let inputs: Vec<Vec<f64>> = states
                .iter()
                .map(|state| match a.residual {
                    ResidualForm::PostNorm | ResidualForm::PostNormSum => {
                        state.clone()
                    }
                    _ => self.normalize(
                        state,
                        &format!("layers.{layer}.input_norm"),
                    ),
                })
                .collect();
            let mixed = self.mix(&inputs, layer, &mut carry);
            let factor = f64::from(c.residual_multiplier);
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
                        .map(|value| value * factor)
                        .collect(),
                    ResidualForm::SandwichNorm
                    | ResidualForm::PostNorm
                    | ResidualForm::AltUpPerLayer => self.normalize(
                        &mixed[position],
                        &format!("layers.{layer}.post_attention_norm"),
                    ),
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
                    // The encoder joins the branch output first and reads
                    // one normalization over the sum.
                    ResidualForm::PostNormSum => self.normalize(
                        &joined,
                        &format!("layers.{layer}.post_attention_norm"),
                    ),
                    _ => joined,
                };
                let source = match a.residual {
                    ResidualForm::ParallelBlock => inputs[position].clone(),
                    ResidualForm::ParallelBlockSplitNorm => self.normalize(
                        &states[position],
                        &format!("layers.{layer}.pre_feedforward_norm"),
                    ),
                    ResidualForm::PostNorm | ResidualForm::PostNormSum => {
                        carried.clone()
                    }
                    _ => self.normalize(
                        &carried,
                        &format!("layers.{layer}.pre_feedforward_norm"),
                    ),
                };
                let produced = self.feed_forward(&source, layer);
                let contribution = match a.residual {
                    ResidualForm::PreNorm
                    | ResidualForm::PostNormSum
                    | ResidualForm::ParallelBlock
                    | ResidualForm::ParallelBlockSplitNorm => produced,
                    ResidualForm::PreNormScaled => {
                        produced.iter().map(|value| value * factor).collect()
                    }
                    ResidualForm::SandwichNorm
                    | ResidualForm::PostNorm
                    | ResidualForm::AltUpPerLayer => self.normalize(
                        &produced,
                        &format!("layers.{layer}.post_feedforward_norm"),
                    ),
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
                    ResidualForm::PostNormSum => self.normalize(
                        &total,
                        &format!("layers.{layer}.post_feedforward_norm"),
                    ),
                    _ => total,
                };
            }
        }
        let last = states.last().expect("the prompt carries a position");
        let transformed = if a.vocabulary_head
            == VocabularyHead::TransformProjection
        {
            let dense =
                project_one(self.raw("head_transform.weight"), d.hidden, last);
            let bias = self.tensor("head_transform.bias");
            dense
                .iter()
                .zip(&bias)
                .map(|(value, term)| gelu(value + term))
                .collect()
        } else {
            last.clone()
        };
        let normalized = self.normalize(&transformed, "final_norm");
        let logits = project_one(self.raw("lm_head"), d.vocab, &normalized);
        self.logit_policy(logits)
    }

    /// The treatment the architecture gives the vocabulary projection output.
    fn logit_policy(&self, logits: Vec<f64>) -> Vec<f64> {
        let c = self.constants;
        let cap = f64::from(c.logit_soft_cap);
        match self.architecture.logit_policy {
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

/// Mean of the squares of one vector.
fn mean_square(values: &[f64]) -> f64 {
    values.iter().map(|value| value * value).sum::<f64>()
        / widen(values.len().max(1))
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
    assert_eq!(model::ARCHITECTURES.len(), 73);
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
    for value in EmbeddingJoin::ALL {
        assert!(table.iter().any(|entry| entry.embedding == value));
    }
    for value in VocabularyHead::ALL {
        assert!(table.iter().any(|entry| entry.vocabulary_head == value));
    }
    for value in Mixer::ALL {
        assert!(table.iter().any(|entry| entry.mixer == value));
    }
}

#[test]
fn identity_records_name_their_case_uniquely() {
    let mut seen = std::collections::BTreeSet::new();
    for (index, case) in model::cases().into_iter().enumerate() {
        let index = u8::try_from(index).expect("case index fits a byte");
        let record = case.identity(index);
        assert_eq!(record[0], index);
        assert_eq!(&record[2..16], &case.architecture.axis_codes());
        assert_eq!(record[16], case.encoding.code());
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
fn pinned_run_covers_every_case_in_run_order() {
    if !established() {
        return;
    }
    let rows = evidence()["cases"].as_array().expect("cases").clone();
    let cases = model::cases();
    assert_eq!(rows.len(), cases.len());
    for (row, case) in rows.iter().zip(&cases) {
        assert_eq!(row["case"], serde_json::json!(case.name));
        assert_eq!(
            row["architecture"],
            serde_json::json!(case.architecture.name)
        );
        assert_eq!(
            row["checkpoint_encoding"],
            serde_json::json!(case.encoding.label())
        );
        assert_eq!(row["matches_model"].as_bool(), Some(true));
        assert_eq!(row["identity_published"].as_bool(), Some(true));
    }
}

#[test]
fn pinned_logits_agree_with_an_independent_model() {
    if !established() {
        return;
    }
    for case in model::cases() {
        let model = Model::build_encoded(case.architecture, case.encoding);
        let expected = model.logits();
        let row = recorded(case.name);
        let observed: Vec<f64> = row["logits"]
            .as_array()
            .expect("recorded logits")
            .iter()
            .map(|value| value.as_f64().expect("logit"))
            .collect();
        assert_eq!(observed.len(), expected.len(), "{}", case.name);
        let peak =
            expected.iter().fold(0.0_f64, |best, value| best.max(value.abs()));
        let bound = TOLERANCE * (1.0 + peak);
        for (index, (left, right)) in observed.iter().zip(&expected).enumerate()
        {
            assert!(
                (left - right).abs() <= bound,
                "{} logit {index} reads {left} against model {right}",
                case.name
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
    assert_eq!(
        evidence["axis_values"].as_u64(),
        u64::try_from(model::ARCHITECTURE_AXIS_VALUES).ok()
    );
    assert_eq!(
        evidence["cases_run"].as_u64(),
        u64::try_from(model::CASE_COUNT).ok()
    );
    assert_eq!(evidence["catalog_models"].as_u64(), Some(240));
    assert_eq!(
        evidence["architectures"].as_u64(),
        u64::try_from(model::ARCHITECTURES.len()).ok()
    );
}
