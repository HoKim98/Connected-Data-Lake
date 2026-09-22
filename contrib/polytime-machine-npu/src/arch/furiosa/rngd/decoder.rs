//! Architecture-general decoder execution on RNGD.
//!
//! One forward pass covers every configuration in [`model::ARCHITECTURES`]:
//! the five attention layouts, the four normalizations, the five residual
//! arrangements, the seven feed-forward branches, the nine rotary schemes,
//! the four masks, the three score treatments, the three score scales, the
//! three logit policies and the three projection-bias placements. Every
//! contraction runs through [`Session::matvec_large`], so the DPE carries the
//! linear algebra, and every elementwise step runs through
//! [`super::compute::Program`], so the floating-point cluster carries the
//! arithmetic. Host code selects shapes, walks names and derives rotary
//! constants from the configuration.
//!
//! A caller supplies weights through [`Weights`]. The synthetic checkpoint
//! implements it for probe runs, and a safetensors reader implements it for
//! published checkpoints, so the same decoder executes both.
use super::{
    compute::{Binary, Program, Value},
    float::Operation,
    model::{
        self, Architecture, AttentionLogits, AttentionScale, AttentionShape,
        FeedForward, HeadNorm, LogitPolicy, Normalization, ResidualForm,
        Rotary,
    },
    runtime::Session,
    tensor::{Constants, Dimensions},
};
use crate::{Error, Result};

/// The weights one decoder run reads, by canonical tensor name.
///
/// Names follow the synthetic checkpoint layout: `embed_tokens`, `lm_head`,
/// `position_embedding`, `final_norm.weight`, and per layer
/// `layers.{n}.{input_norm,post_attention_norm,pre_feedforward_norm,
/// post_feedforward_norm}.{weight,bias}`, `layers.{n}.{q,k,v,o}_proj.{weight,
/// bias}`, `layers.{n}.{q,k}_norm.{weight,bias}`, `layers.{n}.{kv_a,kv_b_key,
/// kv_b_value,k_rope}.weight`, `layers.{n}.{forget,input,value,gate}.weight`,
/// `layers.{n}.sink`, `layers.{n}.router.{weight,bias}`, and the branch
/// prefixes `layers.{n}`, `layers.{n}.shared` and `layers.{n}.expert.{k}`
/// each carrying `{up,gate,down}.{weight,bias}`.
pub trait Weights {
    /// The float values of one named tensor.
    fn tensor(&mut self, name: &str) -> Result<Vec<f32>>;

    /// The float values of one named tensor when the checkpoint carries it.
    fn optional(&mut self, name: &str) -> Result<Option<Vec<f32>>>;

    /// The brain float rows of one named matrix, ready for the DPE.
    fn rows(&mut self, name: &str) -> Result<Vec<u16>>;

    /// The embedding row one token identifier selects.
    fn embedding(&mut self, token: usize, hidden: usize) -> Result<Vec<f32>>;

    /// The learned position row one position selects.
    fn position(&mut self, position: usize, hidden: usize) -> Result<Vec<f32>>;
}

/// One architecture together with the shapes and constants a run uses.
pub struct Plan {
    /// The decoder configuration this run executes.
    pub architecture: &'static Architecture,
    /// The shapes every tensor carries.
    pub dimensions: Dimensions,
    /// The numerical constants the configuration names.
    pub constants: Constants,
}

/// Widen an index into a double.
fn count(value: usize) -> Result<f64> {
    u16::try_from(value)
        .map(f64::from)
        .map_err(|_| Error::Invalid("decoder shape exceeds a rotary index"))
}

/// Narrow one double to the nearest float through its decimal form.
fn narrow(value: f64) -> f32 {
    let text = format!("{value:e}");
    text.parse().unwrap_or(f32::NAN)
}

impl Plan {
    /// Count of key and value heads the layout materializes.
    pub fn key_heads(&self) -> usize {
        match self.architecture.attention {
            AttentionShape::MultiHeadLatent => self.dimensions.heads,
            _ => self.dimensions.kv_heads,
        }
    }

    /// Count of query heads that share one key and value head.
    pub fn group(&self) -> usize {
        self.dimensions.heads / self.key_heads().max(1)
    }

    /// Multiplier on each attention score.
    pub fn score_scale(&self) -> Result<f32> {
        Ok(match self.architecture.attention_scale {
            AttentionScale::InverseSqrtHead => {
                let width = u16::try_from(self.dimensions.head_dim).map_err(
                    |_| Error::Invalid("head width exceeds a score scale"),
                )?;
                1.0 / f32::from(width).sqrt()
            }
            AttentionScale::Explicit => self.constants.attention_multiplier,
            AttentionScale::InverseSqrtQueryScalar => {
                1.0 / self.constants.query_pre_attention_scalar.sqrt()
            }
        })
    }

    /// Positions the query at `position` attends to in `layer`.
    pub fn span(&self, layer: usize, position: usize, positions: usize)
        -> (usize, usize)
    {
        if self.architecture.mask == model::Mask::Bidirectional {
            return (0, positions);
        }
        let end = position + 1;
        let start = if self.architecture.mask.windowed(layer) {
            end.saturating_sub(self.dimensions.window)
        } else {
            0
        };
        (start, end)
    }

    /// Inverse rotary frequencies for one layer, under the scheme the
    /// architecture selects.
    pub fn inverse_frequencies(&self, layer: usize) -> Result<Vec<f64>> {
        let c = self.constants;
        let width = count(self.dimensions.rope_dim)?;
        let pairs = self.dimensions.rope_dim / 2;
        let base = match self.architecture.rotary {
            Rotary::LocalGlobal if self.architecture.mask.windowed(layer) => {
                f64::from(c.local_theta)
            }
            Rotary::DynamicNtk => {
                let sequence = count(self.dimensions.positions)?;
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
        let mut frequencies = Vec::with_capacity(pairs);
        for pair in 0..pairs {
            let exponent = 2.0 * count(pair)? / width;
            frequencies.push(1.0 / base.powf(exponent));
        }
        let factor = f64::from(c.factor);
        match self.architecture.rotary {
            Rotary::Llama3 => {
                let low_length =
                    f64::from(c.original_context / c.low_frequency_factor);
                let high_length =
                    f64::from(c.original_context / c.high_frequency_factor);
                for frequency in &mut frequencies {
                    let length = 2.0 * core::f64::consts::PI / *frequency;
                    if length > low_length {
                        *frequency /= factor;
                    } else if length > high_length {
                        let smooth = (f64::from(c.original_context) / length
                            - f64::from(c.low_frequency_factor))
                            / f64::from(
                                c.high_frequency_factor
                                    - c.low_frequency_factor,
                            );
                        *frequency = (1.0 - smooth) * *frequency / factor
                            + smooth * *frequency;
                    }
                }
            }
            Rotary::YaRN => {
                let correction = |rotations: f64| {
                    width
                        * (f64::from(c.original_context)
                            / (rotations * 2.0 * core::f64::consts::PI))
                            .ln()
                        / (2.0 * base.ln())
                };
                let low = correction(f64::from(c.beta_fast)).floor().max(0.0);
                let high = correction(f64::from(c.beta_slow))
                    .ceil()
                    .min(count(pairs.saturating_sub(1))?)
                    .max(low + 1.0);
                for (index, frequency) in frequencies.iter_mut().enumerate() {
                    let ramp =
                        ((count(index)? - low) / (high - low)).clamp(0.0, 1.0);
                    let extrapolation = 1.0 - ramp;
                    *frequency = *frequency / factor * (1.0 - extrapolation)
                        + *frequency * extrapolation;
                }
            }
            _ => {}
        }
        Ok(frequencies)
    }

    /// Rotary cosines and sines for one layer and position.
    pub fn coefficients(
        &self,
        layer: usize,
        position: usize,
    ) -> Result<(Vec<f32>, Vec<f32>)> {
        let c = self.constants;
        let frequencies = self.inverse_frequencies(layer)?;
        let mut place = count(position)?;
        if self.architecture.rotary == Rotary::Linear {
            place /= f64::from(c.factor);
        }
        let attention = if self.architecture.rotary == Rotary::YaRN {
            0.1 * f64::from(c.factor).ln() + 1.0
        } else {
            1.0
        };
        let mut cosines = Vec::with_capacity(frequencies.len());
        let mut sines = Vec::with_capacity(frequencies.len());
        for frequency in frequencies {
            let angle = place * frequency;
            cosines.push(narrow(angle.cos() * attention));
            sines.push(narrow(angle.sin() * attention));
        }
        Ok((cosines, sines))
    }
}

/// Build one elementwise graph over `inputs` and run it on the accelerator.
fn elementwise<F>(
    session: &mut Session,
    inputs: &[f32],
    build: F,
) -> Result<Vec<f32>>
where
    F: FnOnce(&mut Program, &[Value]) -> Result<Vec<Value>>,
{
    let mut program = Program::new();
    let mut values = Vec::with_capacity(inputs.len());
    for _ in inputs {
        values.push(program.input()?);
    }
    let outputs = build(&mut program, &values)?;
    program.outputs(&outputs)?;
    session.run_program(&program, inputs)
}

/// Sum two vectors on the accelerator.
fn add(session: &mut Session, left: &[f32], right: &[f32]) -> Result<Vec<f32>> {
    if left.len() != right.len() {
        return Err(Error::Invalid("decoder sum shapes disagree"));
    }
    let mut joined = left.to_vec();
    joined.extend_from_slice(right);
    let half = left.len();
    elementwise(session, &joined, |p, v| {
        (0..half)
            .map(|i| p.binary(v[i], v[half + i], Binary::Add))
            .collect()
    })
}

/// Multiply two vectors on the accelerator.
fn multiply(
    session: &mut Session,
    left: &[f32],
    right: &[f32],
) -> Result<Vec<f32>> {
    if left.len() != right.len() {
        return Err(Error::Invalid("decoder product shapes disagree"));
    }
    let mut joined = left.to_vec();
    joined.extend_from_slice(right);
    let half = left.len();
    elementwise(session, &joined, |p, v| {
        (0..half)
            .map(|i| p.binary(v[i], v[half + i], Binary::Multiply))
            .collect()
    })
}

/// Multiply a vector by one constant on the accelerator.
fn scale(
    session: &mut Session,
    values: &[f32],
    factor: f32,
) -> Result<Vec<f32>> {
    elementwise(session, values, |p, v| {
        v.iter()
            .map(|&x| p.unary(x, Operation::Multiply(factor)))
            .collect()
    })
}

/// Root mean square normalization with learned weights on the accelerator.
fn rms_norm(
    session: &mut Session,
    values: &[f32],
    weight: &[f32],
    epsilon: f32,
    unit_offset: bool,
) -> Result<Vec<f32>> {
    if weight.len() != values.len() {
        return Err(Error::Invalid("normalization weight length disagrees"));
    }
    let width = u16::try_from(values.len())
        .map_err(|_| Error::Invalid("normalization width out of range"))?;
    let inverse = 1.0 / f32::from(width);
    let weight = weight.to_vec();
    elementwise(session, values, move |p, v| {
        let mut sum = p.constant(0.0)?;
        for &x in v {
            let square = p.binary(x, x, Binary::Multiply)?;
            sum = p.binary(sum, square, Binary::Add)?;
        }
        let mean = p.unary(sum, Operation::Multiply(inverse))?;
        let shifted = p.unary(mean, Operation::Add(epsilon))?;
        let deviation = p.unary(shifted, Operation::Sqrt)?;
        let mut outputs = Vec::with_capacity(v.len());
        for (index, &x) in v.iter().enumerate() {
            let scaled = p.binary(x, deviation, Binary::Divide)?;
            let learned = p.constant(weight[index])?;
            let product = p.binary(scaled, learned, Binary::Multiply)?;
            outputs.push(if unit_offset {
                p.binary(product, scaled, Binary::Add)?
            } else {
                product
            });
        }
        Ok(outputs)
    })
}

/// Mean and deviation normalization with learned weights on the accelerator.
fn layer_norm(
    session: &mut Session,
    values: &[f32],
    weight: &[f32],
    offset: Option<&[f32]>,
    epsilon: f32,
) -> Result<Vec<f32>> {
    if weight.len() != values.len() {
        return Err(Error::Invalid("normalization weight length disagrees"));
    }
    let width = u16::try_from(values.len())
        .map_err(|_| Error::Invalid("normalization width out of range"))?;
    let inverse = 1.0 / f32::from(width);
    let weight = weight.to_vec();
    let offset = offset.map(<[f32]>::to_vec);
    elementwise(session, values, move |p, v| {
        let mut sum = p.constant(0.0)?;
        for &x in v {
            sum = p.binary(sum, x, Binary::Add)?;
        }
        let mean = p.unary(sum, Operation::Multiply(inverse))?;
        let mut centered = Vec::with_capacity(v.len());
        for &x in v {
            centered.push(p.binary(x, mean, Binary::Subtract)?);
        }
        let mut variance = p.constant(0.0)?;
        for &x in &centered {
            let square = p.binary(x, x, Binary::Multiply)?;
            variance = p.binary(variance, square, Binary::Add)?;
        }
        let scaled = p.unary(variance, Operation::Multiply(inverse))?;
        let shifted = p.unary(scaled, Operation::Add(epsilon))?;
        let deviation = p.unary(shifted, Operation::Sqrt)?;
        let mut outputs = Vec::with_capacity(v.len());
        for (index, &x) in centered.iter().enumerate() {
            let unit = p.binary(x, deviation, Binary::Divide)?;
            let learned = p.constant(weight[index])?;
            let product = p.binary(unit, learned, Binary::Multiply)?;
            outputs.push(match &offset {
                Some(values) => {
                    let term = p.constant(values[index])?;
                    p.binary(product, term, Binary::Add)?
                }
                None => product,
            });
        }
        Ok(outputs)
    })
}

/// Max-subtracted softmax on the accelerator.
fn softmax(session: &mut Session, values: &[f32]) -> Result<Vec<f32>> {
    elementwise(session, values, |p, v| p.softmax(v))
}

/// Hyperbolic tangent bounding on the accelerator.
fn soft_cap(
    session: &mut Session,
    values: &[f32],
    cap: f32,
) -> Result<Vec<f32>> {
    if cap == 0.0 {
        return Err(Error::Invalid("a soft cap divides by its bound"));
    }
    elementwise(session, values, |p, v| {
        v.iter()
            .map(|&x| {
                let scaled = p.unary(x, Operation::Multiply(1.0 / cap))?;
                let bounded = p.unary(scaled, Operation::Tanh)?;
                p.unary(bounded, Operation::Multiply(cap))
            })
            .collect()
    })
}

/// Sigmoid on the accelerator.
fn sigmoid(session: &mut Session, values: &[f32]) -> Result<Vec<f32>> {
    elementwise(session, values, |p, v| {
        v.iter().map(|&x| p.unary(x, Operation::Sigmoid)).collect()
    })
}

/// One row-major BF16 contraction through the DPE.
fn project(
    session: &mut Session,
    weights: &[u16],
    input: &[f32],
    outputs: usize,
) -> Result<Vec<f32>> {
    let encoded = session.to_bf16(input)?;
    session.matvec_large(&encoded, weights, outputs)
}

/// Sigmoid-linear activation on the accelerator.
fn silu(session: &mut Session, values: &[f32]) -> Result<Vec<f32>> {
    elementwise(session, values, |p, v| {
        v.iter().map(|&x| p.silu(x)).collect()
    })
}

/// Gaussian-error activation on the accelerator.
fn gelu(session: &mut Session, values: &[f32]) -> Result<Vec<f32>> {
    elementwise(session, values, |p, v| {
        v.iter().map(|&x| p.gelu(x)).collect()
    })
}

/// Squared rectifier on the accelerator.
fn squared_relu(session: &mut Session, values: &[f32]) -> Result<Vec<f32>> {
    elementwise(session, values, |p, v| {
        v.iter()
            .map(|&x| {
                let zero = p.constant(0.0)?;
                let rectified = p.binary(x, zero, Binary::Maximum)?;
                p.binary(rectified, rectified, Binary::Multiply)
            })
            .collect()
    })
}

/// Divide every value by their sum on the accelerator.
fn renormalize(session: &mut Session, values: &[f32]) -> Result<Vec<f32>> {
    elementwise(session, values, |p, v| {
        let mut sum = p.constant(0.0)?;
        for &x in v {
            sum = p.binary(sum, x, Binary::Add)?;
        }
        v.iter().map(|&x| p.binary(x, sum, Binary::Divide)).collect()
    })
}

/// Rotate the leading `rope_dim` entries of every head on the accelerator.
fn rotate(
    session: &mut Session,
    values: &[f32],
    heads: usize,
    head_dim: usize,
    rope_dim: usize,
    cosines: &[f32],
    sines: &[f32],
) -> Result<Vec<f32>> {
    if values.len() != heads * head_dim
        || rope_dim > head_dim
        || cosines.len() < rope_dim / 2
        || sines.len() < rope_dim / 2
    {
        return Err(Error::Invalid("rotary shapes disagree"));
    }
    let pairs = rope_dim / 2;
    let cosines = cosines.to_vec();
    let sines = sines.to_vec();
    elementwise(session, values, move |p, v| {
        let mut outputs = vec![v[0]; heads * head_dim];
        for head in 0..heads {
            let base = head * head_dim;
            for entry in rope_dim..head_dim {
                outputs[base + entry] = v[base + entry];
            }
            for pair in 0..pairs {
                let low = v[base + pair];
                let high = v[base + pairs + pair];
                let cosine = p.constant(cosines[pair])?;
                let sine = p.constant(sines[pair])?;
                let low_cos = p.binary(low, cosine, Binary::Multiply)?;
                let high_sin = p.binary(high, sine, Binary::Multiply)?;
                let high_cos = p.binary(high, cosine, Binary::Multiply)?;
                let low_sin = p.binary(low, sine, Binary::Multiply)?;
                outputs[base + pair] =
                    p.binary(low_cos, high_sin, Binary::Subtract)?;
                outputs[base + pairs + pair] =
                    p.binary(high_cos, low_sin, Binary::Add)?;
            }
        }
        Ok(outputs)
    })
}

/// Hidden-state normalization the architecture selects, on the accelerator.
fn normalize(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    values: &[f32],
    prefix: &str,
) -> Result<Vec<f32>> {
    let weight = weights.tensor(&format!("{prefix}.weight"))?;
    let offset = weights.optional(&format!("{prefix}.bias"))?;
    let epsilon = plan.constants.epsilon;
    match plan.architecture.normalization {
        Normalization::RmsNorm => {
            rms_norm(session, values, &weight, epsilon, false)
        }
        Normalization::RmsNormUnitOffset => {
            rms_norm(session, values, &weight, epsilon, true)
        }
        Normalization::LayerNorm => {
            layer_norm(session, values, &weight, offset.as_deref(), epsilon)
        }
        Normalization::LayerNormWithoutBias => {
            layer_norm(session, values, &weight, None, epsilon)
        }
    }
}

/// Per-head normalization the architecture selects, on the accelerator.
fn normalize_heads(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    values: &[f32],
    heads: usize,
    prefix: &str,
) -> Result<Vec<f32>> {
    if plan.architecture.head_norm == HeadNorm::Absent {
        return Ok(values.to_vec());
    }
    let weight = weights.tensor(&format!("{prefix}.weight"))?;
    let offset = weights.optional(&format!("{prefix}.bias"))?;
    let width = plan.dimensions.head_dim;
    let epsilon = plan.constants.epsilon;
    if values.len() < heads * width {
        return Err(Error::Invalid("head normalization input is short"));
    }
    let mut output = Vec::with_capacity(values.len());
    for head in 0..heads {
        let slice = &values[head * width..head * width + width];
        let normalized = match plan.architecture.head_norm {
            HeadNorm::Absent => slice.to_vec(),
            HeadNorm::RmsNorm => {
                rms_norm(session, slice, &weight, epsilon, false)?
            }
            HeadNorm::LayerNorm => {
                layer_norm(session, slice, &weight, offset.as_deref(), epsilon)?
            }
        };
        output.extend(normalized);
    }
    Ok(output)
}

/// One feed-forward branch on the accelerator.
fn branch(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    input: &[f32],
    prefix: &str,
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    let kind = plan.architecture.feed_forward;
    let everywhere = plan.architecture.projection_bias.everywhere();
    let rows = weights.rows(&format!("{prefix}.up.weight"))?;
    let mut up = project(session, &rows, input, d.intermediate)?;
    if everywhere {
        let term = weights.tensor(&format!("{prefix}.up.bias"))?;
        up = add(session, &up, &term)?;
    }
    let hidden = match kind {
        FeedForward::Mlp => gelu(session, &up)?,
        FeedForward::MlpSquaredRelu => squared_relu(session, &up)?,
        _ => {
            let rows = weights.rows(&format!("{prefix}.gate.weight"))?;
            let gate = project(session, &rows, input, d.intermediate)?;
            let activated = if kind == FeedForward::GatedGelu {
                gelu(session, &gate)?
            } else {
                silu(session, &gate)?
            };
            multiply(session, &activated, &up)?
        }
    };
    let rows = weights.rows(&format!("{prefix}.down.weight"))?;
    let mut down = project(session, &rows, &hidden, d.hidden)?;
    if everywhere {
        let term = weights.tensor(&format!("{prefix}.down.bias"))?;
        down = add(session, &down, &term)?;
    }
    Ok(down)
}

/// Select the experts a routed branch runs, highest weight first.
pub fn selection(scores: &[f32], top_k: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..scores.len()).collect();
    order.sort_by(|left, right| {
        scores[*right]
            .total_cmp(&scores[*left])
            .then_with(|| left.cmp(right))
    });
    order.truncate(top_k);
    order
}

/// The feed-forward output for one position on the accelerator.
fn feed_forward(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    input: &[f32],
    layer: usize,
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    let kind = plan.architecture.feed_forward;
    let prefix = format!("layers.{layer}");
    if !kind.routed() {
        return branch(session, plan, weights, input, &prefix);
    }
    let rows = weights.rows(&format!("{prefix}.router.weight"))?;
    let logits = project(session, &rows, input, d.experts)?;
    let (routing, scores) = if kind == FeedForward::MixtureSigmoidShared {
        let gated = sigmoid(session, &logits)?;
        let offsets = weights.tensor(&format!("{prefix}.router.bias"))?;
        let scores = add(session, &gated, &offsets)?;
        (gated, scores)
    } else {
        let probabilities = softmax(session, &logits)?;
        let scores = probabilities.clone();
        (probabilities, scores)
    };
    let chosen = selection(&scores, d.top_k);
    let selected: Vec<f32> =
        chosen.iter().map(|index| routing[*index]).collect();
    let normalized = renormalize(session, &selected)?;
    let mut total = vec![0.0; d.hidden];
    for (slot, expert) in chosen.iter().enumerate() {
        let output = branch(
            session,
            plan,
            weights,
            input,
            &format!("{prefix}.expert.{expert}"),
        )?;
        let weighted = scale(session, &output, normalized[slot])?;
        total = add(session, &total, &weighted)?;
    }
    if kind.shared_expert() {
        let shared =
            branch(session, plan, weights, input, &format!("{prefix}.shared"))?;
        total = add(session, &total, &shared)?;
    }
    Ok(total)
}

/// Token mixing for one layer on the accelerator, over every position.
fn mix_tokens(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    inputs: &[Vec<f32>],
    layer: usize,
) -> Result<Vec<Vec<f32>>> {
    let d = plan.dimensions;
    let a = plan.architecture;
    let prefix = format!("layers.{layer}");
    if a.attention == AttentionShape::GatedRecurrent {
        let mut state = vec![0.0; d.hidden];
        let mut outputs = Vec::with_capacity(inputs.len());
        for input in inputs {
            let rows = weights.rows(&format!("{prefix}.forget.weight"))?;
            let forget = project(session, &rows, input, d.hidden)?;
            let forget = sigmoid(session, &forget)?;
            let rows = weights.rows(&format!("{prefix}.input.weight"))?;
            let intake = project(session, &rows, input, d.hidden)?;
            let intake = sigmoid(session, &intake)?;
            let rows = weights.rows(&format!("{prefix}.value.weight"))?;
            let carried = project(session, &rows, input, d.hidden)?;
            let rows = weights.rows(&format!("{prefix}.gate.weight"))?;
            let release = project(session, &rows, input, d.hidden)?;
            let release = sigmoid(session, &release)?;
            let held = multiply(session, &forget, &state)?;
            let fresh = multiply(session, &intake, &carried)?;
            state = add(session, &held, &fresh)?;
            outputs.push(multiply(session, &release, &state)?);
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
        let rows = weights.rows(&format!("{prefix}.q_proj.weight"))?;
        let mut query = project(session, &rows, input, d.query_width())?;
        let (mut key, value) = if a.attention
            == AttentionShape::MultiHeadLatent
        {
            let rows = weights.rows(&format!("{prefix}.kv_a.weight"))?;
            let latent = project(session, &rows, input, d.latent)?;
            let rows = weights.rows(&format!("{prefix}.kv_b_key.weight"))?;
            let nope =
                project(session, &rows, &latent, heads * d.latent_nope())?;
            let rows = weights.rows(&format!("{prefix}.kv_b_value.weight"))?;
            let value = project(session, &rows, &latent, heads * d.head_dim)?;
            let rows = weights.rows(&format!("{prefix}.k_rope.weight"))?;
            let mut shared = project(session, &rows, input, d.rope_dim)?;
            let (cosines, sines) = plan.coefficients(layer, position)?;
            shared = rotate(
                session,
                &shared,
                1,
                d.rope_dim,
                d.rope_dim,
                &cosines,
                &sines,
            )?;
            let mut key = Vec::with_capacity(heads * d.head_dim);
            for head in 0..heads {
                key.extend_from_slice(&shared);
                let start = head * d.latent_nope();
                key.extend_from_slice(&nope[start..start + d.latent_nope()]);
            }
            (key, value)
        } else {
            let rows = weights.rows(&format!("{prefix}.k_proj.weight"))?;
            let mut key = project(session, &rows, input, d.key_width())?;
            let rows = weights.rows(&format!("{prefix}.v_proj.weight"))?;
            let mut value = project(session, &rows, input, d.key_width())?;
            if a.projection_bias.attention() {
                let term = weights.tensor(&format!("{prefix}.k_proj.bias"))?;
                key = add(session, &key, &term)?;
                let term = weights.tensor(&format!("{prefix}.v_proj.bias"))?;
                value = add(session, &value, &term)?;
            }
            key = normalize_heads(
                session,
                plan,
                weights,
                &key,
                kv,
                &format!("{prefix}.k_norm"),
            )?;
            if a.rotary.rotates() {
                let (cosines, sines) = plan.coefficients(layer, position)?;
                key = rotate(
                    session,
                    &key,
                    kv,
                    d.head_dim,
                    d.rope_dim,
                    &cosines,
                    &sines,
                )?;
            }
            (key, value)
        };
        if a.projection_bias.attention()
            && a.attention != AttentionShape::MultiHeadLatent
        {
            let term = weights.tensor(&format!("{prefix}.q_proj.bias"))?;
            query = add(session, &query, &term)?;
        }
        query = normalize_heads(
            session,
            plan,
            weights,
            &query,
            heads,
            &format!("{prefix}.q_norm"),
        )?;
        if a.rotary.rotates() {
            let (cosines, sines) = plan.coefficients(layer, position)?;
            query = rotate(
                session,
                &query,
                heads,
                d.head_dim,
                d.rope_dim,
                &cosines,
                &sines,
            )?;
        }
        key.truncate(kv * d.head_dim);
        queries.push(query);
        keys.push(key);
        values.push(value);
    }
    let scale_factor = plan.score_scale()?;
    let sinks = weights.optional(&format!("{prefix}.sink"))?;
    let o_rows = weights.rows(&format!("{prefix}.o_proj.weight"))?;
    let o_bias = if a.projection_bias.everywhere() {
        Some(weights.tensor(&format!("{prefix}.o_proj.bias"))?)
    } else {
        None
    };
    let mut outputs = Vec::with_capacity(inputs.len());
    for position in 0..inputs.len() {
        let (start, end) = plan.span(layer, position, inputs.len());
        let mut context = Vec::with_capacity(heads * d.head_dim);
        for head in 0..heads {
            let source = head / group;
            let query = &queries[position]
                [head * d.head_dim..head * d.head_dim + d.head_dim];
            let mut matrix = Vec::with_capacity((end - start) * d.head_dim);
            for step in start..end {
                let base = source * d.head_dim;
                matrix.extend_from_slice(&keys[step][base..base + d.head_dim]);
            }
            let query_bits = session.to_bf16(query)?;
            let matrix_bits = session.to_bf16(&matrix)?;
            let raw =
                session.matvec_large(&query_bits, &matrix_bits, end - start)?;
            let mut scores = scale(session, &raw, scale_factor)?;
            if a.attention_logits == AttentionLogits::SoftCap {
                scores = soft_cap(session, &scores, plan.constants.soft_cap)?;
            }
            if a.attention_logits == AttentionLogits::Sink {
                let sinks = sinks.as_ref().ok_or(Error::Invalid(
                    "the sink architecture carries per-head sinks",
                ))?;
                scores.push(sinks[head]);
            }
            let probabilities = softmax(session, &scores)?;
            let used = &probabilities[..end - start];
            let mut transposed = Vec::with_capacity((end - start) * d.head_dim);
            for entry in 0..d.head_dim {
                for step in start..end {
                    transposed.push(values[step][source * d.head_dim + entry]);
                }
            }
            let probability_bits = session.to_bf16(used)?;
            let transposed_bits = session.to_bf16(&transposed)?;
            let mixed = session.matvec_large(
                &probability_bits,
                &transposed_bits,
                d.head_dim,
            )?;
            context.extend(mixed);
        }
        let mut projected = project(session, &o_rows, &context, d.hidden)?;
        if let Some(term) = &o_bias {
            projected = add(session, &projected, term)?;
        }
        outputs.push(projected);
    }
    Ok(outputs)
}

/// Decode `prompt` on the accelerator and return the logits for its final
/// position. Every contraction and every elementwise step executes on RNGD.
pub fn logits(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    prompt: &[usize],
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    let a = plan.architecture;
    let c = plan.constants;
    if prompt.is_empty() {
        return Err(Error::Invalid("a decoder run carries a nonempty prompt"));
    }
    let mut states = Vec::with_capacity(prompt.len());
    for (position, token) in prompt.iter().enumerate() {
        let mut state = weights.embedding(*token, d.hidden)?;
        if state.len() != d.hidden {
            return Err(Error::Invalid("embedding row width disagrees"));
        }
        if a.residual == ResidualForm::PreNormScaled {
            state = scale(session, &state, c.embedding_multiplier)?;
        }
        if a.rotary == Rotary::LearnedAbsolute {
            let row = weights.position(position, d.hidden)?;
            state = add(session, &state, &row)?;
        }
        states.push(state);
    }
    for layer in 0..d.layers {
        let mut inputs = Vec::with_capacity(states.len());
        for state in &states {
            inputs.push(match a.residual {
                ResidualForm::PostNorm => state.clone(),
                _ => normalize(
                    session,
                    plan,
                    weights,
                    state,
                    &format!("layers.{layer}.input_norm"),
                )?,
            });
        }
        let mixed = mix_tokens(session, plan, weights, &inputs, layer)?;
        for position in 0..states.len() {
            let attention = match a.residual {
                ResidualForm::PreNorm | ResidualForm::ParallelBlock => {
                    mixed[position].clone()
                }
                ResidualForm::PreNormScaled => {
                    scale(session, &mixed[position], c.residual_multiplier)?
                }
                ResidualForm::SandwichNorm | ResidualForm::PostNorm => {
                    normalize(
                        session,
                        plan,
                        weights,
                        &mixed[position],
                        &format!("layers.{layer}.post_attention_norm"),
                    )?
                }
            };
            let carried = match a.residual {
                ResidualForm::ParallelBlock => states[position].clone(),
                _ => add(session, &states[position], &attention)?,
            };
            let source = match a.residual {
                ResidualForm::ParallelBlock => inputs[position].clone(),
                ResidualForm::PostNorm => carried.clone(),
                _ => normalize(
                    session,
                    plan,
                    weights,
                    &carried,
                    &format!("layers.{layer}.pre_feedforward_norm"),
                )?,
            };
            let produced =
                feed_forward(session, plan, weights, &source, layer)?;
            let contribution = match a.residual {
                ResidualForm::PreNorm | ResidualForm::ParallelBlock => produced,
                ResidualForm::PreNormScaled => {
                    scale(session, &produced, c.residual_multiplier)?
                }
                ResidualForm::SandwichNorm | ResidualForm::PostNorm => {
                    normalize(
                        session,
                        plan,
                        weights,
                        &produced,
                        &format!("layers.{layer}.post_feedforward_norm"),
                    )?
                }
            };
            states[position] = match a.residual {
                ResidualForm::ParallelBlock => {
                    let joined = add(session, &states[position], &attention)?;
                    add(session, &joined, &contribution)?
                }
                _ => add(session, &carried, &contribution)?,
            };
        }
    }
    let last = states
        .last()
        .ok_or(Error::Invalid("the prompt carries a final position"))?;
    let normalized = normalize(session, plan, weights, last, "final_norm")?;
    let head = weights.rows("lm_head")?;
    let mut values = project(session, &head, &normalized, d.vocab)?;
    values = match a.logit_policy {
        LogitPolicy::Plain => values,
        LogitPolicy::Scaled => scale(session, &values, c.logit_scale)?,
        LogitPolicy::TanhSoftCap => soft_cap(session, &values, c.soft_cap)?,
    };
    Ok(values)
}

/// Every canonical tensor name one plan reads, in the order the forward pass
/// reaches them. A weight source can materialize exactly this list.
pub fn tensor_names(plan: &Plan) -> Vec<String> {
    let d = plan.dimensions;
    let a = plan.architecture;
    let mut names = vec![String::from("embed_tokens"), String::from("lm_head")];
    if a.rotary == Rotary::LearnedAbsolute {
        names.push(String::from("position_embedding"));
    }
    names.push(String::from("final_norm.weight"));
    for layer in 0..d.layers {
        let prefix = format!("layers.{layer}");
        for part in [
            "input_norm",
            "post_attention_norm",
            "pre_feedforward_norm",
            "post_feedforward_norm",
        ] {
            names.push(format!("{prefix}.{part}.weight"));
        }
        match a.attention {
            AttentionShape::GatedRecurrent => {
                for gate in ["forget", "input", "value", "gate"] {
                    names.push(format!("{prefix}.{gate}.weight"));
                }
            }
            AttentionShape::MultiHeadLatent => {
                for part in
                    ["q_proj", "kv_a", "kv_b_key", "kv_b_value", "k_rope"]
                {
                    names.push(format!("{prefix}.{part}.weight"));
                }
                names.push(format!("{prefix}.o_proj.weight"));
            }
            _ => {
                for part in ["q_proj", "k_proj", "v_proj", "o_proj"] {
                    names.push(format!("{prefix}.{part}.weight"));
                }
            }
        }
        if a.attention_logits == AttentionLogits::Sink {
            names.push(format!("{prefix}.sink"));
        }
        if a.feed_forward.routed() {
            names.push(format!("{prefix}.router.weight"));
            for expert in 0..d.experts {
                for part in ["up", "gate", "down"] {
                    names.push(format!("{prefix}.expert.{expert}.{part}.weight"));
                }
            }
            if a.feed_forward.shared_expert() {
                for part in ["up", "gate", "down"] {
                    names.push(format!("{prefix}.shared.{part}.weight"));
                }
            }
        } else {
            for part in ["up", "gate", "down"] {
                names.push(format!("{prefix}.{part}.weight"));
            }
        }
    }
    names
}

/// An incremental decode that keeps every key, value and recurrent state on
/// the host between steps, so each new token contracts against the cache
/// instead of recomputing the prefix. One step performs the same arithmetic
/// the whole-prompt path performs for its final position.
pub struct Decode {
    keys: Vec<Vec<Vec<f32>>>,
    values: Vec<Vec<Vec<f32>>>,
    recurrent: Vec<Vec<f32>>,
    position: usize,
}

impl Decode {
    /// An empty cache for `layers` layers.
    pub fn new(layers: usize) -> Self {
        Self {
            keys: vec![Vec::new(); layers],
            values: vec![Vec::new(); layers],
            recurrent: vec![Vec::new(); layers],
            position: 0,
        }
    }

    /// The count of tokens this decode has consumed.
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Consume one token and return the logits it produces. Every projection,
    /// normalization, activation and contraction executes on the accelerator.
    pub fn step(
        &mut self,
        session: &mut Session,
        plan: &Plan,
        weights: &mut dyn Weights,
        token: usize,
    ) -> Result<Vec<f32>> {
        let d = plan.dimensions;
        let a = plan.architecture;
        let c = plan.constants;
        if self.keys.len() != d.layers {
            return Err(Error::Invalid("the decode cache layer count differs"));
        }
        let position = self.position;
        let mut state = weights.embedding(token, d.hidden)?;
        if state.len() != d.hidden {
            return Err(Error::Invalid("embedding row width disagrees"));
        }
        if a.residual == ResidualForm::PreNormScaled {
            state = scale(session, &state, c.embedding_multiplier)?;
        }
        if a.rotary == Rotary::LearnedAbsolute {
            let row = weights.position(position, d.hidden)?;
            state = add(session, &state, &row)?;
        }
        for layer in 0..d.layers {
            let input = match a.residual {
                ResidualForm::PostNorm => state.clone(),
                _ => normalize(
                    session,
                    plan,
                    weights,
                    &state,
                    &format!("layers.{layer}.input_norm"),
                )?,
            };
            let mixed =
                self.mix_step(session, plan, weights, &input, layer, position)?;
            let attention = match a.residual {
                ResidualForm::PreNorm | ResidualForm::ParallelBlock => mixed,
                ResidualForm::PreNormScaled => {
                    scale(session, &mixed, c.residual_multiplier)?
                }
                ResidualForm::SandwichNorm | ResidualForm::PostNorm => {
                    normalize(
                        session,
                        plan,
                        weights,
                        &mixed,
                        &format!("layers.{layer}.post_attention_norm"),
                    )?
                }
            };
            let carried = match a.residual {
                ResidualForm::ParallelBlock => state.clone(),
                _ => add(session, &state, &attention)?,
            };
            let source = match a.residual {
                ResidualForm::ParallelBlock => input.clone(),
                ResidualForm::PostNorm => carried.clone(),
                _ => normalize(
                    session,
                    plan,
                    weights,
                    &carried,
                    &format!("layers.{layer}.pre_feedforward_norm"),
                )?,
            };
            let produced =
                feed_forward(session, plan, weights, &source, layer)?;
            let contribution = match a.residual {
                ResidualForm::PreNorm | ResidualForm::ParallelBlock => produced,
                ResidualForm::PreNormScaled => {
                    scale(session, &produced, c.residual_multiplier)?
                }
                ResidualForm::SandwichNorm | ResidualForm::PostNorm => {
                    normalize(
                        session,
                        plan,
                        weights,
                        &produced,
                        &format!("layers.{layer}.post_feedforward_norm"),
                    )?
                }
            };
            state = match a.residual {
                ResidualForm::ParallelBlock => {
                    let joined = add(session, &state, &attention)?;
                    add(session, &joined, &contribution)?
                }
                _ => add(session, &carried, &contribution)?,
            };
        }
        self.position += 1;
        let normalized = normalize(session, plan, weights, &state, "final_norm")?;
        let head = weights.rows("lm_head")?;
        let mut values = project(session, &head, &normalized, d.vocab)?;
        values = match a.logit_policy {
            LogitPolicy::Plain => values,
            LogitPolicy::Scaled => scale(session, &values, c.logit_scale)?,
            LogitPolicy::TanhSoftCap => soft_cap(session, &values, c.soft_cap)?,
        };
        Ok(values)
    }

    /// Token mixing for one position against the cached prefix.
    fn mix_step(
        &mut self,
        session: &mut Session,
        plan: &Plan,
        weights: &mut dyn Weights,
        input: &[f32],
        layer: usize,
        position: usize,
    ) -> Result<Vec<f32>> {
        let d = plan.dimensions;
        let a = plan.architecture;
        let prefix = format!("layers.{layer}");
        if a.attention == AttentionShape::GatedRecurrent {
            if self.recurrent[layer].is_empty() {
                self.recurrent[layer] = vec![0.0; d.hidden];
            }
            let rows = weights.rows(&format!("{prefix}.forget.weight"))?;
            let forget = project(session, &rows, input, d.hidden)?;
            let forget = sigmoid(session, &forget)?;
            let rows = weights.rows(&format!("{prefix}.input.weight"))?;
            let intake = project(session, &rows, input, d.hidden)?;
            let intake = sigmoid(session, &intake)?;
            let rows = weights.rows(&format!("{prefix}.value.weight"))?;
            let carried = project(session, &rows, input, d.hidden)?;
            let rows = weights.rows(&format!("{prefix}.gate.weight"))?;
            let release = project(session, &rows, input, d.hidden)?;
            let release = sigmoid(session, &release)?;
            let held = multiply(session, &forget, &self.recurrent[layer])?;
            let fresh = multiply(session, &intake, &carried)?;
            self.recurrent[layer] = add(session, &held, &fresh)?;
            return multiply(session, &release, &self.recurrent[layer]);
        }
        let heads = d.heads;
        let kv = plan.key_heads();
        let group = plan.group();
        let rows = weights.rows(&format!("{prefix}.q_proj.weight"))?;
        let mut query = project(session, &rows, input, d.query_width())?;
        let (mut key, value) = if a.attention == AttentionShape::MultiHeadLatent
        {
            let rows = weights.rows(&format!("{prefix}.kv_a.weight"))?;
            let latent = project(session, &rows, input, d.latent)?;
            let rows = weights.rows(&format!("{prefix}.kv_b_key.weight"))?;
            let nope = project(session, &rows, &latent, heads * d.latent_nope())?;
            let rows = weights.rows(&format!("{prefix}.kv_b_value.weight"))?;
            let value = project(session, &rows, &latent, heads * d.head_dim)?;
            let rows = weights.rows(&format!("{prefix}.k_rope.weight"))?;
            let mut shared = project(session, &rows, input, d.rope_dim)?;
            let (cosines, sines) = plan.coefficients(layer, position)?;
            shared = rotate(
                session,
                &shared,
                1,
                d.rope_dim,
                d.rope_dim,
                &cosines,
                &sines,
            )?;
            let mut key = Vec::with_capacity(heads * d.head_dim);
            for head in 0..heads {
                key.extend_from_slice(&shared);
                let start = head * d.latent_nope();
                key.extend_from_slice(&nope[start..start + d.latent_nope()]);
            }
            (key, value)
        } else {
            let rows = weights.rows(&format!("{prefix}.k_proj.weight"))?;
            let mut key = project(session, &rows, input, d.key_width())?;
            let rows = weights.rows(&format!("{prefix}.v_proj.weight"))?;
            let mut value = project(session, &rows, input, d.key_width())?;
            if a.projection_bias.attention() {
                let term = weights.tensor(&format!("{prefix}.k_proj.bias"))?;
                key = add(session, &key, &term)?;
                let term = weights.tensor(&format!("{prefix}.v_proj.bias"))?;
                value = add(session, &value, &term)?;
            }
            key = normalize_heads(
                session,
                plan,
                weights,
                &key,
                kv,
                &format!("{prefix}.k_norm"),
            )?;
            if a.rotary.rotates() {
                let (cosines, sines) = plan.coefficients(layer, position)?;
                key = rotate(
                    session,
                    &key,
                    kv,
                    d.head_dim,
                    d.rope_dim,
                    &cosines,
                    &sines,
                )?;
            }
            (key, value)
        };
        if a.projection_bias.attention()
            && a.attention != AttentionShape::MultiHeadLatent
        {
            let term = weights.tensor(&format!("{prefix}.q_proj.bias"))?;
            query = add(session, &query, &term)?;
        }
        query = normalize_heads(
            session,
            plan,
            weights,
            &query,
            heads,
            &format!("{prefix}.q_norm"),
        )?;
        if a.rotary.rotates() {
            let (cosines, sines) = plan.coefficients(layer, position)?;
            query = rotate(
                session,
                &query,
                heads,
                d.head_dim,
                d.rope_dim,
                &cosines,
                &sines,
            )?;
        }
        key.truncate(kv * d.head_dim);
        self.keys[layer].push(key);
        self.values[layer].push(value);
        let cached = self.keys[layer].len();
        let (start, end) = plan.span(layer, position, cached);
        let end = end.min(cached);
        if start >= end {
            return Err(Error::Invalid("the attention span carries no key"));
        }
        let scale_factor = plan.score_scale()?;
        let sinks = weights.optional(&format!("{prefix}.sink"))?;
        let mut context = Vec::with_capacity(heads * d.head_dim);
        for head in 0..heads {
            let source = head / group;
            let slice =
                &query[head * d.head_dim..head * d.head_dim + d.head_dim];
            let mut matrix = Vec::with_capacity((end - start) * d.head_dim);
            for step in start..end {
                let base = source * d.head_dim;
                matrix.extend_from_slice(
                    &self.keys[layer][step][base..base + d.head_dim],
                );
            }
            let query_bits = session.to_bf16(slice)?;
            let matrix_bits = session.to_bf16(&matrix)?;
            let raw =
                session.matvec_large(&query_bits, &matrix_bits, end - start)?;
            let mut scores = scale(session, &raw, scale_factor)?;
            if a.attention_logits == AttentionLogits::SoftCap {
                scores = soft_cap(session, &scores, plan.constants.soft_cap)?;
            }
            if a.attention_logits == AttentionLogits::Sink {
                let sinks = sinks.as_ref().ok_or(Error::Invalid(
                    "the sink architecture carries per-head sinks",
                ))?;
                scores.push(sinks[head]);
            }
            let probabilities = softmax(session, &scores)?;
            let used = &probabilities[..end - start];
            let mut transposed = Vec::with_capacity((end - start) * d.head_dim);
            for entry in 0..d.head_dim {
                for step in start..end {
                    transposed.push(
                        self.values[layer][step][source * d.head_dim + entry],
                    );
                }
            }
            let probability_bits = session.to_bf16(used)?;
            let transposed_bits = session.to_bf16(&transposed)?;
            let mixed = session.matvec_large(
                &probability_bits,
                &transposed_bits,
                d.head_dim,
            )?;
            context.extend(mixed);
        }
        let rows = weights.rows(&format!("{prefix}.o_proj.weight"))?;
        let mut projected = project(session, &rows, &context, d.hidden)?;
        if a.projection_bias.everywhere() {
            let term = weights.tensor(&format!("{prefix}.o_proj.bias"))?;
            projected = add(session, &projected, &term)?;
        }
        Ok(projected)
    }
}
