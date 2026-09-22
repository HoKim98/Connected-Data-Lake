//! Architecture-general decoder execution on RNGD.
//!
//! One forward pass covers every configuration in [`model::ARCHITECTURES`]:
//! the five attention layouts, the six head normalizations, the five hidden
//! normalizations, the eight residual arrangements, the eight feed-forward
//! branches, the thirteen rotary schemes, the five masks, the three score
//! treatments, the four score scales, the three logit policies, the three
//! projection-bias placements, the two embedding joins and the two
//! vocabulary heads. A plan carries one answer per layer for the
//! window, the rotation, the routing, the branch width and the layer whose
//! keys a layer reads, so one stack mixes windowed and full layers, dense and
//! routed branches, and layers that share another layer's cache. Every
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
        EmbeddingJoin, FeedForward, HeadNorm, LogitPolicy, Mixer,
        Normalization, ResidualForm, Rotary, VocabularyHead,
    },
    runtime::Session,
    tensor::{Constants, Dimensions, LongRope},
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
/// each carrying `{up,gate,down}.{weight,bias}`. A compressed query reads
/// `layers.{n}.{q_a,q_a_norm,q_b}.weight`, a vocabulary bias reads
/// `lm_head.bias`, an encoder reads `token_type_embedding`,
/// `embedding_norm.{weight,bias}` and `head_transform.{weight,bias}`, and an
/// alternating update reads `per_layer_embedding`,
/// `per_layer_projection_in.weight`, `per_layer_projection_norm.weight`,
/// `altup_projection.{i}.weight`, `altup_unembed.{i}.weight` and per layer
/// `layers.{n}.altup.{router,router_norm,prediction,correction}.weight`,
/// `layers.{n}.altup.output_scale`, `layers.{n}.laurel.{down,up,norm}.weight`
/// and `layers.{n}.{per_layer_gate,per_layer_out,per_layer_norm}.weight`.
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

    /// The learned token-type row one segment identifier selects, which the
    /// encoder embedding sum reads beside the token and position rows.
    fn segment(&mut self, segment: usize, hidden: usize) -> Result<Vec<f32>>;

    /// The image encoder states a cross-attention block reads its keys and
    /// values from. A text prompt carries none, and the block then answers
    /// its own input.
    fn image_states(&mut self) -> Result<Option<Vec<f32>>> {
        Ok(None)
    }

    /// The per-layer input row one token identifier selects, `width` values
    /// wide, which the alternating-update architectures read beside the
    /// token embedding.
    fn per_layer_embedding(
        &mut self,
        token: usize,
        width: usize,
    ) -> Result<Vec<f32>> {
        let _ = (token, width);
        Err(Error::Invalid(
            "the weight source carries no per-layer input table",
        ))
    }
}

/// One architecture together with the shapes and constants a run uses.
pub struct Plan {
    /// The decoder configuration this run executes.
    pub architecture: &'static Architecture,
    /// The shapes every tensor carries.
    pub dimensions: Dimensions,
    /// The numerical constants the configuration names.
    pub constants: Constants,
    /// One flag per layer, true where attention keeps to the sliding window.
    pub window_layers: Vec<bool>,
    /// One flag per layer, true where queries and keys rotate.
    pub rotary_layers: Vec<bool>,
    /// One flag per layer, true where the branch routes tokens to experts.
    pub routed_layers: Vec<bool>,
    /// One feed-forward branch width per layer.
    pub layer_widths: Vec<usize>,
    /// The layer whose cached keys and values each layer reads, for a layer
    /// that projects none of its own.
    pub key_sources: Vec<Option<usize>>,
    /// Per-pair rotary factor vectors a long rotary scheme reads.
    pub long_rope: Option<LongRope>,
    /// One token mixer per layer, which a published block type list names.
    /// A block that carries a branch alone names none.
    pub mixer_layers: Vec<Option<Mixer>>,
    /// One flag per layer, true where the block carries a feed-forward
    /// branch beside its mixer.
    pub branch_layers: Vec<bool>,
    /// One feed-forward branch kind per layer, so one stack carries a dense
    /// branch on some blocks and a routed branch on others.
    pub branch_kinds: Vec<FeedForward>,
    /// The temperature multiplier and floor a configuration tunes its
    /// unrotated attention scores by.
    pub temperature: Option<(f32, f32)>,
    /// True when the query projection carries a per-head output gate beside
    /// the query, which multiplies the attention context before the output
    /// projection.
    pub gated_attention: bool,
}

/// Stabilizer the published gated delta unit normalization carries.
const UNIT_NORM_EPSILON: f32 = 1e-6;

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
    /// A plan whose per-layer answers follow the architecture axes alone.
    /// Every layer windows, rotates, routes and widens the way the axes say,
    /// and no layer shares another layer's keys.
    pub fn uniform(
        architecture: &'static Architecture,
        dimensions: Dimensions,
        constants: Constants,
    ) -> Self {
        let layers = dimensions.layers;
        Self {
            architecture,
            dimensions,
            constants,
            window_layers: (0..layers)
                .map(|layer| architecture.mask.windowed(layer))
                .collect(),
            rotary_layers: vec![architecture.rotary.rotates(); layers],
            routed_layers: vec![architecture.feed_forward.routed(); layers],
            layer_widths: vec![dimensions.intermediate; layers],
            key_sources: vec![None; layers],
            long_rope: None,
            // The published hybrid stacks lead with the mixer the family
            // names and attend on every later block.
            mixer_layers: (0..layers)
                .map(|layer| {
                    Some(if layer == 0 {
                        architecture.mixer
                    } else {
                        Mixer::Attention
                    })
                })
                .collect(),
            branch_layers: vec![true; layers],
            branch_kinds: vec![architecture.feed_forward; layers],
            temperature: None,
            gated_attention: false,
        }
    }

    /// The token mixer `layer` runs, or none for a block that carries a
    /// feed-forward branch alone.
    pub fn mixes(&self, layer: usize) -> Option<Mixer> {
        self.mixer_layers
            .get(layer)
            .copied()
            .unwrap_or(Some(Mixer::Attention))
    }

    /// True when `layer` carries a feed-forward branch beside its mixer.
    pub fn branches(&self, layer: usize) -> bool {
        self.branch_layers.get(layer).copied().unwrap_or(true)
    }

    /// The feed-forward branch kind `layer` reads.
    pub fn branch_kind(&self, layer: usize) -> FeedForward {
        self.branch_kinds
            .get(layer)
            .copied()
            .unwrap_or(self.architecture.feed_forward)
    }

    /// The multiplier the query of `layer` carries at `position`. A layer
    /// that rotates reads its positions through the rotation and carries a
    /// unit multiplier; a layer that reaches the score product unrotated
    /// reads the published temperature tuning.
    pub fn query_temperature(&self, layer: usize, position: usize) -> f32 {
        let Some((scale, floor)) = self.temperature else {
            return 1.0;
        };
        if self.rotates(layer) || floor <= 0.0 {
            return 1.0;
        }
        let place =
            f32::from(u16::try_from(position).unwrap_or(u16::MAX)) + 1.0;
        (place / floor).floor().ln_1p() * scale + 1.0
    }

    /// True when `layer` keeps attention to the sliding window.
    pub fn windowed(&self, layer: usize) -> bool {
        self.window_layers
            .get(layer)
            .copied()
            .unwrap_or_else(|| self.architecture.mask.windowed(layer))
    }

    /// True when `layer` rotates its queries and keys.
    pub fn rotates(&self, layer: usize) -> bool {
        if !self.architecture.rotary.rotates() {
            return false;
        }
        if self.architecture.rotary.local_rotary_only() {
            return self.windowed(layer);
        }
        self.rotary_layers.get(layer).copied().unwrap_or(true)
    }

    /// True when `layer` routes its tokens through experts.
    pub fn routes(&self, layer: usize) -> bool {
        self.branch_kind(layer).routed()
            && self.routed_layers.get(layer).copied().unwrap_or(true)
    }

    /// Width of the feed-forward branch `layer` reads.
    pub fn branch_width(&self, layer: usize) -> usize {
        self.layer_widths
            .get(layer)
            .copied()
            .unwrap_or(self.dimensions.intermediate)
    }

    /// The layer whose cached keys and values `layer` reads, for a layer that
    /// projects none of its own.
    pub fn key_source(&self, layer: usize) -> Option<usize> {
        self.key_sources.get(layer).copied().flatten()
    }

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

    /// Multiplier on each attention score. A compressed latent under a ramped
    /// rotary band carries the squared yarn magnitude scale beside the
    /// reciprocal square root of the score width.
    pub fn score_scale(&self) -> Result<f32> {
        let base = match self.architecture.attention_scale {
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
            AttentionScale::Unit => 1.0,
        };
        if self.architecture.attention == AttentionShape::MultiHeadLatent
            && self.architecture.rotary.ramped()
        {
            let mscale = self.constants.yarn_mscale;
            if mscale <= 0.0 {
                return Err(Error::Invalid(
                    "a ramped latent score scale carries a positive magnitude scale",
                ));
            }
            return Ok(base * mscale * mscale);
        }
        Ok(base)
    }

    /// Positions the query at `position` attends to in `layer`.
    pub fn span(&self, layer: usize, position: usize, positions: usize)
        -> (usize, usize)
    {
        if self.architecture.mask == model::Mask::Bidirectional {
            return (0, positions);
        }
        let end = position + 1;
        if self.architecture.mask == model::Mask::Chunked {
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

    /// Inverse rotary frequencies for one layer, under the scheme the
    /// architecture selects.
    pub fn inverse_frequencies(&self, layer: usize) -> Result<Vec<f64>> {
        let c = self.constants;
        let width = count(self.dimensions.rope_dim)?;
        let pairs = self.dimensions.rope_dim / 2;
        let base = match self.architecture.rotary {
            Rotary::LocalGlobal | Rotary::InterleavedLocalOnly
                if self.windowed(layer) =>
            {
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
        if self.architecture.rotary == Rotary::LongRope {
            let scheme = self.long_rope.as_ref().ok_or(Error::Invalid(
                "a long rotary scheme carries its factor vectors",
            ))?;
            let inside =
                count(self.dimensions.positions)? <= f64::from(c.original_context);
            let factors =
                if inside { &scheme.short } else { &scheme.long };
            if factors.len() != frequencies.len() {
                return Err(Error::Invalid(
                    "the long rotary factor vector is short",
                ));
            }
            for (frequency, factor) in frequencies.iter_mut().zip(factors) {
                if *factor == 0.0 {
                    return Err(Error::Invalid(
                        "a long rotary factor divides by zero",
                    ));
                }
                *frequency /= f64::from(*factor);
            }
            return Ok(frequencies);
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
            Rotary::YaRN | Rotary::YaRNInterleaved => {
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
        let attention = match self.architecture.rotary {
            Rotary::YaRN | Rotary::YaRNInterleaved => {
                0.1 * f64::from(c.factor).ln() + 1.0
            }
            Rotary::LongRope => match &self.long_rope {
                Some(scheme) => f64::from(scheme.attention_factor),
                None => 1.0,
            },
            _ => 1.0,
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

/// Subtract the right vector from the left on the accelerator.
fn subtract(
    session: &mut Session,
    left: &[f32],
    right: &[f32],
) -> Result<Vec<f32>> {
    if left.len() != right.len() {
        return Err(Error::Invalid("decoder difference shapes disagree"));
    }
    let mut joined = left.to_vec();
    joined.extend_from_slice(right);
    let half = left.len();
    elementwise(session, &joined, |p, v| {
        (0..half)
            .map(|i| p.binary(v[i], v[half + i], Binary::Subtract))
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
    unit_offset: bool,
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
            let scaled = p.binary(unit, learned, Binary::Multiply)?;
            let product = if unit_offset {
                p.binary(scaled, unit, Binary::Add)?
            } else {
                scaled
            };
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

/// Bound every value into `[-limit, limit]` on the accelerator.
fn clamp(
    session: &mut Session,
    values: &[f32],
    low: f32,
    high: f32,
) -> Result<Vec<f32>> {
    elementwise(session, values, move |p, v| {
        v.iter()
            .map(|&x| {
                let bounded = p.unary(x, Operation::Minimum(high))?;
                p.unary(bounded, Operation::Maximum(low))
            })
            .collect()
    })
}

/// Divide each head by the square root of its own sum of squares plus a
/// stabilizer, on the accelerator.
fn l2_norm(
    session: &mut Session,
    values: &[f32],
    heads: usize,
    width: usize,
    epsilon: f32,
) -> Result<Vec<f32>> {
    if values.len() != heads * width || width == 0 {
        return Err(Error::Invalid("a unit normalization width disagrees"));
    }
    elementwise(session, values, move |p, v| {
        let mut outputs = Vec::with_capacity(v.len());
        for head in 0..heads {
            let slice = &v[head * width..head * width + width];
            let mut sum = p.constant(0.0)?;
            for &x in slice {
                let square = p.binary(x, x, Binary::Multiply)?;
                sum = p.binary(sum, square, Binary::Add)?;
            }
            let shifted = p.unary(sum, Operation::Add(epsilon))?;
            let length = p.unary(shifted, Operation::Sqrt)?;
            for &x in slice {
                outputs.push(p.binary(x, length, Binary::Divide)?);
            }
        }
        Ok(outputs)
    })
}

/// Gate each group by the sigmoid-linear unit of its own gate, divide by the
/// root mean square of that product and scale by a learned weight, on the
/// accelerator.
fn gated_rms_norm(
    session: &mut Session,
    values: &[f32],
    gate: &[f32],
    weight: &[f32],
    groups: usize,
    epsilon: f32,
) -> Result<Vec<f32>> {
    if values.len() != gate.len() || groups == 0 || values.len() % groups != 0
    {
        return Err(Error::Invalid("a gated normalization shape disagrees"));
    }
    let width = values.len() / groups;
    if weight.len() != width {
        return Err(Error::Invalid("a gated normalization weight disagrees"));
    }
    let scale = 1.0 / width_of(width)?;
    let weight = weight.to_vec();
    let mut joined = values.to_vec();
    joined.extend_from_slice(gate);
    let half = values.len();
    elementwise(session, &joined, move |p, v| {
        let mut outputs = Vec::with_capacity(half);
        for group in 0..groups {
            let base = group * width;
            let mut gated = Vec::with_capacity(width);
            for entry in 0..width {
                let activated = p.silu(v[half + base + entry])?;
                gated.push(p.binary(
                    v[base + entry],
                    activated,
                    Binary::Multiply,
                )?);
            }
            let mut sum = p.constant(0.0)?;
            for &x in &gated {
                let square = p.binary(x, x, Binary::Multiply)?;
                sum = p.binary(sum, square, Binary::Add)?;
            }
            let mean = p.unary(sum, Operation::Multiply(scale))?;
            let shifted = p.unary(mean, Operation::Add(epsilon))?;
            let deviation = p.unary(shifted, Operation::Sqrt)?;
            for (entry, x) in gated.into_iter().enumerate() {
                let unit = p.binary(x, deviation, Binary::Divide)?;
                let learned = p.constant(weight[entry])?;
                outputs.push(p.binary(unit, learned, Binary::Multiply)?);
            }
        }
        Ok(outputs)
    })
}

/// One causal depthwise convolution over the last `kernel` positions of a
/// ring buffer, on the accelerator. `history` holds the most recent vectors
/// oldest first, each `channels` wide, and a run shorter than the kernel
/// reads zero for the positions before it.
fn depthwise_conv(
    session: &mut Session,
    history: &[Vec<f32>],
    weight: &[f32],
    channels: usize,
    kernel: usize,
) -> Result<Vec<f32>> {
    if channels == 0 || kernel == 0 || weight.len() != channels * kernel {
        return Err(Error::Invalid("a depthwise kernel shape disagrees"));
    }
    let mut window = Vec::with_capacity(channels * kernel);
    for slot in 0..kernel {
        let depth = kernel - slot;
        match history.len().checked_sub(depth) {
            Some(index) => {
                let row = history.get(index).ok_or(Error::Invalid(
                    "a convolution window leaves its ring buffer",
                ))?;
                if row.len() != channels {
                    return Err(Error::Invalid(
                        "a convolution row width disagrees",
                    ));
                }
                window.extend_from_slice(row);
            }
            None => window.extend(std::iter::repeat_n(0.0, channels)),
        }
    }
    let weight = weight.to_vec();
    elementwise(session, &window, move |p, v| {
        let mut outputs = Vec::with_capacity(channels);
        for channel in 0..channels {
            let mut sum = p.constant(0.0)?;
            for slot in 0..kernel {
                let factor = p.constant(weight[channel * kernel + slot])?;
                let term = p.binary(
                    v[slot * channels + channel],
                    factor,
                    Binary::Multiply,
                )?;
                sum = p.binary(sum, term, Binary::Add)?;
            }
            outputs.push(sum);
        }
        Ok(outputs)
    })
}

/// Sigmoid on the accelerator.
fn sigmoid(session: &mut Session, values: &[f32]) -> Result<Vec<f32>> {
    elementwise(session, values, |p, v| {
        v.iter().map(|&x| p.unary(x, Operation::Sigmoid)).collect()
    })
}

/// The query projection for one layer, which reads a compressed query latent
/// when the configuration names one and the hidden state directly otherwise.
fn project_query(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    input: &[f32],
    prefix: &str,
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    if d.query_latent == 0 {
        let rows = weights.rows(&format!("{prefix}.q_proj.weight"))?;
        return project(session, &rows, input, d.query_width());
    }
    let rows = weights.rows(&format!("{prefix}.q_a.weight"))?;
    let latent = project(session, &rows, input, d.query_latent)?;
    let weight = weights.tensor(&format!("{prefix}.q_a_norm.weight"))?;
    let normalized =
        rms_norm(session, &latent, &weight, plan.constants.epsilon, false)?;
    let rows = weights.rows(&format!("{prefix}.q_b.weight"))?;
    project(session, &rows, &normalized, d.query_width())
}

/// One row-major BF16 contraction through the DPE. The stored weights stand
/// on the brain float grid, so the activation alone splits into a high and a
/// low brain float term and the DPE runs one contraction for each. The two
/// products carry sixteen activation mantissa bits, which resolves a logit
/// separation one term rounds away.
fn project(
    session: &mut Session,
    weights: &[u16],
    input: &[f32],
    outputs: usize,
) -> Result<Vec<f32>> {
    let (high, low) = session.split_bf16(input)?;
    let coarse = session.matvec_large(&high, weights, outputs)?;
    let fine = session.matvec_large(&low, weights, outputs)?;
    add(session, &coarse, &fine)
}

/// One contraction between two float vectors, each carried as a high and a
/// low brain float term, so every operand reaches the DPE with sixteen
/// mantissa bits. The four products join on the floating-point cluster.
fn contract(
    session: &mut Session,
    matrix: &[f32],
    input: &[f32],
    outputs: usize,
) -> Result<Vec<f32>> {
    let (input_high, input_low) = session.split_bf16(input)?;
    let (matrix_high, matrix_low) = session.split_bf16(matrix)?;
    let mut total =
        session.matvec_large(&input_high, &matrix_high, outputs)?;
    for (vector, rows) in [
        (&input_high, &matrix_low),
        (&input_low, &matrix_high),
        (&input_low, &matrix_low),
    ] {
        let term = session.matvec_large(vector, rows, outputs)?;
        total = add(session, &total, &term)?;
    }
    Ok(total)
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

/// Tanh-approximated Gaussian-error activation on the accelerator.
fn gelu_tanh(session: &mut Session, values: &[f32]) -> Result<Vec<f32>> {
    elementwise(session, values, |p, v| {
        v.iter().map(|&x| p.gelu_tanh(x)).collect()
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

/// Divide every value by their sum on the accelerator. The denominator
/// carries a vanishing term, so a score sum that reaches zero answers with a
/// finite weight.
fn renormalize(session: &mut Session, values: &[f32]) -> Result<Vec<f32>> {
    elementwise(session, values, |p, v| {
        let mut sum = p.constant(0.0)?;
        for &x in v {
            sum = p.binary(sum, x, Binary::Add)?;
        }
        let guarded = p.unary(sum, Operation::Add(1e-20))?;
        v.iter()
            .map(|&x| p.binary(x, guarded, Binary::Divide))
            .collect()
    })
}

/// Rotate the `rope_dim` entries starting at `offset` inside every head on
/// the accelerator, and copy every entry outside that span. A head whose
/// published order carries the rotary block last names the offset the block
/// starts at, so the score product pairs the same halves the reference pairs.
#[expect(clippy::too_many_arguments, reason = "one rotation descriptor")]
fn rotate(
    session: &mut Session,
    values: &[f32],
    heads: usize,
    head_dim: usize,
    offset: usize,
    rope_dim: usize,
    cosines: &[f32],
    sines: &[f32],
    adjacent: bool,
) -> Result<Vec<f32>> {
    if values.len() != heads * head_dim
        || offset + rope_dim > head_dim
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
            for entry in 0..head_dim {
                outputs[base + entry] = v[base + entry];
            }
            for pair in 0..pairs {
                let start = base + offset;
                let (first, second) = if adjacent {
                    (start + 2 * pair, start + 2 * pair + 1)
                } else {
                    (start + pair, start + pairs + pair)
                };
                let low = v[first];
                let high = v[second];
                let cosine = p.constant(cosines[pair])?;
                let sine = p.constant(sines[pair])?;
                let low_cos = p.binary(low, cosine, Binary::Multiply)?;
                let high_sin = p.binary(high, sine, Binary::Multiply)?;
                let high_cos = p.binary(high, cosine, Binary::Multiply)?;
                let low_sin = p.binary(low, sine, Binary::Multiply)?;
                outputs[first] =
                    p.binary(low_cos, high_sin, Binary::Subtract)?;
                outputs[second] = p.binary(high_cos, low_sin, Binary::Add)?;
            }
        }
        Ok(outputs)
    })
}


/// The nearest brain float to one float, which the published scales round
/// through before they reach an activation.
fn brain_float(value: f32) -> f32 {
    let bits = value.to_bits();
    let carry = ((bits >> 16) & 1) + 0x7fff;
    f32::from_bits(bits.wrapping_add(carry) & 0xffff_0000)
}

/// One width as a float, for the scales the shapes name.
fn width_of(width: usize) -> Result<f32> {
    u16::try_from(width)
        .map(f32::from)
        .map_err(|_| Error::Invalid("decoder width exceeds a scale"))
}

/// Mean of the squares of one vector, computed on the accelerator.
fn mean_square(session: &mut Session, values: &[f32]) -> Result<f32> {
    let inverse = 1.0 / width_of(values.len())?;
    let answer = elementwise(session, values, move |p, v| {
        let mut sum = p.constant(0.0)?;
        for &x in v {
            let square = p.binary(x, x, Binary::Multiply)?;
            sum = p.binary(sum, square, Binary::Add)?;
        }
        Ok(vec![p.unary(sum, Operation::Multiply(inverse))?])
    })?;
    answer
        .first()
        .copied()
        .ok_or(Error::Invalid("a reduction answered with no value"))
}

/// The parallel hidden streams one alternating update starts a token with.
fn altup_expand(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    state: &[f32],
) -> Result<Vec<Vec<f32>>> {
    let d = plan.dimensions;
    let floor = plan.constants.altup_floor;
    let target = mean_square(session, state)?.max(0.0).sqrt();
    let mut streams = Vec::with_capacity(d.altup_inputs);
    streams.push(state.to_vec());
    for index in 1..d.altup_inputs {
        let slot = index - 1;
        let rows =
            weights.rows(&format!("altup_projection.{slot}.weight"))?;
        let projected = project(session, &rows, state, d.hidden)?;
        let magnitude = mean_square(session, &projected)?.max(floor).sqrt();
        streams.push(scale(session, &projected, target / magnitude)?);
    }
    Ok(streams)
}

/// The one hidden state the parallel streams fold back into.
fn altup_unembed(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    streams: &[Vec<f32>],
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    let floor = plan.constants.altup_floor;
    let first = streams
        .first()
        .ok_or(Error::Invalid("the stream list carries an active stream"))?;
    let target = mean_square(session, first)?.max(0.0).sqrt();
    let mut total = first.clone();
    for index in 1..streams.len() {
        let slot = index - 1;
        let rows = weights.rows(&format!("altup_unembed.{slot}.weight"))?;
        let projected = project(session, &rows, &streams[index], d.hidden)?;
        let magnitude = mean_square(session, &projected)?.max(floor).sqrt();
        let matched = scale(session, &projected, target / magnitude)?;
        total = add(session, &total, &matched)?;
    }
    scale(session, &total, 1.0 / width_of(streams.len())?)
}

/// The modality vector the alternating-update router answers with.
fn altup_modalities(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    values: &[f32],
    prefix: &str,
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    let weight = weights.tensor(&format!("{prefix}.altup.router_norm.weight"))?;
    let normalized =
        rms_norm(session, values, &weight, plan.constants.epsilon, false)?;
    let scaled =
        scale(session, &normalized, 1.0 / width_of(d.hidden)?)?;
    let rows = weights.rows(&format!("{prefix}.altup.router.weight"))?;
    let routed = project(session, &rows, &scaled, d.altup_inputs)?;
    elementwise(session, &routed, |p, v| {
        v.iter().map(|&x| p.unary(x, Operation::Tanh)).collect()
    })
}

/// The block input every parallel stream predicts.
fn altup_predict(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    streams: &[Vec<f32>],
    prefix: &str,
) -> Result<Vec<Vec<f32>>> {
    let count = streams.len();
    let active = streams
        .first()
        .ok_or(Error::Invalid("the stream list carries an active stream"))?
        .clone();
    let modalities =
        altup_modalities(session, plan, weights, &active, prefix)?;
    let rows = weights.rows(&format!("{prefix}.altup.prediction.weight"))?;
    let coefficients =
        project(session, &rows, &modalities, count * count)?;
    let mut predictions = Vec::with_capacity(count);
    for row in 0..count {
        let mut total = streams[row].clone();
        for column in 0..count {
            let factor = coefficients[row * count + column];
            let term = scale(session, &streams[column], factor)?;
            total = add(session, &total, &term)?;
        }
        predictions.push(total);
    }
    Ok(predictions)
}

/// Every prediction corrected against the block output.
fn altup_correct(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    predictions: &[Vec<f32>],
    activated: &[f32],
    prefix: &str,
) -> Result<Vec<Vec<f32>>> {
    let count = predictions.len();
    let modalities =
        altup_modalities(session, plan, weights, activated, prefix)?;
    let rows = weights.rows(&format!("{prefix}.altup.correction.weight"))?;
    let coefficients = project(session, &rows, &modalities, count)?;
    let first = predictions
        .first()
        .ok_or(Error::Invalid("the stream list carries an active stream"))?;
    let innovation = subtract(session, activated, first)?;
    let mut corrected = Vec::with_capacity(count);
    for index in 0..count {
        let term =
            scale(session, &innovation, coefficients[index] + 1.0)?;
        corrected.push(add(session, &predictions[index], &term)?);
    }
    Ok(corrected)
}

/// The low-rank branch that joins the attention output.
fn laurel(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    values: &[f32],
    prefix: &str,
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    let rows = weights.rows(&format!("{prefix}.laurel.down.weight"))?;
    let low = project(session, &rows, values, d.laurel_rank)?;
    let rows = weights.rows(&format!("{prefix}.laurel.up.weight"))?;
    let wide = project(session, &rows, &low, d.hidden)?;
    let weight = weights.tensor(&format!("{prefix}.laurel.norm.weight"))?;
    let normalized =
        rms_norm(session, &wide, &weight, plan.constants.epsilon, false)?;
    add(session, values, &normalized)
}

/// The per-layer input rows one token carries, one row per layer.
fn per_layer_inputs(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    token: usize,
    embedding: &[f32],
) -> Result<Vec<Vec<f32>>> {
    let d = plan.dimensions;
    let width = d.per_layer_width();
    let per = d.per_layer_hidden;
    if per == 0 || width == 0 {
        return Err(Error::Invalid(
            "an alternating update carries a per-layer input width",
        ));
    }
    let table = weights.per_layer_embedding(token, width)?;
    if table.len() != width {
        return Err(Error::Invalid("the per-layer input row width disagrees"));
    }
    let table =
        scale(session, &table, brain_float(width_of(per)?.sqrt()))?;
    let rows = weights.rows("per_layer_projection_in.weight")?;
    let projected = project(session, &rows, embedding, width)?;
    let projected = scale(
        session,
        &projected,
        brain_float(1.0 / width_of(d.hidden)?.sqrt()),
    )?;
    let weight = weights.tensor("per_layer_projection_norm.weight")?;
    let folded = brain_float(1.0 / core::f32::consts::SQRT_2);
    let mut inputs = Vec::with_capacity(d.layers);
    for layer in 0..d.layers {
        let start = layer * per;
        let normalized = rms_norm(
            session,
            &projected[start..start + per],
            &weight,
            plan.constants.epsilon,
            false,
        )?;
        let joined =
            add(session, &normalized, &table[start..start + per])?;
        inputs.push(scale(session, &joined, folded)?);
    }
    Ok(inputs)
}

/// The gated per-layer contribution, added into every stream but the active
/// one.
fn per_layer_inject(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    corrected: &mut [Vec<f32>],
    input: &[f32],
    prefix: &str,
) -> Result<()> {
    let d = plan.dimensions;
    let first = corrected
        .first()
        .ok_or(Error::Invalid("the stream list carries an active stream"))?
        .clone();
    let term = weights.tensor(&format!("{prefix}.altup.output_scale"))?;
    let scaled = multiply(session, &first, &term)?;
    let rows = weights.rows(&format!("{prefix}.per_layer_gate.weight"))?;
    let gate = project(session, &rows, &scaled, d.per_layer_hidden)?;
    let gate = gelu_tanh(session, &gate)?;
    let gated = multiply(session, &gate, input)?;
    let rows = weights.rows(&format!("{prefix}.per_layer_out.weight"))?;
    let wide = project(session, &rows, &gated, d.hidden)?;
    let weight = weights.tensor(&format!("{prefix}.per_layer_norm.weight"))?;
    let normalized =
        rms_norm(session, &wide, &weight, plan.constants.epsilon, false)?;
    for stream in corrected.iter_mut().skip(1) {
        *stream = add(session, stream, &normalized)?;
    }
    Ok(())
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
    // The centering normalization reads its offset as part of the operator.
    let offset = if plan.architecture.normalization.offsets() {
        Some(weights.tensor(&format!("{prefix}.bias"))?)
    } else {
        weights.optional(&format!("{prefix}.bias"))?
    };
    let epsilon = plan.constants.epsilon;
    match plan.architecture.normalization {
        Normalization::RmsNorm => {
            rms_norm(session, values, &weight, epsilon, false)
        }
        Normalization::RmsNormUnitOffset => {
            rms_norm(session, values, &weight, epsilon, true)
        }
        Normalization::LayerNorm => layer_norm(
            session,
            values,
            &weight,
            offset.as_deref(),
            epsilon,
            false,
        ),
        Normalization::LayerNormWithoutBias => {
            layer_norm(session, values, &weight, None, epsilon, false)
        }
        Normalization::LayerNormUnitOffset => layer_norm(
            session,
            values,
            &weight,
            offset.as_deref(),
            epsilon,
            true,
        ),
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
    let kind = plan.architecture.head_norm;
    if kind == HeadNorm::Absent {
        return Ok(values.to_vec());
    }
    let width = plan.dimensions.head_dim;
    let epsilon = plan.constants.epsilon;
    if values.len() < heads * width {
        return Err(Error::Invalid("head normalization input is short"));
    }
    if kind.unweighted() {
        // The published unweighted head normalization divides each head by
        // its own root mean square and reads no tensor.
        let unit = vec![1.0; width];
        let mut output = Vec::with_capacity(heads * width);
        for head in 0..heads {
            let slice = &values[head * width..head * width + width];
            output.extend(rms_norm(session, slice, &unit, epsilon, false)?);
        }
        return Ok(output);
    }
    let weight = weights.tensor(&format!("{prefix}.weight"))?;
    let offset = weights.optional(&format!("{prefix}.bias"))?;
    if kind.projection_wide() {
        if weight.len() != heads * width {
            return Err(Error::Invalid(
                "head normalization weight length disagrees",
            ));
        }
        return rms_norm(
            session,
            &values[..heads * width],
            &weight,
            epsilon,
            false,
        );
    }
    let shared = weight.len() == width;
    if !shared && weight.len() != heads * width {
        return Err(Error::Invalid(
            "head normalization weight length disagrees",
        ));
    }
    let mut output = Vec::with_capacity(values.len());
    for head in 0..heads {
        let slice = &values[head * width..head * width + width];
        let learned = if shared {
            weight.clone()
        } else {
            weight[head * width..head * width + width].to_vec()
        };
        let term = offset.as_ref().map(|values| {
            if shared {
                values.clone()
            } else {
                values[head * width..head * width + width].to_vec()
            }
        });
        let normalized = match kind {
            HeadNorm::Absent
            | HeadNorm::RmsNormProjection
            | HeadNorm::RmsNormUnweighted => slice.to_vec(),
            HeadNorm::RmsNorm | HeadNorm::RmsNormWithValue => {
                rms_norm(session, slice, &learned, epsilon, false)?
            }
            HeadNorm::RmsNormUnitOffset => {
                rms_norm(session, slice, &learned, epsilon, true)?
            }
            HeadNorm::LayerNorm => layer_norm(
                session,
                slice,
                &learned,
                term.as_deref(),
                epsilon,
                false,
            )?,
        };
        output.extend(normalized);
    }
    Ok(output)
}

/// Scale-free per-head normalization of the value heads, which the head
/// normalization that carries a value term applies with a weight of ones.
fn normalize_value_heads(
    session: &mut Session,
    plan: &Plan,
    values: &[f32],
    heads: usize,
) -> Result<Vec<f32>> {
    if !plan.architecture.head_norm.normalizes_values() {
        return Ok(values.to_vec());
    }
    let width = plan.dimensions.head_dim;
    let epsilon = plan.constants.epsilon;
    if values.len() < heads * width {
        return Err(Error::Invalid("head normalization input is short"));
    }
    let unit = vec![1.0; width];
    let mut output = Vec::with_capacity(values.len());
    for head in 0..heads {
        let slice = &values[head * width..head * width + width];
        output.extend(rms_norm(session, slice, &unit, epsilon, false)?);
    }
    Ok(output)
}

/// The state a recurrent mixer carries between positions, one flat vector
/// per layer. A gated delta layer holds one matrix per value head, a
/// selective scan holds one matrix per head, and a short convolution holds
/// the last positions of its gated input.
fn recurrent_state(state: &mut Vec<f32>, width: usize) {
    if state.len() != width {
        state.clear();
        state.resize(width, 0.0);
    }
}

/// The last `kernel` rows of a ring buffer, oldest first, as the depthwise
/// convolution reads them.
fn push_history(history: &mut Vec<Vec<f32>>, row: Vec<f32>, kernel: usize) {
    history.push(row);
    while history.len() > kernel {
        history.remove(0);
    }
}

/// The gated delta recurrence one published linear-attention block runs, for
/// one position. `state` carries `[value_heads, value_head_dim,
/// key_head_dim]` across positions, and `history` carries the last kernel
/// positions of the fused query, key and value stream.
fn gated_delta(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    input: &[f32],
    layer: usize,
    state: &mut Vec<f32>,
    history: &mut Vec<Vec<f32>>,
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    let prefix = format!("layers.{layer}");
    let keys = d.linear_key_heads;
    let values = d.linear_value_heads;
    let group = d.linear_group();
    let key_dim = d.linear_key_head_dim;
    let value_dim = d.linear_value_head_dim;
    if keys == 0 || values == 0 || group == 0 || key_dim == 0 || value_dim == 0
    {
        return Err(Error::Invalid(
            "a gated delta recurrence carries positive head shapes",
        ));
    }
    recurrent_state(state, values * value_dim * key_dim);
    // One fused projection carries the query, key, value and gate blocks in
    // key-head groups, and a second carries the decay and the gate scalars.
    let rows = weights.rows(&format!("{prefix}.linear.qkvz.weight"))?;
    let fused = project(session, &rows, input, d.linear_qkvz_width())?;
    let rows = weights.rows(&format!("{prefix}.linear.ba.weight"))?;
    let scalars = project(session, &rows, input, d.linear_ba_width())?;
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
    push_history(history, stream, d.conv_kernel);
    let kernel = weights.tensor(&format!("{prefix}.linear.conv.weight"))?;
    let mixed = depthwise_conv(
        session,
        history,
        &kernel,
        d.linear_conv_width(),
        d.conv_kernel,
    )?;
    let mixed = silu(session, &mixed)?;
    let key_width = keys * key_dim;
    // The published gated delta normalizes each query head and each key head
    // to unit length at its own stabilizer, which stands apart from the
    // hidden-state stabilizer the block reads.
    let unit = UNIT_NORM_EPSILON;
    let query =
        l2_norm(session, &mixed[..key_width], keys, key_dim, unit)?;
    let key = l2_norm(
        session,
        &mixed[key_width..2 * key_width],
        keys,
        key_dim,
        unit,
    )?;
    let carried = mixed[2 * key_width..].to_vec();
    // The decay and the gate read the same fused scalar projection: one
    // block per key-head group carrying the gate first and the decay second.
    let mut raw_gate = Vec::with_capacity(values);
    let mut raw_decay = Vec::with_capacity(values);
    for head in 0..keys {
        let base = head * 2 * group;
        raw_gate.extend_from_slice(&scalars[base..base + group]);
        raw_decay.extend_from_slice(&scalars[base + group..base + 2 * group]);
    }
    let beta = sigmoid(session, &raw_gate)?;
    let logarithm = weights.tensor(&format!("{prefix}.linear.a_log"))?;
    let offset = weights.tensor(&format!("{prefix}.linear.dt_bias"))?;
    if logarithm.len() != values || offset.len() != values {
        return Err(Error::Invalid(
            "a gated delta decay vector width disagrees",
        ));
    }
    let mut decay_input = raw_decay.clone();
    decay_input.extend_from_slice(&offset);
    decay_input.extend_from_slice(&logarithm);
    let decay = elementwise(session, &decay_input, move |p, v| {
        let mut outputs = Vec::with_capacity(values);
        for head in 0..values {
            let shifted =
                p.binary(v[head], v[values + head], Binary::Add)?;
            let step = p.softplus(shifted)?;
            let rate = p.unary(v[2 * values + head], Operation::Exp)?;
            let product = p.binary(rate, step, Binary::Multiply)?;
            outputs.push(p.unary(product, Operation::NegExp)?);
        }
        Ok(outputs)
    })?;
    // One graph per value head keeps the state inside the floating-point
    // cluster across positions, so no brain float round trip reaches it.
    let mut mixed_output = Vec::with_capacity(values * value_dim);
    let span = value_dim * key_dim;
    for head in 0..values {
        let source = head / group;
        let mut inputs = Vec::with_capacity(span + 2 * key_dim + value_dim + 2);
        inputs.extend_from_slice(&state[head * span..head * span + span]);
        inputs.extend_from_slice(
            &key[source * key_dim..source * key_dim + key_dim],
        );
        inputs.extend_from_slice(
            &query[source * key_dim..source * key_dim + key_dim],
        );
        inputs.extend_from_slice(
            &carried[head * value_dim..head * value_dim + value_dim],
        );
        inputs.push(beta[head]);
        inputs.push(decay[head]);
        let answer = elementwise(session, &inputs, move |p, v| {
            let held = &v[..span];
            let k = &v[span..span + key_dim];
            let q = &v[span + key_dim..span + 2 * key_dim];
            let carried = &v[span + 2 * key_dim..span + 2 * key_dim + value_dim];
            let gate = v[span + 2 * key_dim + value_dim];
            let rate = v[span + 2 * key_dim + value_dim + 1];
            let mut faded = Vec::with_capacity(span);
            for &x in held {
                faded.push(p.binary(x, rate, Binary::Multiply)?);
            }
            let mut fresh = Vec::with_capacity(span);
            let mut answer = Vec::with_capacity(value_dim);
            for row in 0..value_dim {
                let mut recalled = p.constant(0.0)?;
                for column in 0..key_dim {
                    let term = p.binary(
                        faded[row * key_dim + column],
                        k[column],
                        Binary::Multiply,
                    )?;
                    recalled = p.binary(recalled, term, Binary::Add)?;
                }
                let gap = p.binary(carried[row], recalled, Binary::Subtract)?;
                let delta = p.binary(gap, gate, Binary::Multiply)?;
                for column in 0..key_dim {
                    let term = p.binary(delta, k[column], Binary::Multiply)?;
                    fresh.push(p.binary(
                        faded[row * key_dim + column],
                        term,
                        Binary::Add,
                    )?);
                }
                let mut read = p.constant(0.0)?;
                for column in 0..key_dim {
                    let term = p.binary(
                        fresh[row * key_dim + column],
                        q[column],
                        Binary::Multiply,
                    )?;
                    read = p.binary(read, term, Binary::Add)?;
                }
                answer.push(read);
            }
            answer.extend(fresh);
            Ok(answer)
        })?;
        if answer.len() != value_dim + span {
            return Err(Error::Invalid(
                "a gated delta head answered an unexpected width",
            ));
        }
        mixed_output.extend_from_slice(&answer[..value_dim]);
        state[head * span..head * span + span]
            .copy_from_slice(&answer[value_dim..]);
    }
    let weight = weights.tensor(&format!("{prefix}.linear.norm.weight"))?;
    let normalized = gated_rms_norm(
        session,
        &mixed_output,
        &gate,
        &weight,
        values,
        plan.constants.epsilon,
    )?;
    let rows = weights.rows(&format!("{prefix}.linear.out.weight"))?;
    project(session, &rows, &normalized, d.hidden)
}

/// The selective scan one published Mamba block runs, for one position.
/// `state` carries `[heads, head_dim, state_size]` across positions, and
/// `history` carries the last kernel positions of the fused state stream.
fn selective_scan(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    input: &[f32],
    layer: usize,
    state: &mut Vec<f32>,
    history: &mut Vec<Vec<f32>>,
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    let c = plan.constants;
    let prefix = format!("layers.{layer}");
    let heads = d.linear_value_heads;
    let head_dim = d.linear_value_head_dim;
    let size = d.state_size;
    let groups = d.state_groups.max(1);
    if heads == 0 || head_dim == 0 || size == 0 || heads % groups != 0 {
        return Err(Error::Invalid(
            "a selective scan carries positive head and group shapes",
        ));
    }
    recurrent_state(state, heads * head_dim * size);
    let rows = weights.rows(&format!("{prefix}.scan.in.weight"))?;
    let fused = project(session, &rows, input, d.scan_input_width())?;
    let inner = d.linear_value_width();
    let gate = fused[..inner].to_vec();
    let stream = fused[inner..inner + d.scan_conv_width()].to_vec();
    let step = fused[inner + d.scan_conv_width()..].to_vec();
    push_history(history, stream, d.conv_kernel);
    let kernel = weights.tensor(&format!("{prefix}.scan.conv.weight"))?;
    let mut mixed = depthwise_conv(
        session,
        history,
        &kernel,
        d.scan_conv_width(),
        d.conv_kernel,
    )?;
    if let Some(term) = weights.optional(&format!("{prefix}.scan.conv.bias"))?
    {
        mixed = add(session, &mixed, &term)?;
    }
    let mixed = silu(session, &mixed)?;
    let carried = mixed[..inner].to_vec();
    let intake = mixed[inner..inner + groups * size].to_vec();
    let readout = mixed[inner + groups * size..].to_vec();
    let offset = weights.tensor(&format!("{prefix}.scan.dt_bias"))?;
    let logarithm = weights.tensor(&format!("{prefix}.scan.a_log"))?;
    let skip = weights.tensor(&format!("{prefix}.scan.d"))?;
    if offset.len() != heads || logarithm.len() != heads || skip.len() != heads
    {
        return Err(Error::Invalid("a selective scan rate width disagrees"));
    }
    let mut rate_input = step;
    rate_input.extend_from_slice(&offset);
    rate_input.extend_from_slice(&logarithm);
    let low = c.time_step_low;
    let high = c.time_step_high;
    let rates = elementwise(session, &rate_input, move |p, v| {
        let mut outputs = Vec::with_capacity(heads * 2);
        let mut steps = Vec::with_capacity(heads);
        for head in 0..heads {
            let shifted = p.binary(v[head], v[heads + head], Binary::Add)?;
            let raw = p.softplus(shifted)?;
            let floored = p.unary(raw, Operation::Maximum(low))?;
            steps.push(p.unary(floored, Operation::Minimum(high))?);
        }
        for head in 0..heads {
            let scale = p.unary(v[2 * heads + head], Operation::Exp)?;
            let product = p.binary(scale, steps[head], Binary::Multiply)?;
            outputs.push(p.unary(product, Operation::NegExp)?);
        }
        outputs.extend(steps);
        Ok(outputs)
    })?;
    let fade = rates[..heads].to_vec();
    let steps = rates[heads..].to_vec();
    let per_group = heads / groups;
    let span = head_dim * size;
    let mut answer = Vec::with_capacity(inner);
    for head in 0..heads {
        let group = head / per_group;
        let mut inputs = Vec::with_capacity(span + 2 * size + head_dim + 3);
        inputs.extend_from_slice(&state[head * span..head * span + span]);
        inputs.extend_from_slice(&intake[group * size..group * size + size]);
        inputs.extend_from_slice(&readout[group * size..group * size + size]);
        inputs.extend_from_slice(
            &carried[head * head_dim..head * head_dim + head_dim],
        );
        inputs.push(fade[head]);
        inputs.push(steps[head]);
        inputs.push(skip[head]);
        let produced = elementwise(session, &inputs, move |p, v| {
            let held = &v[..span];
            let intake = &v[span..span + size];
            let readout = &v[span + size..span + 2 * size];
            let carried = &v[span + 2 * size..span + 2 * size + head_dim];
            let fade = v[span + 2 * size + head_dim];
            let step = v[span + 2 * size + head_dim + 1];
            let skip = v[span + 2 * size + head_dim + 2];
            let mut fresh = Vec::with_capacity(span);
            let mut outputs = Vec::with_capacity(head_dim);
            for row in 0..head_dim {
                let driven = p.binary(step, carried[row], Binary::Multiply)?;
                let mut read = p.constant(0.0)?;
                for column in 0..size {
                    let faded = p.binary(
                        held[row * size + column],
                        fade,
                        Binary::Multiply,
                    )?;
                    let term =
                        p.binary(driven, intake[column], Binary::Multiply)?;
                    let value = p.binary(faded, term, Binary::Add)?;
                    fresh.push(value);
                    let product =
                        p.binary(value, readout[column], Binary::Multiply)?;
                    read = p.binary(read, product, Binary::Add)?;
                }
                let residue = p.binary(skip, carried[row], Binary::Multiply)?;
                outputs.push(p.binary(read, residue, Binary::Add)?);
            }
            outputs.extend(fresh);
            Ok(outputs)
        })?;
        if produced.len() != head_dim + span {
            return Err(Error::Invalid(
                "a selective scan head answered an unexpected width",
            ));
        }
        answer.extend_from_slice(&produced[..head_dim]);
        state[head * span..head * span + span]
            .copy_from_slice(&produced[head_dim..]);
    }
    let weight = weights.tensor(&format!("{prefix}.scan.norm.weight"))?;
    let normalized = gated_rms_norm(
        session,
        &answer,
        &gate,
        &weight,
        groups,
        plan.constants.epsilon,
    )?;
    let rows = weights.rows(&format!("{prefix}.scan.out.weight"))?;
    project(session, &rows, &normalized, d.hidden)
}

/// The short convolution one published convolution block runs, for one
/// position. `history` carries the last kernel positions of the gated input.
fn short_conv(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    input: &[f32],
    layer: usize,
    history: &mut Vec<Vec<f32>>,
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    let prefix = format!("layers.{layer}");
    let rows = weights.rows(&format!("{prefix}.short_conv.in.weight"))?;
    let fused = project(session, &rows, input, 3 * d.hidden)?;
    let intake = &fused[..d.hidden];
    let readout = &fused[d.hidden..2 * d.hidden];
    let carried = &fused[2 * d.hidden..];
    let gated = multiply(session, intake, carried)?;
    push_history(history, gated, d.conv_kernel);
    let kernel =
        weights.tensor(&format!("{prefix}.short_conv.kernel.weight"))?;
    let mut mixed =
        depthwise_conv(session, history, &kernel, d.hidden, d.conv_kernel)?;
    if let Some(term) =
        weights.optional(&format!("{prefix}.short_conv.kernel.bias"))?
    {
        mixed = add(session, &mixed, &term)?;
    }
    let released = multiply(session, readout, &mixed)?;
    let rows = weights.rows(&format!("{prefix}.short_conv.out.weight"))?;
    project(session, &rows, &released, d.hidden)
}

/// One feed-forward branch on the accelerator.
#[expect(clippy::too_many_arguments, reason = "one branch descriptor")]
fn branch(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    input: &[f32],
    prefix: &str,
    interior: usize,
    kind: FeedForward,
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    let everywhere = plan.architecture.projection_bias.everywhere();
    let rows = weights.rows(&format!("{prefix}.up.weight"))?;
    let mut up = project(session, &rows, input, interior)?;
    if everywhere {
        let term = weights.tensor(&format!("{prefix}.up.bias"))?;
        up = add(session, &up, &term)?;
    }
    let hidden = match kind {
        FeedForward::Mlp => gelu(session, &up)?,
        FeedForward::MlpGeluTanh => gelu_tanh(session, &up)?,
        FeedForward::MlpSquaredRelu
        | FeedForward::MixtureSigmoidSharedRelu => squared_relu(session, &up)?,
        FeedForward::MixtureClampedSwiglu => {
            let rows = weights.rows(&format!("{prefix}.gate.weight"))?;
            let mut gate = project(session, &rows, input, interior)?;
            if everywhere {
                let term = weights.tensor(&format!("{prefix}.gate.bias"))?;
                gate = add(session, &gate, &term)?;
            }
            // The published expert bounds its gate above, bounds its up
            // projection to a symmetric band, and shifts that projection by
            // one before the product.
            let alpha = plan.constants.expert_alpha;
            let limit = plan.constants.expert_limit;
            let mut joined = gate;
            joined.extend_from_slice(&up);
            elementwise(session, &joined, move |p, v| {
                let mut outputs = Vec::with_capacity(interior);
                for index in 0..interior {
                    let bounded =
                        p.unary(v[index], Operation::Minimum(limit))?;
                    let raised = p.unary(
                        v[interior + index],
                        Operation::Minimum(limit),
                    )?;
                    let held = p.unary(raised, Operation::Maximum(-limit))?;
                    let scaled =
                        p.unary(bounded, Operation::Multiply(alpha))?;
                    let opened = p.unary(scaled, Operation::Sigmoid)?;
                    let glu = p.binary(bounded, opened, Binary::Multiply)?;
                    let shifted = p.unary(held, Operation::Add(1.0))?;
                    outputs.push(p.binary(
                        shifted,
                        glu,
                        Binary::Multiply,
                    )?);
                }
                Ok(outputs)
            })?
        }
        _ => {
            let rows = weights.rows(&format!("{prefix}.gate.weight"))?;
            let gate = project(session, &rows, input, interior)?;
            let activated = if kind == FeedForward::GatedGelu {
                gelu_tanh(session, &gate)?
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
    let kind = plan.branch_kind(layer);
    let prefix = format!("layers.{layer}");
    if !plan.routes(layer) {
        return branch(
            session,
            plan,
            weights,
            input,
            &prefix,
            plan.branch_width(layer),
            kind,
        );
    }
    let rows = weights.rows(&format!("{prefix}.router.weight"))?;
    let logits = project(session, &rows, input, d.experts)?;
    if kind.top_one() {
        // The published single-expert router weights its one expert by the
        // sigmoid of that expert's own logit and reads no normalization.
        return top_one_branch(session, plan, weights, input, layer, &logits);
    }
    let (routing, scores) = if kind.sigmoid_router() {
        let gated = sigmoid(session, &logits)?;
        let offsets = match weights.optional(&format!("{prefix}.router.bias"))?
        {
            Some(offsets) => add(session, &gated, &offsets)?,
            None => gated.clone(),
        };
        (gated, offsets)
    } else {
        // A published softmax router carries its offsets in the logits, so
        // the selection and the weights both read the shifted values.
        let shifted = match weights.optional(&format!("{prefix}.router.bias"))?
        {
            Some(offsets) => add(session, &logits, &offsets)?,
            None => logits,
        };
        let probabilities = softmax(session, &shifted)?;
        let scores = probabilities.clone();
        (probabilities, scores)
    };
    let chosen = selection(&scores, d.top_k);
    let selected: Vec<f32> =
        chosen.iter().map(|index| routing[*index]).collect();
    // The configuration names whether the selected weights divide by their
    // own sum, and a router that leaves them unnormalized keeps its values.
    let normalized = if plan.constants.normalize_routing {
        renormalize(session, &selected)?
    } else {
        selected
    };
    let mut total = vec![0.0; d.hidden];
    for (slot, expert) in chosen.iter().enumerate() {
        let output = branch(
            session,
            plan,
            weights,
            input,
            &format!("{prefix}.expert.{expert}"),
            plan.branch_width(layer),
            kind,
        )?;
        let weighted = scale(session, &output, normalized[slot])?;
        total = add(session, &total, &weighted)?;
    }
    if plan.constants.routed_scale != 1.0 {
        total = scale(session, &total, plan.constants.routed_scale)?;
    }
    if kind.shared_expert() {
        let shared =
            shared_branch(session, plan, weights, input, layer, kind)?;
        total = add(session, &total, &shared)?;
    }
    Ok(total)
}

/// The always-on shared branch one routed layer adds, scaled by its own gate
/// when the checkpoint publishes one.
fn shared_branch(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    input: &[f32],
    layer: usize,
    kind: FeedForward,
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    let prefix = format!("layers.{layer}");
    let mut shared = branch(
        session,
        plan,
        weights,
        input,
        &format!("{prefix}.shared"),
        if d.shared_intermediate > 0 {
            d.shared_intermediate
        } else {
            plan.branch_width(layer)
        },
        kind,
    )?;
    if let Some(row) = weights.optional(&format!("{prefix}.shared_gate"))? {
        if row.len() != d.hidden {
            return Err(Error::Invalid("the shared gate width disagrees"));
        }
        let encoded = session.to_bf16(&row)?;
        let raw = project(session, &encoded, input, 1)?;
        let opened = sigmoid(session, &raw)?;
        let factor = opened
            .first()
            .copied()
            .ok_or(Error::Invalid("a shared gate answered no value"))?;
        shared = scale(session, &shared, factor)?;
    }
    Ok(shared)
}

/// The routed output of a layer that weights one selected expert by the
/// sigmoid of its own router logit and adds a shared branch beside it.
fn top_one_branch(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    input: &[f32],
    layer: usize,
    logits: &[f32],
) -> Result<Vec<f32>> {
    let d = plan.dimensions;
    let kind = plan.branch_kind(layer);
    let prefix = format!("layers.{layer}");
    let chosen = selection(logits, 1);
    let expert = chosen
        .first()
        .copied()
        .ok_or(Error::Invalid("a single-expert router selects one expert"))?;
    let opened = sigmoid(session, &[logits[expert]])?;
    let factor = opened
        .first()
        .copied()
        .ok_or(Error::Invalid("a single-expert weight answered no value"))?;
    let output = branch(
        session,
        plan,
        weights,
        input,
        &format!("{prefix}.expert.{expert}"),
        plan.branch_width(layer),
        kind,
    )?;
    let mut total = scale(session, &output, factor)?;
    if plan.constants.routed_scale != 1.0 {
        total = scale(session, &total, plan.constants.routed_scale)?;
    }
    if kind.shared_expert() {
        let shared =
            shared_branch(session, plan, weights, input, layer, kind)?;
        total = add(session, &total, &shared)?;
    }
    let _ = d;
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
    // A recurrent mixer walks the prompt one position at a time, carrying
    // its own state, so the whole-prompt path and the incremental path
    // perform one arithmetic.
    match plan.mixes(layer) {
        Some(Mixer::GatedDelta) => {
            let mut state = Vec::new();
            let mut history = Vec::new();
            let mut outputs = Vec::with_capacity(inputs.len());
            for input in inputs {
                outputs.push(gated_delta(
                    session,
                    plan,
                    weights,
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
                outputs.push(selective_scan(
                    session,
                    plan,
                    weights,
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
                outputs.push(short_conv(
                    session, plan, weights, input, layer, &mut history,
                )?);
            }
            return Ok(outputs);
        }
        Some(Mixer::CrossAttention) => {
            return Err(Error::Invalid(
                "a cross-attention block reads its keys and values from the image encoder states, and the image tower reaches no lowering",
            ));
        }
        None => return Ok(vec![vec![0.0; d.hidden]; inputs.len()]),
        Some(Mixer::Attention) => {}
    }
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
        let mut query = project_query(session, plan, weights, input, &prefix)?;
        let (mut key, value) = if a.attention
            == AttentionShape::MultiHeadLatent
        {
            let rows = weights.rows(&format!("{prefix}.kv_a.weight"))?;
            let latent = project(session, &rows, input, d.latent)?;
            // The compressed latent reads a learned per-channel scale before
            // it reaches the key and value projections, and the decoupled
            // rotary key leaves the hidden state unscaled.
            let weight =
                weights.tensor(&format!("{prefix}.kv_a_norm.weight"))?;
            let latent = rms_norm(
                session,
                &latent,
                &weight,
                plan.constants.epsilon,
                false,
            )?;
            let rows = weights.rows(&format!("{prefix}.kv_b_key.weight"))?;
            let nope =
                project(session, &rows, &latent, heads * d.latent_nope())?;
            let rows = weights.rows(&format!("{prefix}.kv_b_value.weight"))?;
            let value = project(session, &rows, &latent, heads * d.value_dim)?;
            let rows = weights.rows(&format!("{prefix}.k_rope.weight"))?;
            let mut shared = project(session, &rows, input, d.rope_dim)?;
            let (cosines, sines) = plan.coefficients(layer, position)?;
            shared = rotate(
                session,
                &shared,
                1,
                d.rope_dim,
                0,
                d.rope_dim,
                &cosines,
                &sines,
                a.rotary.adjacent_pairs(),
            )?;
            // The published head order carries the unrotated block first and
            // the shared rotary vector last.
            let mut key = Vec::with_capacity(heads * d.head_dim);
            for head in 0..heads {
                let start = head * d.latent_nope();
                key.extend_from_slice(&nope[start..start + d.latent_nope()]);
                key.extend_from_slice(&shared);
            }
            (key, value)
        } else {
            let limit = plan.constants.qkv_clip;
            let rows = weights.rows(&format!("{prefix}.k_proj.weight"))?;
            let mut key = project(session, &rows, input, d.key_width())?;
            let rows = weights.rows(&format!("{prefix}.v_proj.weight"))?;
            let mut value = project(session, &rows, input, d.value_width())?;
            // The published fused projection bounds every projected value
            // before the split. The bound is elementwise, so it lands the
            // same on each block the split answers.
            if limit > 0.0 {
                key = clamp(session, &key, -limit, limit)?;
                value = clamp(session, &value, -limit, limit)?;
            }
            value = normalize_value_heads(session, plan, &value, kv)?;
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
            if plan.rotates(layer) {
                let (cosines, sines) = plan.coefficients(layer, position)?;
                key = rotate(
                    session,
                    &key,
                    kv,
                    d.head_dim,
                    0,
                    d.rope_dim,
                    &cosines,
                    &sines,
                    a.rotary.adjacent_pairs(),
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
        if plan.constants.qkv_clip > 0.0 {
            let limit = plan.constants.qkv_clip;
            query = clamp(session, &query, -limit, limit)?;
        }
        query = normalize_heads(
            session,
            plan,
            weights,
            &query,
            heads,
            &format!("{prefix}.q_norm"),
        )?;
        if plan.rotates(layer) {
            let (cosines, sines) = plan.coefficients(layer, position)?;
            // A compressed latent carries the rotary block last inside each
            // query head, so the rotation starts where that block starts.
            let offset = if a.attention == AttentionShape::MultiHeadLatent {
                d.head_dim - d.rope_dim
            } else {
                0
            };
            query = rotate(
                session,
                &query,
                heads,
                d.head_dim,
                offset,
                d.rope_dim,
                &cosines,
                &sines,
                a.rotary.adjacent_pairs(),
            )?;
        }
        // A layer that reaches the score product unrotated reads the
        // published temperature tuning on its query.
        let temperature = plan.query_temperature(layer, position);
        if temperature != 1.0 {
            query = scale(session, &query, temperature)?;
        }
        key.truncate(kv * d.head_dim);
        queries.push(query);
        keys.push(key);
        values.push(value);
    }
    let scale_factor = plan.score_scale()?;
    // The sink architecture carries one learned logit per query head, so that
    // read stands with the architecture rather than with the checkpoint.
    let sinks = if a.attention_logits == AttentionLogits::Sink {
        Some(weights.tensor(&format!("{prefix}.sink"))?)
    } else {
        weights.optional(&format!("{prefix}.sink"))?
    };
    let o_rows = weights.rows(&format!("{prefix}.o_proj.weight"))?;
    let o_bias = if a.projection_bias.everywhere() {
        Some(weights.tensor(&format!("{prefix}.o_proj.bias"))?)
    } else {
        None
    };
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
                matrix.extend_from_slice(&keys[step][base..base + d.head_dim]);
            }
            let raw = contract(session, &matrix, query, end - start)?;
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
            let mut transposed =
                Vec::with_capacity((end - start) * d.value_dim);
            for entry in 0..d.value_dim {
                for step in start..end {
                    transposed.push(values[step][source * d.value_dim + entry]);
                }
            }
            let mixed =
                contract(session, &transposed, used, d.value_dim)?;
            context.extend(mixed);
        }
        // The published fused query projection carries a per-head output
        // gate, which opens the attention context before the projection.
        if plan.gated_attention {
            let rows = weights.rows(&format!("{prefix}.q_gate.weight"))?;
            let raw =
                project(session, &rows, &inputs[position], d.context_width())?;
            let opened = sigmoid(session, &raw)?;
            context = multiply(session, &context, &opened)?;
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
    if a.residual == ResidualForm::AltUpPerLayer {
        // The alternating update carries one set of parallel streams per
        // token, so the incremental path performs the same arithmetic and
        // the whole-prompt path walks it token by token.
        let mut decode = Decode::new(d.layers);
        let mut values = Vec::new();
        for token in prompt {
            values = decode.step(session, plan, weights, *token)?;
        }
        return Ok(values);
    }
    let mut states = Vec::with_capacity(prompt.len());
    for (position, token) in prompt.iter().enumerate() {
        let mut state = weights.embedding(*token, d.hidden)?;
        if state.len() != d.hidden {
            return Err(Error::Invalid("embedding row width disagrees"));
        }
        if c.embedding_multiplier != 1.0 {
            state = scale(session, &state, c.embedding_multiplier)?;
        }
        if a.rotary == Rotary::LearnedAbsolute {
            let row = weights.position(position, d.hidden)?;
            state = add(session, &state, &row)?;
        }
        state = embedding_join(session, plan, weights, state)?;
        states.push(state);
    }
    for layer in 0..d.layers {
        // A cross-attention block reads its keys and values from an image
        // encoder. A prompt that carries no image state leaves the block
        // answering its own input, which is what the reference computes.
        if plan.mixes(layer) == Some(Mixer::CrossAttention)
            && weights.image_states()?.is_none()
        {
            continue;
        }
        let mut inputs = Vec::with_capacity(states.len());
        for state in &states {
            inputs.push(match a.residual {
                ResidualForm::PostNorm | ResidualForm::PostNormSum => {
                    state.clone()
                }
                _ if plan.mixes(layer).is_none() => state.clone(),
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
                ResidualForm::PreNorm
                | ResidualForm::PostNormSum
                | ResidualForm::ParallelBlock
                | ResidualForm::ParallelBlockSplitNorm => {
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
                ResidualForm::AltUpPerLayer => {
                    return Err(Error::Invalid(
                        "the alternating-update residual reads its per-layer stream tensors, which this checkpoint contract names elsewhere",
                    ));
                }
            };
            let carried = match a.residual {
                ResidualForm::ParallelBlock
                | ResidualForm::ParallelBlockSplitNorm => {
                    states[position].clone()
                }
                // The encoder joins the branch output first and normalizes
                // the sum, so one normalization reads the residual.
                ResidualForm::PostNormSum => {
                    let joined =
                        add(session, &states[position], &attention)?;
                    normalize(
                        session,
                        plan,
                        weights,
                        &joined,
                        &format!("layers.{layer}.post_attention_norm"),
                    )?
                }
                _ => add(session, &states[position], &attention)?,
            };
            let source = match a.residual {
                ResidualForm::ParallelBlock => inputs[position].clone(),
                ResidualForm::ParallelBlockSplitNorm => normalize(
                    session,
                    plan,
                    weights,
                    &states[position],
                    &format!("layers.{layer}.pre_feedforward_norm"),
                )?,
                ResidualForm::PostNorm | ResidualForm::PostNormSum => {
                    carried.clone()
                }
                _ if !plan.branches(layer) => carried.clone(),
                _ => normalize(
                    session,
                    plan,
                    weights,
                    &carried,
                    &format!("layers.{layer}.pre_feedforward_norm"),
                )?,
            };
            let produced = if plan.branches(layer) {
                feed_forward(session, plan, weights, &source, layer)?
            } else {
                vec![0.0; d.hidden]
            };
            let contribution = match a.residual {
                ResidualForm::PreNorm
                | ResidualForm::PostNormSum
                | ResidualForm::ParallelBlock
                | ResidualForm::ParallelBlockSplitNorm => produced,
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
                ResidualForm::AltUpPerLayer => {
                    return Err(Error::Invalid(
                        "the alternating-update residual reads its per-layer stream tensors, which this checkpoint contract names elsewhere",
                    ));
                }
            };
            states[position] = match a.residual {
                ResidualForm::ParallelBlock
                | ResidualForm::ParallelBlockSplitNorm => {
                    let joined = add(session, &states[position], &attention)?;
                    add(session, &joined, &contribution)?
                }
                ResidualForm::PostNormSum => {
                    let joined = add(session, &carried, &contribution)?;
                    normalize(
                        session,
                        plan,
                        weights,
                        &joined,
                        &format!("layers.{layer}.post_feedforward_norm"),
                    )?
                }
                _ => add(session, &carried, &contribution)?,
            };
        }
    }
    let last = states
        .last()
        .ok_or(Error::Invalid("the prompt carries a final position"))?;
    let transformed = vocabulary_head(session, plan, weights, last)?;
    let normalized =
        normalize(session, plan, weights, &transformed, "final_norm")?;
    let head = weights.rows("lm_head")?;
    let mut values = project(session, &head, &normalized, d.vocab)?;
    values = vocabulary_bias(session, weights, values, d.vocab)?;
    values = match a.logit_policy {
        LogitPolicy::Plain => values,
        LogitPolicy::Scaled => scale(session, &values, c.logit_scale)?,
        LogitPolicy::TanhSoftCap => {
            soft_cap(session, &values, c.logit_soft_cap)?
        }
    };
    Ok(values)
}

/// The masked language modeling transform between the final state and the
/// final normalization: one hidden-to-hidden projection, its bias and a
/// Gaussian-error unit. A plain vocabulary head answers with its input.
fn vocabulary_head(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    state: &[f32],
) -> Result<Vec<f32>> {
    if plan.architecture.vocabulary_head != VocabularyHead::TransformProjection
    {
        return Ok(state.to_vec());
    }
    let hidden = plan.dimensions.hidden;
    let rows = weights.rows("head_transform.weight")?;
    let projected = project(session, &rows, state, hidden)?;
    let term = weights.tensor("head_transform.bias")?;
    let shifted = add(session, &projected, &term)?;
    gelu(session, &shifted)
}

/// The rows the embedding sum carries ahead of the first block, which the
/// encoder arrangement joins with a learned segment row and one
/// normalization.
fn embedding_join(
    session: &mut Session,
    plan: &Plan,
    weights: &mut dyn Weights,
    state: Vec<f32>,
) -> Result<Vec<f32>> {
    if plan.architecture.embedding != EmbeddingJoin::SegmentAndNorm {
        return Ok(state);
    }
    let row = weights.segment(0, plan.dimensions.hidden)?;
    let joined = add(session, &state, &row)?;
    normalize(session, plan, weights, &joined, "embedding_norm")
}

/// Add the vocabulary projection bias when the checkpoint carries one.
fn vocabulary_bias(
    session: &mut Session,
    weights: &mut dyn Weights,
    values: Vec<f32>,
    vocab: usize,
) -> Result<Vec<f32>> {
    match weights.optional("lm_head.bias")? {
        Some(term) if term.len() == vocab => add(session, &values, &term),
        Some(_) => Err(Error::Invalid("the vocabulary bias width disagrees")),
        None => Ok(values),
    }
}

/// Whether the forward pass requires one canonical tensor, or reads it only
/// when the checkpoint carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// Every step reads this tensor, so a checkpoint without it decodes
    /// nothing.
    Required,
    /// The step reads this tensor when the checkpoint carries it and leaves
    /// the term out otherwise.
    Optional,
}

/// Every canonical tensor name one plan reads, in the order the forward pass
/// reaches them, each paired with whether the pass requires it. A weight
/// source can materialize exactly this list, and a driver can resolve exactly
/// this list against a checkpoint before it opens a device.
pub fn tensor_names(plan: &Plan) -> Vec<(String, Presence)> {
    let d = plan.dimensions;
    let a = plan.architecture;
    let mut names = vec![
        (String::from("embed_tokens"), Presence::Required),
        (String::from("lm_head"), Presence::Required),
    ];
    if a.rotary == Rotary::LearnedAbsolute {
        names.push((String::from("position_embedding"), Presence::Required));
    }
    if a.embedding == EmbeddingJoin::SegmentAndNorm {
        names.push((
            String::from("token_type_embedding"),
            Presence::Required,
        ));
    }
    // The centering normalization carries its offset as part of the operator,
    // and the table names a separate form for the one that leaves the offset
    // out, so a LayerNorm architecture requires every normalization bias.
    let offset = if a.normalization.offsets() {
        Presence::Required
    } else {
        Presence::Optional
    };
    // Per-head normalization answers to its own axis, and the published
    // per-head centering operators carry a weight alone, so a head offset
    // joins the forward pass when the checkpoint carries one.
    let head_offset = Presence::Optional;
    names.push((String::from("lm_head.bias"), Presence::Optional));
    if a.residual == ResidualForm::AltUpPerLayer {
        names.push((String::from("per_layer_embedding"), Presence::Required));
        names.push((
            String::from("per_layer_projection_in.weight"),
            Presence::Required,
        ));
        names.push((
            String::from("per_layer_projection_norm.weight"),
            Presence::Required,
        ));
        for slot in 0..d.altup_inputs.saturating_sub(1) {
            names.push((
                format!("altup_projection.{slot}.weight"),
                Presence::Required,
            ));
            names.push((
                format!("altup_unembed.{slot}.weight"),
                Presence::Required,
            ));
        }
    }
    if a.embedding == EmbeddingJoin::SegmentAndNorm {
        names.push((
            String::from("embedding_norm.weight"),
            Presence::Required,
        ));
        names.push((String::from("embedding_norm.bias"), offset));
    }
    if a.vocabulary_head == VocabularyHead::TransformProjection {
        names.push((
            String::from("head_transform.weight"),
            Presence::Required,
        ));
        names.push((
            String::from("head_transform.bias"),
            Presence::Required,
        ));
    }
    names.push((String::from("final_norm.weight"), Presence::Required));
    names.push((String::from("final_norm.bias"), offset));
    for layer in 0..d.layers {
        let prefix = format!("layers.{layer}");
        let norm = |part: &str, names: &mut Vec<(String, Presence)>| {
            names.push((
                format!("{prefix}.{part}.weight"),
                Presence::Required,
            ));
            names.push((format!("{prefix}.{part}.bias"), offset));
        };
        if !matches!(
            a.residual,
            ResidualForm::PostNorm | ResidualForm::PostNormSum
        ) && plan.mixes(layer).is_some()
        {
            norm("input_norm", &mut names);
        }
        if matches!(
            a.residual,
            ResidualForm::SandwichNorm
                | ResidualForm::PostNorm
                | ResidualForm::PostNormSum
        ) {
            norm("post_attention_norm", &mut names);
        }
        if matches!(
            a.residual,
            ResidualForm::PreNorm
                | ResidualForm::PreNormScaled
                | ResidualForm::SandwichNorm
                | ResidualForm::AltUpPerLayer
                | ResidualForm::ParallelBlockSplitNorm
        ) && plan.branches(layer)
        {
            norm("pre_feedforward_norm", &mut names);
        }
        if matches!(
            a.residual,
            ResidualForm::SandwichNorm
                | ResidualForm::PostNorm
                | ResidualForm::PostNormSum
                | ResidualForm::AltUpPerLayer
        ) {
            norm("post_feedforward_norm", &mut names);
        }
        if a.residual == ResidualForm::AltUpPerLayer {
            for part in [
                "altup.router.weight",
                "altup.router_norm.weight",
                "altup.prediction.weight",
                "altup.correction.weight",
                "altup.output_scale",
                "laurel.down.weight",
                "laurel.up.weight",
                "laurel.norm.weight",
                "per_layer_gate.weight",
                "per_layer_out.weight",
                "per_layer_norm.weight",
            ] {
                names.push((format!("{prefix}.{part}"), Presence::Required));
            }
        }
        match plan.mixes(layer) {
            None => {}
            Some(Mixer::GatedDelta) => {
                for part in [
                    "linear.qkvz.weight",
                    "linear.ba.weight",
                    "linear.conv.weight",
                    "linear.a_log",
                    "linear.dt_bias",
                    "linear.norm.weight",
                    "linear.out.weight",
                ] {
                    names.push((
                        format!("{prefix}.{part}"),
                        Presence::Required,
                    ));
                }
            }
            Some(Mixer::SelectiveScan) => {
                for part in [
                    "scan.in.weight",
                    "scan.conv.weight",
                    "scan.a_log",
                    "scan.d",
                    "scan.dt_bias",
                    "scan.norm.weight",
                    "scan.out.weight",
                ] {
                    names.push((
                        format!("{prefix}.{part}"),
                        Presence::Required,
                    ));
                }
                names.push((
                    format!("{prefix}.scan.conv.bias"),
                    Presence::Optional,
                ));
            }
            Some(Mixer::ShortConv) => {
                for part in [
                    "short_conv.in.weight",
                    "short_conv.kernel.weight",
                    "short_conv.out.weight",
                ] {
                    names.push((
                        format!("{prefix}.{part}"),
                        Presence::Required,
                    ));
                }
                names.push((
                    format!("{prefix}.short_conv.kernel.bias"),
                    Presence::Optional,
                ));
            }
            Some(Mixer::CrossAttention) => {
                for part in [
                    "cross.q_proj.weight",
                    "cross.k_proj.weight",
                    "cross.v_proj.weight",
                    "cross.o_proj.weight",
                    "cross.q_norm.weight",
                    "cross.k_norm.weight",
                    "cross.attention_gate",
                    "cross.branch_gate",
                ] {
                    names.push((
                        format!("{prefix}.{part}"),
                        Presence::Required,
                    ));
                }
            }
            Some(Mixer::Attention) => attention_names(
                plan, layer, &prefix, head_offset, &mut names,
            ),
        }
        if plan.mixes(layer) == Some(Mixer::Attention)
            && a.attention != AttentionShape::GatedRecurrent
        {
            names.push((
                format!("{prefix}.sink"),
                if a.attention_logits == AttentionLogits::Sink {
                    Presence::Required
                } else {
                    Presence::Optional
                },
            ));
        }
        if !plan.branches(layer) {
            continue;
        }
        let kind = plan.branch_kind(layer);
        if plan.routes(layer) {
            names.push((
                format!("{prefix}.router.weight"),
                Presence::Required,
            ));
            if kind.sigmoid_router() && !kind.top_one() {
                names.push((
                    format!("{prefix}.router.bias"),
                    Presence::Required,
                ));
            }
            for expert in 0..d.experts {
                branch_names(
                    a,
                    kind,
                    &format!("{prefix}.expert.{expert}"),
                    &mut names,
                );
            }
            if kind.shared_expert() {
                branch_names(a, kind, &format!("{prefix}.shared"), &mut names);
                names.push((
                    format!("{prefix}.shared_gate"),
                    Presence::Optional,
                ));
            }
        } else {
            branch_names(a, kind, &prefix, &mut names);
        }
    }
    names
}

/// The canonical attention names one softmax-attention block reads.
fn attention_names(
    plan: &Plan,
    layer: usize,
    prefix: &str,
    head_offset: Presence,
    names: &mut Vec<(String, Presence)>,
) {
    let d = plan.dimensions;
    let a = plan.architecture;
    match a.attention {
            AttentionShape::GatedRecurrent => {
                for gate in ["forget", "input", "value", "gate"] {
                    names.push((
                        format!("{prefix}.{gate}.weight"),
                        Presence::Required,
                    ));
                }
            }
            AttentionShape::MultiHeadLatent => {
                let query: &[&str] = if d.query_latent > 0 {
                    &["q_a", "q_a_norm", "q_b"]
                } else {
                    &["q_proj"]
                };
                for part in query.iter().copied().chain([
                    "kv_a",
                    "kv_a_norm",
                    "kv_b_key",
                    "kv_b_value",
                    "k_rope",
                ]) {
                    names.push((
                        format!("{prefix}.{part}.weight"),
                        Presence::Required,
                    ));
                }
                if a.head_norm != HeadNorm::Absent
                    && !a.head_norm.unweighted()
                {
                    names.push((
                        format!("{prefix}.q_norm.weight"),
                        Presence::Required,
                    ));
                    names.push((format!("{prefix}.q_norm.bias"), head_offset));
                }
                names.push((
                    format!("{prefix}.o_proj.weight"),
                    Presence::Required,
                ));
            }
            _ => {
                let keyed = if plan.key_source(layer).is_some() {
                    Presence::Optional
                } else {
                    Presence::Required
                };
                names.push((
                    format!("{prefix}.q_proj.weight"),
                    Presence::Required,
                ));
                for part in ["k_proj", "v_proj"] {
                    names.push((format!("{prefix}.{part}.weight"), keyed));
                }
                names.push((
                    format!("{prefix}.o_proj.weight"),
                    Presence::Required,
                ));
                if plan.gated_attention {
                    names.push((
                        format!("{prefix}.q_gate.weight"),
                        Presence::Required,
                    ));
                }
                if a.projection_bias.attention() {
                    names.push((
                        format!("{prefix}.q_proj.bias"),
                        Presence::Required,
                    ));
                    for part in ["k_proj", "v_proj"] {
                        names.push((format!("{prefix}.{part}.bias"), keyed));
                    }
                }
                if a.projection_bias.everywhere() {
                    names.push((
                        format!("{prefix}.o_proj.bias"),
                        Presence::Required,
                    ));
                }
                if a.head_norm != HeadNorm::Absent
                    && !a.head_norm.unweighted()
                {
                    names.push((
                        format!("{prefix}.q_norm.weight"),
                        Presence::Required,
                    ));
                    names.push((
                        format!("{prefix}.q_norm.bias"),
                        head_offset,
                    ));
                    names.push((format!("{prefix}.k_norm.weight"), keyed));
                    names.push((
                        format!("{prefix}.k_norm.bias"),
                        Presence::Optional,
                    ));
                }
            }
    }
}

/// The canonical names one feed-forward branch reads under `prefix`.
fn branch_names(
    a: &Architecture,
    kind: FeedForward,
    prefix: &str,
    names: &mut Vec<(String, Presence)>,
) {
    let everywhere = a.projection_bias.everywhere();
    names.push((format!("{prefix}.up.weight"), Presence::Required));
    if everywhere {
        names.push((format!("{prefix}.up.bias"), Presence::Required));
    }
    if !kind.ungated() {
        names.push((format!("{prefix}.gate.weight"), Presence::Required));
        if everywhere {
            names.push((format!("{prefix}.gate.bias"), Presence::Required));
        }
    }
    names.push((format!("{prefix}.down.weight"), Presence::Required));
    if everywhere {
        names.push((format!("{prefix}.down.bias"), Presence::Required));
    }
}

/// An incremental decode that keeps every key, value and recurrent state on
/// the host between steps, so each new token contracts against the cache
/// instead of recomputing the prefix. One step performs the same arithmetic
/// the whole-prompt path performs for its final position.
pub struct Decode {
    keys: Vec<Vec<Vec<f32>>>,
    values: Vec<Vec<Vec<f32>>>,
    recurrent: Vec<Vec<f32>>,
    history: Vec<Vec<Vec<f32>>>,
    position: usize,
}

impl Decode {
    /// An empty cache for `layers` layers.
    pub fn new(layers: usize) -> Self {
        Self {
            keys: vec![Vec::new(); layers],
            values: vec![Vec::new(); layers],
            recurrent: vec![Vec::new(); layers],
            history: vec![Vec::new(); layers],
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
        if a.residual == ResidualForm::AltUpPerLayer {
            return self.altup_step(session, plan, weights, token);
        }
        let position = self.position;
        let mut state = weights.embedding(token, d.hidden)?;
        if state.len() != d.hidden {
            return Err(Error::Invalid("embedding row width disagrees"));
        }
        if c.embedding_multiplier != 1.0 {
            state = scale(session, &state, c.embedding_multiplier)?;
        }
        if a.rotary == Rotary::LearnedAbsolute {
            let row = weights.position(position, d.hidden)?;
            state = add(session, &state, &row)?;
        }
        state = embedding_join(session, plan, weights, state)?;
        for layer in 0..d.layers {
            // A cross-attention block reads its keys and values from an
            // image encoder, and a prompt without one leaves the block
            // answering its own input.
            if plan.mixes(layer) == Some(Mixer::CrossAttention)
                && weights.image_states()?.is_none()
            {
                continue;
            }
            let input = match a.residual {
                ResidualForm::PostNorm | ResidualForm::PostNormSum => {
                    state.clone()
                }
                _ if plan.mixes(layer).is_none() => state.clone(),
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
                ResidualForm::PreNorm
                | ResidualForm::PostNormSum
                | ResidualForm::ParallelBlock
                | ResidualForm::ParallelBlockSplitNorm => mixed,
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
                ResidualForm::AltUpPerLayer => {
                    return Err(Error::Invalid(
                        "the alternating-update residual reads its per-layer stream tensors, which this checkpoint contract names elsewhere",
                    ));
                }
            };
            let carried = match a.residual {
                ResidualForm::ParallelBlock
                | ResidualForm::ParallelBlockSplitNorm => state.clone(),
                // The encoder joins the branch output first and normalizes
                // the sum, so one normalization reads the residual.
                ResidualForm::PostNormSum => {
                    let joined = add(session, &state, &attention)?;
                    normalize(
                        session,
                        plan,
                        weights,
                        &joined,
                        &format!("layers.{layer}.post_attention_norm"),
                    )?
                }
                _ => add(session, &state, &attention)?,
            };
            let source = match a.residual {
                ResidualForm::ParallelBlock => input.clone(),
                ResidualForm::ParallelBlockSplitNorm => normalize(
                    session,
                    plan,
                    weights,
                    &state,
                    &format!("layers.{layer}.pre_feedforward_norm"),
                )?,
                ResidualForm::PostNorm | ResidualForm::PostNormSum => {
                    carried.clone()
                }
                _ if !plan.branches(layer) => carried.clone(),
                _ => normalize(
                    session,
                    plan,
                    weights,
                    &carried,
                    &format!("layers.{layer}.pre_feedforward_norm"),
                )?,
            };
            let produced = if plan.branches(layer) {
                feed_forward(session, plan, weights, &source, layer)?
            } else {
                vec![0.0; d.hidden]
            };
            let contribution = match a.residual {
                ResidualForm::PreNorm
                | ResidualForm::PostNormSum
                | ResidualForm::ParallelBlock
                | ResidualForm::ParallelBlockSplitNorm => produced,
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
                ResidualForm::AltUpPerLayer => {
                    return Err(Error::Invalid(
                        "the alternating-update residual reads its per-layer stream tensors, which this checkpoint contract names elsewhere",
                    ));
                }
            };
            state = match a.residual {
                ResidualForm::ParallelBlock
                | ResidualForm::ParallelBlockSplitNorm => {
                    let joined = add(session, &state, &attention)?;
                    add(session, &joined, &contribution)?
                }
                ResidualForm::PostNormSum => {
                    let joined = add(session, &carried, &contribution)?;
                    normalize(
                        session,
                        plan,
                        weights,
                        &joined,
                        &format!("layers.{layer}.post_feedforward_norm"),
                    )?
                }
                _ => add(session, &carried, &contribution)?,
            };
        }
        self.position += 1;
        let transformed = vocabulary_head(session, plan, weights, &state)?;
        let normalized =
            normalize(session, plan, weights, &transformed, "final_norm")?;
        let head = weights.rows("lm_head")?;
        let mut values = project(session, &head, &normalized, d.vocab)?;
        values = vocabulary_bias(session, weights, values, d.vocab)?;
        values = match a.logit_policy {
            LogitPolicy::Plain => values,
            LogitPolicy::Scaled => scale(session, &values, c.logit_scale)?,
            LogitPolicy::TanhSoftCap => {
                soft_cap(session, &values, c.logit_soft_cap)?
            }
        };
        Ok(values)
    }


    /// Consume one token through the alternating-update arrangement, which
    /// carries parallel hidden streams and a gated per-layer input beside the
    /// ordinary block.
    fn altup_step(
        &mut self,
        session: &mut Session,
        plan: &Plan,
        weights: &mut dyn Weights,
        token: usize,
    ) -> Result<Vec<f32>> {
        let d = plan.dimensions;
        let a = plan.architecture;
        let c = plan.constants;
        let position = self.position;
        let mut state = weights.embedding(token, d.hidden)?;
        if state.len() != d.hidden {
            return Err(Error::Invalid("embedding row width disagrees"));
        }
        if c.embedding_multiplier != 1.0 {
            state = scale(session, &state, c.embedding_multiplier)?;
        }
        let inputs =
            per_layer_inputs(session, plan, weights, token, &state)?;
        let mut streams = altup_expand(session, plan, weights, &state)?;
        let folded = brain_float(1.0 / core::f32::consts::SQRT_2);
        for layer in 0..d.layers {
            let prefix = format!("layers.{layer}");
            let predictions =
                altup_predict(session, plan, weights, &streams, &prefix)?;
            let active = predictions
                .first()
                .ok_or(Error::Invalid(
                    "the stream list carries an active stream",
                ))?
                .clone();
            let normalized = normalize(
                session,
                plan,
                weights,
                &active,
                &format!("{prefix}.input_norm"),
            )?;
            let branch =
                laurel(session, plan, weights, &normalized, &prefix)?;
            let mixed = self.mix_step(
                session, plan, weights, &normalized, layer, position,
            )?;
            let attention = normalize(
                session,
                plan,
                weights,
                &mixed,
                &format!("{prefix}.post_attention_norm"),
            )?;
            let gated = add(session, &active, &attention)?;
            let joined = add(session, &gated, &branch)?;
            let joined = scale(session, &joined, folded)?;
            let source = normalize(
                session,
                plan,
                weights,
                &joined,
                &format!("{prefix}.pre_feedforward_norm"),
            )?;
            let produced =
                feed_forward(session, plan, weights, &source, layer)?;
            let contribution = normalize(
                session,
                plan,
                weights,
                &produced,
                &format!("{prefix}.post_feedforward_norm"),
            )?;
            let activated = add(session, &joined, &contribution)?;
            let mut corrected = altup_correct(
                session,
                plan,
                weights,
                &predictions,
                &activated,
                &prefix,
            )?;
            let input = inputs.get(layer).ok_or(Error::Invalid(
                "the per-layer input list is shorter than the stack",
            ))?;
            per_layer_inject(
                session, plan, weights, &mut corrected, input, &prefix,
            )?;
            streams = corrected;
        }
        self.position += 1;
        let state = altup_unembed(session, plan, weights, &streams)?;
        let normalized =
            normalize(session, plan, weights, &state, "final_norm")?;
        let head = weights.rows("lm_head")?;
        let mut values = project(session, &head, &normalized, d.vocab)?;
        values = vocabulary_bias(session, weights, values, d.vocab)?;
        values = match a.logit_policy {
            LogitPolicy::Plain => values,
            LogitPolicy::Scaled => scale(session, &values, c.logit_scale)?,
            LogitPolicy::TanhSoftCap => {
                soft_cap(session, &values, c.logit_soft_cap)?
            }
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
        if layer >= self.recurrent.len() || layer >= self.history.len() {
            return Err(Error::Invalid(
                "a mixer layer leaves the decode cache",
            ));
        }
        // The incremental path runs the mixer the plan names for this layer,
        // carrying the same state the whole-prompt path carries.
        match plan.mixes(layer) {
            Some(Mixer::GatedDelta) => {
                return gated_delta(
                    session,
                    plan,
                    weights,
                    input,
                    layer,
                    &mut self.recurrent[layer],
                    &mut self.history[layer],
                );
            }
            Some(Mixer::SelectiveScan) => {
                return selective_scan(
                    session,
                    plan,
                    weights,
                    input,
                    layer,
                    &mut self.recurrent[layer],
                    &mut self.history[layer],
                );
            }
            Some(Mixer::ShortConv) => {
                return short_conv(
                    session,
                    plan,
                    weights,
                    input,
                    layer,
                    &mut self.history[layer],
                );
            }
            Some(Mixer::CrossAttention) => {
                return Err(Error::Invalid(
                    "a cross-attention block reads its keys and values from the image encoder states, and the image tower reaches no lowering",
                ));
            }
            None => return Ok(vec![0.0; d.hidden]),
            Some(Mixer::Attention) => {}
        }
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
        let shared = plan.key_source(layer);
        let mut query = project_query(session, plan, weights, input, &prefix)?;
        let (mut key, value) = if shared.is_some() {
            (Vec::new(), Vec::new())
        } else if a.attention == AttentionShape::MultiHeadLatent {
            let rows = weights.rows(&format!("{prefix}.kv_a.weight"))?;
            let latent = project(session, &rows, input, d.latent)?;
            // The compressed latent reads a learned per-channel scale before
            // it reaches the key and value projections, and the decoupled
            // rotary key leaves the hidden state unscaled.
            let weight =
                weights.tensor(&format!("{prefix}.kv_a_norm.weight"))?;
            let latent = rms_norm(
                session,
                &latent,
                &weight,
                plan.constants.epsilon,
                false,
            )?;
            let rows = weights.rows(&format!("{prefix}.kv_b_key.weight"))?;
            let nope =
                project(session, &rows, &latent, heads * d.latent_nope())?;
            let rows = weights.rows(&format!("{prefix}.kv_b_value.weight"))?;
            let value = project(session, &rows, &latent, heads * d.value_dim)?;
            let rows = weights.rows(&format!("{prefix}.k_rope.weight"))?;
            let mut shared = project(session, &rows, input, d.rope_dim)?;
            let (cosines, sines) = plan.coefficients(layer, position)?;
            shared = rotate(
                session,
                &shared,
                1,
                d.rope_dim,
                0,
                d.rope_dim,
                &cosines,
                &sines,
                a.rotary.adjacent_pairs(),
            )?;
            // The published head order carries the unrotated block first and
            // the shared rotary vector last.
            let mut key = Vec::with_capacity(heads * d.head_dim);
            for head in 0..heads {
                let start = head * d.latent_nope();
                key.extend_from_slice(&nope[start..start + d.latent_nope()]);
                key.extend_from_slice(&shared);
            }
            (key, value)
        } else {
            let limit = plan.constants.qkv_clip;
            let rows = weights.rows(&format!("{prefix}.k_proj.weight"))?;
            let mut key = project(session, &rows, input, d.key_width())?;
            let rows = weights.rows(&format!("{prefix}.v_proj.weight"))?;
            let mut value = project(session, &rows, input, d.value_width())?;
            // The published fused projection bounds every projected value
            // before the split. The bound is elementwise, so it lands the
            // same on each block the split answers.
            if limit > 0.0 {
                key = clamp(session, &key, -limit, limit)?;
                value = clamp(session, &value, -limit, limit)?;
            }
            value = normalize_value_heads(session, plan, &value, kv)?;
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
            if plan.rotates(layer) {
                let (cosines, sines) = plan.coefficients(layer, position)?;
                key = rotate(
                    session,
                    &key,
                    kv,
                    d.head_dim,
                    0,
                    d.rope_dim,
                    &cosines,
                    &sines,
                    a.rotary.adjacent_pairs(),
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
        if plan.constants.qkv_clip > 0.0 {
            let limit = plan.constants.qkv_clip;
            query = clamp(session, &query, -limit, limit)?;
        }
        query = normalize_heads(
            session,
            plan,
            weights,
            &query,
            heads,
            &format!("{prefix}.q_norm"),
        )?;
        if plan.rotates(layer) {
            let (cosines, sines) = plan.coefficients(layer, position)?;
            // A compressed latent carries the rotary block last inside each
            // query head, so the rotation starts where that block starts.
            let offset = if a.attention == AttentionShape::MultiHeadLatent {
                d.head_dim - d.rope_dim
            } else {
                0
            };
            query = rotate(
                session,
                &query,
                heads,
                d.head_dim,
                offset,
                d.rope_dim,
                &cosines,
                &sines,
                a.rotary.adjacent_pairs(),
            )?;
        }
        // A layer that reaches the score product unrotated reads the
        // published temperature tuning on its query.
        let temperature = plan.query_temperature(layer, position);
        if temperature != 1.0 {
            query = scale(session, &query, temperature)?;
        }
        let cache = shared.unwrap_or(layer);
        if shared.is_none() {
            key.truncate(kv * d.head_dim);
            self.keys[layer].push(key);
            self.values[layer].push(value);
        }
        if cache >= self.keys.len() {
            return Err(Error::Invalid(
                "a shared key layer leaves the decode cache",
            ));
        }
        let cached = self.keys[cache].len();
        let (start, end) = plan.span(layer, position, cached);
        let end = end.min(cached);
        if start >= end {
            return Err(Error::Invalid("the attention span carries no key"));
        }
        let scale_factor = plan.score_scale()?;
        // The sink architecture carries one learned logit per query head, so that
    // read stands with the architecture rather than with the checkpoint.
    let sinks = if a.attention_logits == AttentionLogits::Sink {
        Some(weights.tensor(&format!("{prefix}.sink"))?)
    } else {
        weights.optional(&format!("{prefix}.sink"))?
    };
        let mut context = Vec::with_capacity(heads * d.value_dim);
        for head in 0..heads {
            let source = head / group;
            let slice =
                &query[head * d.head_dim..head * d.head_dim + d.head_dim];
            let mut matrix = Vec::with_capacity((end - start) * d.head_dim);
            for step in start..end {
                let base = source * d.head_dim;
                matrix.extend_from_slice(
                    &self.keys[cache][step][base..base + d.head_dim],
                );
            }
            let raw = contract(session, &matrix, slice, end - start)?;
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
            let mut transposed =
                Vec::with_capacity((end - start) * d.value_dim);
            for entry in 0..d.value_dim {
                for step in start..end {
                    transposed.push(
                        self.values[cache][step][source * d.value_dim + entry],
                    );
                }
            }
            let mixed =
                contract(session, &transposed, used, d.value_dim)?;
            context.extend(mixed);
        }
        if plan.gated_attention {
            let rows = weights.rows(&format!("{prefix}.q_gate.weight"))?;
            let raw = project(session, &rows, input, d.context_width())?;
            let opened = sigmoid(session, &raw)?;
            context = multiply(session, &context, &opened)?;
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
