//! The decoder answers the same bits after the contraction moved.
//!
//! Before this crate carried an offload request, every matrix product of the
//! decoder was a call of `wasm_direct_core::math::linear::project_dynamic`
//! and the attention scores were an inline dot product. Both are now one
//! call of `gpt_oss_120b_guest::contraction::contract`, which is the body
//! the request names.
//!
//! [`reference`] below is the decoder as it stood before that move, copied
//! whole and calling `project_dynamic` and the inline dot product. The tests
//! drive it and the current decoder over one checkpoint and one token run,
//! and compare the logits bit for bit with `f32::to_bits`, so a difference
//! of one unit in the last place fails.
//!
//! The checkpoint is built at the published shapes — `VOCAB * WIDTH`
//! embedding and head, thirty-six layers, one hundred and twenty-eight
//! experts each — over buffers the layers share, because every layer reading
//! the same borrowed bytes exercises the same code as every layer reading
//! its own.

use gpt_oss_120b_guest::{
    config::{
        EXPERTS, EXPERT_HIDDEN, HEAD, LAYERS, QUERY_HEADS, VOCAB, WIDTH,
    },
    contraction::{self, BLOCK},
    decoder::{Decode, Expert, KEY_WIDTH, Layer, Model, QUERY_WIDTH},
};
use wasm_direct_core::math::{
    elementary::Portable,
    linear::project_dynamic,
    quantized::Mxfp4,
    weights::{BFloat16, Weights},
};

/// Bytes one MXFP4 block occupies: one shared exponent and thirty-two
/// four-bit values.
const MXFP4_BLOCK_BYTES: usize = 17;
/// Values one MXFP4 block carries.
const MXFP4_BLOCK_ELEMENTS: usize = 32;
/// The exponent byte standing for a scale of one.
const MXFP4_UNIT_EXPONENT: u8 = 127;
/// Tokens the compared decodes reach.
const CONTEXT: usize = 4;

/// One reproducible byte source, so both decoders read one checkpoint and a
/// failure names a checkpoint anyone can rebuild.
struct Source(u64);

impl Source {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// One value in `[-1, 1)`, at the precision the checkpoint carries.
    fn value(&mut self) -> f32 {
        (self.next() % 2000) as f32 / 1000.0 - 1.0
    }

    /// `count` BFloat16 values, as the bytes a checkpoint holds them in.
    fn bfloat16(&mut self, count: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(count * 2);
        for _ in 0..count {
            let value = self.value();
            bytes.extend_from_slice(&((value.to_bits() >> 16) as u16).to_le_bytes());
        }
        bytes
    }

    /// `count` MXFP4 values, as the blocks a checkpoint holds them in.
    fn mxfp4(&mut self, count: usize) -> Vec<u8> {
        let blocks = count / MXFP4_BLOCK_ELEMENTS;
        let mut bytes = Vec::with_capacity(blocks * MXFP4_BLOCK_BYTES);
        for _ in 0..blocks {
            bytes.push(MXFP4_UNIT_EXPONENT);
            for _ in 0..MXFP4_BLOCK_ELEMENTS / 2 {
                bytes.push((self.next() & 0xff) as u8);
            }
        }
        bytes
    }

    /// `count` decoded values, for a norm weight or a bias.
    fn floats(&mut self, count: usize) -> Vec<f32> {
        (0..count).map(|_| self.value()).collect()
    }
}

/// Every borrowed buffer one checkpoint is built over.
struct Storage {
    table: Vec<u8>,
    query: Vec<u8>,
    key: Vec<u8>,
    router: Vec<u8>,
    expert: Vec<u8>,
    norm: Vec<f32>,
    query_bias: Vec<f32>,
    key_bias: Vec<f32>,
    hidden_bias: Vec<f32>,
    sinks: Vec<f32>,
    router_bias: Vec<f32>,
}

impl Storage {
    fn build(seed: u64) -> Self {
        let mut source = Source(seed);
        Self {
            table: source.bfloat16(VOCAB * WIDTH),
            query: source.bfloat16(QUERY_WIDTH * WIDTH),
            key: source.bfloat16(KEY_WIDTH * WIDTH),
            router: source.bfloat16(EXPERTS * WIDTH),
            expert: source.mxfp4(EXPERT_HIDDEN * WIDTH),
            norm: source.floats(WIDTH),
            query_bias: source.floats(QUERY_WIDTH),
            key_bias: source.floats(KEY_WIDTH),
            hidden_bias: source.floats(EXPERT_HIDDEN),
            sinks: source.floats(QUERY_HEADS),
            router_bias: source.floats(EXPERTS),
        }
    }

    /// The decoder these buffers stand for, at the published shapes.
    fn model(&self) -> Model<'_> {
        let mut layers = Vec::with_capacity(LAYERS);
        for _ in 0..LAYERS {
            let mut experts = Vec::with_capacity(EXPERTS);
            for _ in 0..EXPERTS {
                experts.push(Expert {
                    gate: mxfp4(&self.expert),
                    up: mxfp4(&self.expert),
                    down: mxfp4(&self.expert),
                    gate_bias: &self.hidden_bias,
                    up_bias: &self.hidden_bias,
                    down_bias: &self.norm,
                });
            }
            layers.push(Layer {
                input_norm: &self.norm,
                post_attention_norm: &self.norm,
                query: bfloat16(&self.query),
                key: bfloat16(&self.key),
                value: bfloat16(&self.key),
                output: bfloat16(&self.query),
                query_bias: &self.query_bias,
                key_bias: &self.key_bias,
                value_bias: &self.key_bias,
                output_bias: &self.norm,
                sinks: &self.sinks,
                router: bfloat16(&self.router),
                router_bias: &self.router_bias,
                experts,
            });
        }
        Model {
            embedding: bfloat16(&self.table),
            head: bfloat16(&self.table),
            final_norm: &self.norm,
            layers,
        }
    }
}

/// One borrowed BFloat16 tensor.
fn bfloat16(bytes: &[u8]) -> Weights<'_, BFloat16> {
    Weights::new(bytes, BFloat16).expect("the encoding divides")
}

/// One borrowed MXFP4 tensor.
fn mxfp4(bytes: &[u8]) -> Weights<'_, Mxfp4> {
    Weights::new(bytes, Mxfp4).expect("the encoding divides")
}

/// Answers where two logit vectors first differ, by bits.
fn difference(before: &[f32], after: &[f32]) -> Option<(usize, u32, u32)> {
    if before.len() != after.len() {
        return Some((0, before.len() as u32, after.len() as u32));
    }
    before
        .iter()
        .zip(after)
        .enumerate()
        .find(|(_, (left, right))| left.to_bits() != right.to_bits())
        .map(|(index, (left, right))| (index, left.to_bits(), right.to_bits()))
}

#[test]
fn the_decoder_answers_the_same_logits_after_the_contraction_moved() {
    let storage = Storage::build(0x5eed_1234_9abc_def1);
    let model = storage.model();
    assert!(
        model.validate().is_some(),
        "the built checkpoint holds the published shapes",
    );
    let mut before = reference::Decode::new(CONTEXT);
    let mut after = Decode::new(CONTEXT);
    for token in [7_usize, 4096] {
        let produced = before
            .step(&mut Portable, &model, token)
            .expect("the reference decoder answers a step");
        let carried = after
            .step(&mut Portable, &model, token)
            .expect("the current decoder answers a step");
        assert_eq!(
            difference(&produced, &carried),
            None,
            "token {token} at position {} answers different logits",
            after.position(),
        );
        assert_eq!(produced.len(), VOCAB, "one logit per token of vocabulary");
    }
}

#[test]
fn every_projection_shape_the_decoder_uses_answers_the_same_bits() {
    let mut source = Source(0x1357_9bdf_2468_ace0);
    let shapes = [
        ("query", QUERY_WIDTH, WIDTH),
        ("key", KEY_WIDTH, WIDTH),
        ("output", WIDTH, QUERY_WIDTH),
        ("router", EXPERTS, WIDTH),
    ];
    for (name, rows, columns) in shapes {
        let bytes = source.bfloat16(rows * columns);
        let weight = Weights::new(&bytes, BFloat16).expect("the encoding divides");
        let input = source.floats(columns);
        let bias = source.floats(rows);
        for carried in [None, Some(bias.as_slice())] {
            let mut produced = vec![f32::NAN; rows];
            let mut answered = vec![f32::NAN; rows];
            project_dynamic::<BLOCK, _>(&weight, &input, carried, &mut produced)
                .expect("the reference projection answers");
            contraction::project(&weight, &input, carried, &mut answered)
                .expect("the hinted projection answers");
            assert_eq!(
                difference(&produced, &answered),
                None,
                "{name} answers different bits with bias {}",
                carried.is_some(),
            );
        }
    }
}

#[test]
fn every_expert_shape_the_decoder_uses_answers_the_same_bits() {
    let mut source = Source(0x0f1e_2d3c_4b5a_6978);
    let bytes = source.mxfp4(EXPERT_HIDDEN * WIDTH);
    let weight = Weights::new(&bytes, Mxfp4).expect("the encoding divides");
    let input = source.floats(WIDTH);
    let bias = source.floats(EXPERT_HIDDEN);
    let mut produced = vec![f32::NAN; EXPERT_HIDDEN];
    let mut answered = vec![f32::NAN; EXPERT_HIDDEN];
    project_dynamic::<BLOCK, _>(&weight, &input, Some(&bias), &mut produced)
        .expect("the reference projection answers");
    contraction::project(&weight, &input, Some(&bias), &mut answered)
        .expect("the hinted projection answers");
    assert_eq!(
        difference(&produced, &answered),
        None,
        "an MXFP4 expert branch answers different bits",
    );
}

#[test]
fn one_attention_score_answers_the_same_bits_as_the_inline_product() {
    let mut source = Source(0x2222_3333_4444_5555);
    let query = source.floats(HEAD);
    let key = source.floats(HEAD);
    let mut sum = 0.0_f32;
    for (left, right) in query.iter().zip(&key) {
        sum += left * right;
    }
    let mut carried = [0.0_f32];
    contraction::contract(&query, &key, &mut carried)
        .expect("the contraction answers one score");
    assert_eq!(
        sum.to_bits(),
        carried[0].to_bits(),
        "the contracted score differs from the inline product",
    );
}

#[test]
fn a_shape_that_disagrees_answers_nothing_and_writes_nothing() {
    let weights = [1.0_f32, 2.0, 3.0];
    let inputs = [1.0_f32, 1.0];
    let mut sums = [7.0_f32];
    assert_eq!(contraction::contract(&weights, &inputs, &mut sums), None);
    assert_eq!(sums, [7.0], "a refused shape left the output untouched");
}

#[test]
fn the_entry_the_request_is_written_in_answers_the_named_body() {
    let mut source = Source(0x7788_99aa_bbcc_ddee);
    let (rows, columns) = (5, 96);
    let weights = source.floats(rows * columns);
    let inputs = source.floats(columns);
    let mut named = vec![0.0_f32; rows];
    let mut entered = vec![0.0_f32; rows];
    contraction::contract(&weights, &inputs, &mut named)
        .expect("the named body answers");
    contraction::contracted(&weights, &inputs, &mut entered)
        .expect("the entry the request is written in answers");
    assert_eq!(
        difference(&named, &entered),
        None,
        "the request wrote itself into the answer",
    );
}

#[test]
fn a_tile_of_rows_answers_what_the_rows_answer_one_at_a_time() {
    let mut source = Source(0x1122_3344_5566_7788);
    let (rows, columns) = (7, 2880);
    let weights = source.floats(rows * columns);
    let inputs = source.floats(columns);
    let mut tiled = vec![0.0_f32; rows];
    contraction::contract(&weights, &inputs, &mut tiled)
        .expect("the tile answers");
    let mut singly = vec![0.0_f32; rows];
    for row in 0..rows {
        contraction::contract(
            &weights[row * columns..(row + 1) * columns],
            &inputs,
            &mut singly[row..row + 1],
        )
        .expect("one row answers");
    }
    assert_eq!(
        difference(&tiled, &singly),
        None,
        "a tile of rows and the same rows one at a time differ",
    );
}

/// The decoder as it stood before the contraction moved.
///
/// Every line here is the body this crate carried when each projection was a
/// `project_dynamic` call and each attention score was an inline dot
/// product. It reads the same public checkpoint types, so the two decoders
/// differ in nothing but the contraction they reach.
mod reference {
    use gpt_oss_120b_guest::{
        config,
        config::{
            ACTIVE_EXPERTS, EXPERTS, EXPERT_HIDDEN, HEAD, KEY_HEADS, LAYERS,
            QUERY_HEADS, RMS_EPSILON, ROPE_BETA_FAST, ROPE_BETA_SLOW,
            ROPE_FACTOR, ROPE_ORIGINAL_CONTEXT, ROPE_THETA, SCORE_SCALE,
            SLIDING_WINDOW, SWIGLU_ALPHA, SWIGLU_LIMIT, VOCAB, WIDTH,
        },
        decoder::{KEY_WIDTH, Layer, Model, QUERY_WIDTH},
    };
    use wasm_direct_core::math::{
        attention::{KeyValue, KvCache},
        decoder::Math,
        linear::project_dynamic,
        mixture::{Gate, Route, accumulate, clamped_swiglu, select},
        transformer::rms_norm,
    };

    /// Decoded scalars one projection held at a time.
    const BLOCK: usize = 256;
    /// Query heads that share one key head.
    const GROUP: usize = QUERY_HEADS / KEY_HEADS;
    /// The YaRN attention factor the released rotary scaling applies.
    const ROPE_ATTENTION: f32 = 1.0;

    pub struct Decode {
        caches:
            Vec<KvCache<KEY_HEADS, HEAD, f32, Vec<KeyValue<KEY_HEADS, HEAD>>>>,
        position: usize,
        frequencies: Vec<f32>,
    }

    impl Decode {
        pub fn new(context: usize) -> Self {
            let empty = KeyValue {
                key: [[0.0; HEAD]; KEY_HEADS],
                value: [[0.0; HEAD]; KEY_HEADS],
            };
            Self {
                caches: (0..LAYERS)
                    .map(|_| KvCache::new(vec![empty; context]))
                    .collect(),
                position: 0,
                frequencies: Vec::new(),
            }
        }

        fn rotary_frequencies<M: Math>(&mut self, math: &mut M) -> &[f32] {
            if self.frequencies.is_empty() {
                let pairs = HEAD / 2;
                let width = HEAD as f32;
                let low =
                    floor(correction(ROPE_BETA_FAST, width, math)).max(0.0);
                let high = ceiling(correction(ROPE_BETA_SLOW, width, math))
                    .min((pairs - 1) as f32)
                    .max(low + 1.0);
                let mut frequencies = Vec::with_capacity(pairs);
                for pair in 0..pairs {
                    let exponent = 2.0 * pair as f32 / width;
                    let base = 1.0 / math.pow(ROPE_THETA, exponent);
                    let ramp =
                        ((pair as f32 - low) / (high - low)).clamp(0.0, 1.0);
                    let extrapolation = 1.0 - ramp;
                    frequencies.push(
                        base / ROPE_FACTOR * (1.0 - extrapolation)
                            + base * extrapolation,
                    );
                }
                self.frequencies = frequencies;
            }
            &self.frequencies
        }

        pub fn step<M: Math>(
            &mut self,
            math: &mut M,
            model: &Model<'_>,
            token: usize,
        ) -> Option<Vec<f32>> {
            if token >= VOCAB || self.caches.len() != LAYERS {
                return None;
            }
            let position = self.position;
            let mut state = [0.0_f32; WIDTH];
            model.embedding.decode_range(token * WIDTH, &mut state)?;
            let attention_scale = ROPE_ATTENTION;
            for index in 0..LAYERS {
                let layer = &model.layers[index];
                let mut normalized = [0.0_f32; WIDTH];
                let weight: &[f32; WIDTH] = layer.input_norm.try_into().ok()?;
                rms_norm(
                    &state,
                    Some(weight),
                    &mut normalized,
                    RMS_EPSILON,
                    |v| math.sqrt(v),
                )?;
                let mixed = self.attend(
                    math,
                    layer,
                    index,
                    position,
                    &normalized,
                    attention_scale,
                )?;
                for (slot, value) in state.iter_mut().zip(&mixed) {
                    *slot += value;
                }
                let weight: &[f32; WIDTH] =
                    layer.post_attention_norm.try_into().ok()?;
                rms_norm(
                    &state,
                    Some(weight),
                    &mut normalized,
                    RMS_EPSILON,
                    |v| math.sqrt(v),
                )?;
                let produced = self.mix_experts(math, layer, &normalized)?;
                for (slot, value) in state.iter_mut().zip(&produced) {
                    *slot += value;
                }
            }
            let mut normalized = [0.0_f32; WIDTH];
            let weight: &[f32; WIDTH] = model.final_norm.try_into().ok()?;
            rms_norm(&state, Some(weight), &mut normalized, RMS_EPSILON, |v| {
                math.sqrt(v)
            })?;
            let mut logits = vec![0.0_f32; VOCAB];
            project_dynamic::<BLOCK, _>(
                &model.head,
                &normalized,
                None,
                &mut logits,
            )?;
            self.position += 1;
            Some(logits)
        }

        fn attend<M: Math>(
            &mut self,
            math: &mut M,
            layer: &Layer<'_>,
            index: usize,
            position: usize,
            input: &[f32; WIDTH],
            attention_scale: f32,
        ) -> Option<Vec<f32>> {
            let mut query = vec![0.0_f32; QUERY_WIDTH];
            let mut key = vec![0.0_f32; KEY_WIDTH];
            let mut value = vec![0.0_f32; KEY_WIDTH];
            project_dynamic::<BLOCK, _>(
                &layer.query,
                input,
                Some(layer.query_bias),
                &mut query,
            )?;
            project_dynamic::<BLOCK, _>(
                &layer.key,
                input,
                Some(layer.key_bias),
                &mut key,
            )?;
            project_dynamic::<BLOCK, _>(
                &layer.value,
                input,
                Some(layer.value_bias),
                &mut value,
            )?;
            let frequencies: Vec<f32> = self.rotary_frequencies(math).to_vec();
            rotate(
                math,
                &mut query,
                QUERY_HEADS,
                position,
                &frequencies,
                attention_scale,
            )?;
            rotate(
                math,
                &mut key,
                KEY_HEADS,
                position,
                &frequencies,
                attention_scale,
            )?;
            let mut token = KeyValue {
                key: [[0.0; HEAD]; KEY_HEADS],
                value: [[0.0; HEAD]; KEY_HEADS],
            };
            for head in 0..KEY_HEADS {
                token.key[head]
                    .copy_from_slice(&key[head * HEAD..head * HEAD + HEAD]);
                token.value[head]
                    .copy_from_slice(&value[head * HEAD..head * HEAD + HEAD]);
            }
            self.caches[index].push(token)?;
            let cached = self.caches[index].len();
            let start = if config::windowed(index) {
                cached.saturating_sub(SLIDING_WINDOW)
            } else {
                0
            };
            let tokens = &self.caches[index].tokens()[start..];
            let mut context = vec![0.0_f32; QUERY_WIDTH];
            let mut scores = vec![0.0_f32; tokens.len() + 1];
            for head in 0..QUERY_HEADS {
                let source = head / GROUP;
                let slice = &query[head * HEAD..head * HEAD + HEAD];
                for (score, token) in scores.iter_mut().zip(tokens) {
                    let mut sum = 0.0;
                    for (left, right) in slice.iter().zip(&token.key[source]) {
                        sum += left * right;
                    }
                    *score = sum * SCORE_SCALE;
                }
                scores[tokens.len()] = layer.sinks[head];
                let peak = scores
                    .iter()
                    .fold(f32::NEG_INFINITY, |best, value| best.max(*value));
                let mut total = 0.0;
                for score in scores.iter_mut() {
                    *score = math.exp(*score - peak);
                    total += *score;
                }
                if total == 0.0 {
                    return None;
                }
                let slot = &mut context[head * HEAD..head * HEAD + HEAD];
                for (index, token) in tokens.iter().enumerate() {
                    let weight = scores[index] / total;
                    for (out, value) in
                        slot.iter_mut().zip(&token.value[source])
                    {
                        *out += weight * value;
                    }
                }
            }
            let mut projected = vec![0.0_f32; WIDTH];
            project_dynamic::<BLOCK, _>(
                &layer.output,
                &context,
                Some(layer.output_bias),
                &mut projected,
            )?;
            Some(projected)
        }

        fn mix_experts<M: Math>(
            &mut self,
            math: &mut M,
            layer: &Layer<'_>,
            input: &[f32; WIDTH],
        ) -> Option<Vec<f32>> {
            let mut scores = vec![0.0_f32; EXPERTS];
            project_dynamic::<BLOCK, _>(
                &layer.router,
                input,
                Some(layer.router_bias),
                &mut scores,
            )?;
            let mut routes = [Route {
                expert: 0,
                weight: 0.0,
            }; ACTIVE_EXPERTS];
            select(
                math,
                &scores,
                ACTIVE_EXPERTS,
                Gate::SoftmaxAfterSelection,
                &mut routes,
            )?;
            let mut total = vec![0.0_f32; WIDTH];
            let mut gate = vec![0.0_f32; EXPERT_HIDDEN];
            let mut up = vec![0.0_f32; EXPERT_HIDDEN];
            let mut hidden = vec![0.0_f32; EXPERT_HIDDEN];
            let mut output = vec![0.0_f32; WIDTH];
            for route in &routes {
                let expert = layer.experts.get(route.expert)?;
                project_dynamic::<BLOCK, _>(
                    &expert.gate,
                    input,
                    Some(expert.gate_bias),
                    &mut gate,
                )?;
                project_dynamic::<BLOCK, _>(
                    &expert.up,
                    input,
                    Some(expert.up_bias),
                    &mut up,
                )?;
                for ((slot, gate), up) in hidden.iter_mut().zip(&gate).zip(&up)
                {
                    *slot = clamped_swiglu(
                        math,
                        *gate,
                        *up,
                        SWIGLU_ALPHA,
                        SWIGLU_LIMIT,
                    );
                }
                project_dynamic::<BLOCK, _>(
                    &expert.down,
                    &hidden,
                    Some(expert.down_bias),
                    &mut output,
                )?;
                accumulate(&mut total, &output, route.weight)?;
            }
            Some(total)
        }
    }

    fn floor(value: f32) -> f32 {
        let truncated = value as i64 as f32;
        if truncated > value { truncated - 1.0 } else { truncated }
    }

    fn ceiling(value: f32) -> f32 {
        let truncated = value as i64 as f32;
        if truncated < value { truncated + 1.0 } else { truncated }
    }

    fn correction<M: Math>(rotations: f32, width: f32, math: &mut M) -> f32 {
        let wavelength =
            ROPE_ORIGINAL_CONTEXT / (rotations * 2.0 * core::f32::consts::PI);
        width * logarithm(math, wavelength)
            / (2.0 * logarithm(math, ROPE_THETA))
    }

    fn logarithm<M: Math>(math: &mut M, value: f32) -> f32 {
        if value <= 0.0 {
            return f32::NEG_INFINITY;
        }
        let mut estimate = (value.to_bits() >> 23) as f32 - 127.0;
        estimate *= core::f32::consts::LN_2;
        for _ in 0..24 {
            let exponential = math.exp(estimate);
            if exponential == 0.0 {
                break;
            }
            estimate += value / exponential - 1.0;
        }
        estimate
    }

    fn rotate<M: Math>(
        math: &mut M,
        values: &mut [f32],
        heads: usize,
        position: usize,
        frequencies: &[f32],
        attention: f32,
    ) -> Option<()> {
        let pairs = HEAD / 2;
        if values.len() != heads * HEAD || frequencies.len() != pairs {
            return None;
        }
        for head in 0..heads {
            let base = head * HEAD;
            for pair in 0..pairs {
                let (sin, cos) =
                    math.sin_cos(position as f32 * frequencies[pair]);
                let (sin, cos) = (sin * attention, cos * attention);
                let low = values[base + pair];
                let high = values[base + pairs + pair];
                values[base + pair] = low * cos - high * sin;
                values[base + pairs + pair] = high * cos + low * sin;
            }
        }
        Some(())
    }
}
