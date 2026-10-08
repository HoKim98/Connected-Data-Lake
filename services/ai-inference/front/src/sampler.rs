//! Next-token selection over one logits row: greedy, temperature, top-k,
//! top-p, min-p, repetition, presence and frequency penalties, with a
//! seeded generator, and the log-probabilities the API reports.
//!
//! Every pass over the row is one `wasm_direct_core::math::op` operator
//! row, in the order vLLM's sampler takes them: the row widened to binary32
//! (`Convert`), the repetition penalty as `gather`, `where` and `scatter`,
//! the presence and frequency penalties over the output token counts
//! (`index_add`), `argmax` for greedy selection (`Reduce`), and for a random
//! draw the temperature, the stable descending `sort` (`TopK`), the binary32
//! weights `exp(x - max)` (`MapUnary`), their `cumsum` (`Scan`) for top-p and
//! for the inverse-CDF draw, `log_softmax` (`Softmax`) and `topk` for the
//! report.
//! The seeded uniform value of the draw is the one scalar the step reads.

use alloc::vec::Vec;

use wasm_direct_core::{
    math::{
        kernel::code,
        op::{self, View},
    },
    primitive::ShortPrimitive,
};

/// The sampling fields of one request.
#[derive(Clone, Debug)]
pub struct Sampling {
    /// The temperature; zero or below selects greedily.
    pub temperature: f32,
    /// The best tokens a draw keeps; zero keeps every token.
    pub top_k: usize,
    /// The probability share a draw keeps.
    pub top_p: f32,
    /// The probability floor relative to the best token.
    pub min_p: f32,
    /// The repetition penalty.
    pub repetition: f32,
    /// The presence penalty.
    pub presence: f32,
    /// The frequency penalty.
    pub frequency: f32,
    /// The seed of the draw.
    pub seed: Option<u64>,
}

impl Default for Sampling {
    fn default() -> Self {
        Self {
            temperature: 1.0,
            top_k: 0,
            top_p: 1.0,
            min_p: 0.0,
            repetition: 1.0,
            presence: 0.0,
            frequency: 0.0,
            seed: None,
        }
    }
}

/// One logits row in the model's own data type.
pub enum Logits<'a> {
    /// Binary32 logits.
    F32(&'a [f32]),
    /// BF16 logits.
    Bf16(&'a [u16]),
    /// Binary16 logits.
    F16(&'a [u16]),
}

impl Logits<'_> {
    /// How many logits the row holds.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Logits::F32(row) => row.len(),
            Logits::Bf16(row) | Logits::F16(row) => row.len(),
        }
    }

    /// Whether the row holds no logits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The row as an operand in its own encoding.
    #[must_use]
    pub fn view(&self) -> View {
        match self {
            Logits::F32(row) => View::of(row, code::F32),
            Logits::Bf16(row) => View::of(row, code::BF16),
            Logits::F16(row) => View::of(row, code::F16),
        }
    }

    /// The row widened to `f32` (`logits.float()`, one `Convert` row).
    #[must_use]
    pub fn widen(&self) -> Vec<f32> {
        let mut wide: Vec<f32> = op::empty(self.len());
        if op::copy(View::f32_mut(&mut wide), self.view()).is_err() {
            wide.fill(f32::NAN);
        }
        wide
    }
}

/// A seeded xorshift64* generator.
pub struct Random(u64);

impl Random {
    /// A generator seeded with `seed`.
    pub fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15 | 1)
    }

    /// The next 64-bit output.
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A uniform value in [0, 1).
    #[expect(
        clippy::as_conversions,
        reason = "a 53-bit integer converts to binary64 exactly"
    )]
    pub fn uniform(&mut self) -> f64 {
        (self.next() >> 11) as f64 * (1.0 / 9_007_199_254_740_992.0)
    }
}

/// The chosen token, its log-probability and the `top` best alternatives.
#[derive(Clone, Debug)]
pub struct Pick {
    /// The chosen token.
    pub token: u32,
    /// The log probability of the chosen token.
    pub logprob: f32,
    /// The best alternatives and their log probabilities.
    pub top: Vec<(u32, f32)>,
}

/// The binary32 storage of `count` elements a row writes whole.
fn floats(count: usize) -> Vec<f32> {
    op::empty(count)
}

/// The truth-value storage of `count` elements a row writes whole.
fn truths(count: usize) -> Vec<bool> {
    op::empty(count)
}

/// The first index of the largest element of the rank-one `x`
/// (`torch.argmax`).
fn argmax(x: View) -> Option<usize> {
    let mut index = [0_i64; 1];
    op::argmax(
        View::of_mut(&mut index, code::I64).view(&[]),
        x,
        &[0],
        false,
    )
    .ok()?;
    usize::try_from(index[0]).ok()
}

/// The first index whose element `hit` holds true: `argmax` of the truth
/// values, kept where the element it names holds true.
fn first_true(hit: &[bool]) -> Option<usize> {
    let at = argmax(View::of(hit, code::BOOL8))?;
    hit.get(at).copied().unwrap_or(false).then_some(at)
}

/// The token ids of `tokens` inside the row, as the 64-bit index operand.
fn indices(tokens: &[u32], width: usize) -> Vec<i64> {
    tokens
        .iter()
        .filter(|token| token.to_usize() < width)
        .map(|token| i64::from(*token))
        .collect()
}

/// `RepetitionPenaltyLogitsProcessor`: `score = gather(logits, seen)`,
/// `where(score < 0, score * penalty, score / penalty)` scattered back.
fn repetition(logits: &[f32], seen: &[u32], penalty: f32) -> Option<Vec<f32>> {
    let width = logits.len();
    let ids = indices(seen, width);
    let mut out = floats(width);
    if ids.is_empty() {
        op::copy(View::f32_mut(&mut out), View::f32(logits)).ok()?;
        return Some(out);
    }
    let index = View::of(&ids, code::I64);
    let mut score = floats(ids.len());
    op::index_select(View::f32_mut(&mut score), View::f32(logits), 0, index)
        .ok()?;
    let mut negative = truths(ids.len());
    op::lt_scalar(
        View::of_mut(&mut negative, code::BOOL8),
        View::f32(&score),
        0.0,
    )
    .ok()?;
    let mut raised = floats(ids.len());
    op::mul_scalar(
        View::f32_mut(&mut raised),
        View::f32(&score),
        f64::from(penalty),
    )
    .ok()?;
    let mut lowered = floats(ids.len());
    op::div_scalar(
        View::f32_mut(&mut lowered),
        View::f32(&score),
        f64::from(penalty),
    )
    .ok()?;
    let mut penalized = floats(ids.len());
    op::where_(
        View::f32_mut(&mut penalized),
        View::of(&negative, code::BOOL8),
        View::f32(&raised),
        View::f32(&lowered),
    )
    .ok()?;
    op::index_put(
        View::f32_mut(&mut out),
        View::f32(logits),
        0,
        index,
        View::f32(&penalized),
        false,
    )
    .ok()?;
    Some(out)
}

/// vLLM's presence and frequency penalties: the counts of the produced
/// tokens by `index_add`, and each counted logit reduced once by
/// `presence + frequency · count`.
fn occurrence(
    logits: &[f32],
    produced: &[u32],
    presence: f32,
    frequency: f32,
) -> Option<Vec<f32>> {
    let width = logits.len();
    let ids = indices(produced, width);
    let mut counts = floats(width);
    op::full(View::f32_mut(&mut counts), 0.0).ok()?;
    if !ids.is_empty() {
        let mut ones = floats(ids.len());
        op::full(View::f32_mut(&mut ones), 1.0).ok()?;
        op::index_add(
            View::f32_mut(&mut counts),
            0,
            View::of(&ids, code::I64),
            View::f32(&ones),
        )
        .ok()?;
    }
    let mut scaled = floats(width);
    op::mul_scalar(
        View::f32_mut(&mut scaled),
        View::f32(&counts),
        f64::from(frequency),
    )
    .ok()?;
    let mut amount = floats(width);
    op::add_scalar(
        View::f32_mut(&mut amount),
        View::f32(&scaled),
        f64::from(presence),
        1.0,
    )
    .ok()?;
    let mut present = truths(width);
    op::gt_scalar(
        View::of_mut(&mut present, code::BOOL8),
        View::f32(&counts),
        0.0,
    )
    .ok()?;
    let mut applied = floats(width);
    op::where_scalar_other(
        View::f32_mut(&mut applied),
        View::of(&present, code::BOOL8),
        View::f32(&amount),
        0.0,
    )
    .ok()?;
    let mut out = floats(width);
    op::sub(
        View::f32_mut(&mut out),
        View::f32(logits),
        View::f32(&applied),
        1.0,
    )
    .ok()?;
    Some(out)
}

/// The sum of `values` in ascending order (accumulated in binary64, narrowed
/// once into binary32).
fn total(values: &[f32]) -> Option<f32> {
    let mut held = [0.0_f32; 1];
    op::sum(
        View::f32_mut(&mut held).view(&[]),
        View::f32(values),
        &[0],
        false,
    )
    .ok()?;
    Some(held[0])
}

/// The random draw in binary32 (vLLM's sampler, the vector units' width):
/// temperature, the stable descending order, top-k, the weights
/// `exp(x - max)`, top-p over their running share, min-p, and the
/// inverse-CDF position of `uniform · total` in their running sum.
fn draw(
    logits: &[f32],
    sampling: &Sampling,
    random: &mut Random,
) -> Option<usize> {
    let width = logits.len();
    let mut scaled = floats(width);
    op::div_scalar(
        View::f32_mut(&mut scaled),
        View::f32(logits),
        f64::from(sampling.temperature),
    )
    .ok()?;
    let mut sorted = floats(width);
    let mut order: Vec<i64> = op::empty(width);
    op::sort(
        View::f32_mut(&mut sorted),
        View::of_mut(&mut order, code::I64),
        View::f32(&scaled),
        0,
        true,
    )
    .ok()?;
    let count = if sampling.top_k > 0 {
        sampling.top_k.min(width)
    } else {
        width
    };
    let top_value = *sorted.first()?;
    let mut shifted = floats(count);
    op::sub_scalar(
        View::f32_mut(&mut shifted),
        View::f32(&sorted[..count]),
        f64::from(top_value),
        1.0,
    )
    .ok()?;
    let mut weights = floats(count);
    op::exp(View::f32_mut(&mut weights), View::f32(&shifted)).ok()?;
    let mut kept = count;
    if sampling.top_p < 1.0 {
        let sum = total(&weights)?;
        let mut shares = floats(count);
        op::div_scalar(
            View::f32_mut(&mut shares),
            View::f32(&weights),
            f64::from(sum),
        )
        .ok()?;
        let mut running = floats(count);
        op::cumsum(View::f32_mut(&mut running), View::f32(&shares), 0).ok()?;
        let mut reached = truths(count);
        op::ge_scalar(
            View::of_mut(&mut reached, code::BOOL8),
            View::f32(&running),
            f64::from(sampling.top_p),
        )
        .ok()?;
        if let Some(at) = first_true(&reached) {
            kept = at + 1;
        }
    }
    if sampling.min_p > 0.0 {
        let floor = f64::from(sampling.min_p) * f64::from(weights[0]);
        let mut above = truths(count);
        op::ge_scalar(
            View::of_mut(&mut above, code::BOOL8),
            View::f32(&weights),
            floor,
        )
        .ok()?;
        let mut held = [0_i64; 1];
        op::sum(
            View::of_mut(&mut held, code::I64).view(&[]),
            View::of(&above, code::BOOL8),
            &[0],
            false,
        )
        .ok()?;
        kept = kept.min(usize::try_from(held[0]).ok()?.max(1));
    }
    let target = random.uniform() * f64::from(total(&weights[..kept])?);
    let mut running = floats(kept);
    op::cumsum(View::f32_mut(&mut running), View::f32(&weights[..kept]), 0)
        .ok()?;
    let mut passed = truths(kept);
    op::gt_scalar(
        View::of_mut(&mut passed, code::BOOL8),
        View::f32(&running),
        target,
    )
    .ok()?;
    let at = first_true(&passed).unwrap_or(kept - 1);
    usize::try_from(order[at]).ok()
}

/// `log_softmax` of the raw row: the selected token's entry and the `top`
/// best entries (`topk`, ties to the lower index).
fn report_of(
    raw: &[f32],
    token: usize,
    top: usize,
) -> Option<(f32, Vec<(u32, f32)>)> {
    let width = raw.len();
    let mut logprobs = floats(width);
    op::softmax(View::f32_mut(&mut logprobs), View::f32(raw), 0, true).ok()?;
    let mut best = Vec::new();
    let count = top.min(width);
    if count > 0 {
        let mut values = floats(count);
        let mut at: Vec<i64> = op::empty(count);
        op::topk(
            View::f32_mut(&mut values),
            View::of_mut(&mut at, code::I64),
            View::f32(&logprobs),
            count,
            0,
            true,
        )
        .ok()?;
        best = at
            .iter()
            .zip(&values)
            .map(|(&index, &value)| Some((u32::try_from(index).ok()?, value)))
            .collect::<Option<_>>()?;
    }
    Some((*logprobs.get(token)?, best))
}

/// Selects the next token from `row`; `seen` lists the prompt and the
/// tokens produced so far, `produced` the produced ones alone.
pub fn pick(
    row: &Logits<'_>,
    sampling: &Sampling,
    seen: &[u32],
    produced: &[u32],
    random: &mut Random,
    top: usize,
    report: bool,
) -> Pick {
    let raw = row.widen();
    let mut held = None;
    if sampling.repetition != 1.0 {
        held = repetition(&raw, seen, sampling.repetition);
    }
    if sampling.presence != 0.0 || sampling.frequency != 0.0 {
        held = occurrence(
            held.as_deref().unwrap_or(&raw),
            produced,
            sampling.presence,
            sampling.frequency,
        );
    }
    let logits = held.as_deref().unwrap_or(&raw);
    let token = if sampling.temperature <= 0.0 || sampling.top_k == 1 {
        argmax(View::f32(logits))
    } else {
        draw(logits, sampling, random)
    }
    .unwrap_or(0);
    let (logprob, top) = if report || top > 0 {
        report_of(&raw, token, top).unwrap_or((0.0, Vec::new()))
    } else {
        (0.0, Vec::new())
    };
    Pick {
        token: u32::try_from(token).unwrap_or(u32::MAX),
        logprob,
        top,
    }
}
