//! The generation loop: one prefill over the prompt, then one decode step per
//! token, the selection of each token under the template's grammar (greedy,
//! or one draw of the request's `SamplingParams`), and the requested
//! log-probability report of every selected token.

use alloc::{collections::BTreeSet, vec::Vec};

use wasm_direct_core::math::{
    kernel::code,
    op::{self, Tensor, View},
};

use crate::{
    consts::request::TOP_LOGPROBS,
    model::Model,
    request::Sampling,
    response::Finish,
    sampling::{self, Bf16Table, Draws, Sample},
    template::Grammar,
};

/// One generation step.
pub enum Step {
    /// The selected token and its report.
    Token {
        /// The selected token.
        token: usize,
        /// The report, when the request asks for log probabilities.
        sample: Option<Sample>,
    },
    /// What ended the generation.
    Finish(Finish),
}

/// One conversation's decoding state over `model`.
pub struct Generation<'a, M: Model, G> {
    model: &'a M,
    cache: M::Cache,
    /// Positions the cache holds.
    past: usize,
    /// The logits row of the last position run, `[vocab]`.
    logits: Tensor,
    /// The token whose decode step runs before the next selection.
    pending: Option<usize>,
    grammar: Option<G>,
    /// The width of the greedy selection over an open vocabulary.
    extent: usize,
    stops: &'a [usize],
    limit: usize,
    produced: usize,
    /// The report table and the alternatives per token it answers.
    report: Option<(Bf16Table, usize)>,
    /// The selection of every token.
    sampling: Sampling,
    /// The draws of a sampled selection.
    draws: Draws,
    /// The prompt and generated tokens a repetition penalty covers.
    seen: BTreeSet<usize>,
}

/// The last row of `logits` as `[vocab]`.
fn last_row(logits: Tensor) -> Option<Tensor> {
    let width = *logits.sizes().last()?;
    let rows = logits.sizes().iter().product::<usize>() / width;
    if rows == 1 {
        return Some(logits.reshaped(&[width]));
    }
    let mut row = Tensor::empty(code::BF16, &[width]);
    op::copy(
        row.out(),
        logits
            .view()
            .view(&[rows, width])
            .select(0, rows.checked_sub(1)?),
    )
    .ok()?;
    Some(row)
}

/// `torch.argmax(scores, dim=-1)`.
fn argmax(scores: View) -> Option<usize> {
    let mut next_tokens = Tensor::empty(code::I64, &[]);
    op::argmax(next_tokens.out(), scores, &[0], false).ok()?;
    usize::try_from(*next_tokens.integers().first()?).ok()
}

impl<'a, M: Model, G: Grammar> Generation<'a, M, G> {
    /// Runs the whole `prompt` as one step for up to `limit` tokens: the
    /// grammar masks every selection, or the selection covers the first
    /// `extent` tokens; a token of `stops` ends the generation, and
    /// `probabilities` names the alternatives per token of the report.
    pub fn new(
        model: &'a M,
        prompt: &[usize],
        limit: usize,
        grammar: Option<G>,
        extent: usize,
        stops: &'a [usize],
        probabilities: Option<usize>,
    ) -> Option<Self> {
        let mut cache = model.cache(prompt.len().checked_add(limit)?)?;
        let logits = last_row(model.forward(prompt, &mut cache, 0)?)?;
        Some(Self {
            model,
            cache,
            past: prompt.len(),
            logits,
            pending: None,
            grammar,
            extent,
            stops,
            limit,
            produced: 0,
            report: probabilities
                .map(|count| (Bf16Table::allocated(TOP_LOGPROBS), count)),
            sampling: Sampling::greedy(),
            draws: Draws::new(0),
            seen: BTreeSet::new(),
        })
    }

    /// This generation selecting each token by `sampling`: its draws start
    /// at `sampling.seed`, and its repetition penalty covers `prompt`.
    pub fn with_sampling(
        mut self,
        sampling: Sampling,
        prompt: &[usize],
    ) -> Self {
        self.draws = Draws::new(sampling.seed.unwrap_or(0));
        self.seen = if sampling.repetition_penalty == 1.0 {
            BTreeSet::new()
        } else {
            prompt.iter().copied().collect()
        };
        self.sampling = sampling;
        self
    }

    /// Whether the selection is the plain argmax: zero temperature, no
    /// penalty, and no stop token held back.
    fn argmax_only(&self) -> bool {
        sampling::greedy(&self.sampling)
            && self.sampling.repetition_penalty == 1.0
            && self.produced >= self.sampling.min_tokens
    }

    /// `scores.masked_fill(~allowed, -inf)` over the grammar's tokens.
    fn masked(&self, grammar: &G) -> Option<Tensor> {
        let mut allowed = Tensor::empty(code::BOOL8, self.logits.sizes());
        grammar.allowed(allowed.out())?;
        let mut scores = Tensor::empty(code::BF16, self.logits.sizes());
        op::where_scalar_other(
            scores.out(),
            allowed.view(),
            self.logits.view(),
            f64::NEG_INFINITY,
        )
        .ok()?;
        Some(scores)
    }

    /// The token `sampling` takes over the grammar's or the open
    /// vocabulary's scores: stop tokens held back below `min_tokens`, the
    /// repetition penalty on every token seen, then the draw.
    fn drawn(&mut self, masked: Option<&Tensor>) -> Option<usize> {
        let extent = self.extent.min(self.logits.halves().len());
        let row = match masked {
            Some(masked) => masked.halves(),
            None => self.logits.halves().get(..extent)?,
        };
        let mut scores = row
            .iter()
            .map(|&bits| sampling::widened(bits))
            .collect::<Vec<_>>();
        if self.produced < self.sampling.min_tokens {
            for &stop in self.stops {
                if let Some(score) = scores.get_mut(stop) {
                    *score = f32::NEG_INFINITY;
                }
            }
        }
        let penalty = self.sampling.repetition_penalty;
        if penalty != 1.0 {
            for &token in &self.seen {
                if let Some(score) = scores.get_mut(token) {
                    *score = if *score > 0.0 {
                        *score / penalty
                    } else {
                        *score * penalty
                    };
                }
            }
        }
        sampling::draw(&scores, &self.sampling, &mut self.draws)
    }

    /// The next token, or what ends the generation; `None` on a failed
    /// step. The caller stops at the first [`Step::Finish`].
    pub fn step(&mut self) -> Option<Step> {
        if self.produced == self.limit {
            return Some(Step::Finish(Finish::Length));
        }
        if let Some(token) = self.pending.take() {
            let logits = self.model.forward(
                core::slice::from_ref(&token),
                &mut self.cache,
                self.past,
            )?;
            self.logits = last_row(logits)?;
            self.past += 1;
        }
        let argmax_only = self.argmax_only();
        let masked = match &self.grammar {
            Some(grammar) => Some(self.masked(grammar)?),
            None => None,
        };
        let token = if argmax_only {
            match &masked {
                // scores.masked_fill(~allowed, -inf), then torch.argmax.
                Some(scores) => argmax(scores.view())?,
                None => {
                    let extent = self.extent.min(self.logits.halves().len());
                    argmax(View::of(
                        self.logits.halves().get(..extent)?,
                        code::BF16,
                    ))?
                }
            }
        } else {
            self.drawn(masked.as_ref())?
        };
        if self.stops.contains(&token) {
            return Some(Step::Finish(Finish::Stop));
        }
        let extent = self.extent.min(self.logits.halves().len());
        let sample = match (&mut self.report, masked) {
            (Some((table, count)), Some(masked)) => {
                Some(table.report(masked.halves(), token, *count)?)
            }
            (Some((table, count)), None) if argmax_only => Some(table.greedy(
                self.logits.halves(),
                token,
                *count,
                extent,
            )?),
            (Some((table, count)), None) => Some(table.report(
                self.logits.halves().get(..extent)?,
                token,
                *count,
            )?),
            (None, _) => None,
        };
        if self.sampling.repetition_penalty != 1.0 {
            self.seen.insert(token);
        }
        if let Some(grammar) = &mut self.grammar {
            grammar.advance(token);
        }
        self.produced += 1;
        self.pending = Some(token);
        Some(Step::Token { token, sample })
    }
}
