//! The generation loop: one prefill over the prompt, then one decode step per
//! token, greedy selection under the template's grammar, and the requested
//! log-probability report of every selected token.

use wasm_direct_core::math::{
    kernel::code,
    op::{self, Tensor, View},
};

use crate::{
    consts::request::TOP_LOGPROBS,
    model::Model,
    response::Finish,
    sampling::{Bf16Table, Sample},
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
        })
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
        let (token, masked) = match &self.grammar {
            // scores.masked_fill(~allowed, -inf), then torch.argmax.
            Some(grammar) => {
                let mut allowed =
                    Tensor::empty(code::BOOL8, self.logits.sizes());
                grammar.allowed(allowed.out())?;
                let mut scores = Tensor::empty(code::BF16, self.logits.sizes());
                op::where_scalar_other(
                    scores.out(),
                    allowed.view(),
                    self.logits.view(),
                    f64::NEG_INFINITY,
                )
                .ok()?;
                (argmax(scores.view())?, Some(scores))
            }
            None => {
                let extent = self.extent.min(self.logits.halves().len());
                let scores =
                    View::of(self.logits.halves().get(..extent)?, code::BF16);
                (argmax(scores)?, None)
            }
        };
        if self.stops.contains(&token) {
            return Some(Step::Finish(Finish::Stop));
        }
        let sample = match (&mut self.report, masked) {
            (Some((table, count)), Some(masked)) => {
                Some(table.report(masked.halves(), token, *count)?)
            }
            (Some((table, count)), None) => Some(table.greedy(
                self.logits.halves(),
                token,
                *count,
                self.extent.min(self.logits.halves().len()),
            )?),
            (None, _) => None,
        };
        if let Some(grammar) = &mut self.grammar {
            grammar.advance(token);
        }
        self.produced += 1;
        self.pending = Some(token);
        Some(Step::Token { token, sample })
    }
}
