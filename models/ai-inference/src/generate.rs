//! Source coordinates of the line notes: the furiosa-llm 2026.3.0 serving
//! code the generation follows.
//! COMPLETIONS = furiosa_llm/server/serving_completions.py.
//! PARAMS = furiosa_llm/sampling_params.py.
//! LOGITS = furiosa/models/core/layers/logits_processor.py.
//! Q2 = furiosa/models/language/architecture/qwen2.py.
//!
//! The second line of each note names where the call runs: `CPU` is the
//! host, which selects every token as the official host sampler does, and
//! `RNGD` names the model call whose stage the card runs (the notes of each
//! model's `model.rs`).

//! The generation loop: one prefill over the prompt, then one decode step per
//! token, the selection of each token under the template's grammar (greedy,
//! or one draw of the request's `SamplingParams`), and the requested
//! log-probability report of every selected token.

use alloc::{collections::BTreeSet, vec::Vec};

use wasm_direct_core::math::dense::{Operand, consts::Code};

use crate::{
    consts::request::TOP_LOGPROBS,
    layer,
    model::Model,
    request::Sampling,
    response::Finish,
    sampling::{self, Bf16Table, Draws, Sample},
    template::Grammar,
    tensor::{self, Layout, Tensor},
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
    // LOGITS:106 logits[..., : self.org_vocab_size]  (the vocabulary)
    // CPU: the last extent.
    let width = *logits.sizes().last()?;
    // Q2:600 model_output[:, -1:, :]  (the rows of the logits)
    // CPU: the product of the extents.
    let rows = logits.sizes().iter().product::<usize>() / width;
    if rows == 1 {
        // Q2:600 the logits of the last position
        // CPU: view metadata.
        return Some(logits.reshaped(&[width]));
    }
    // Q2:600 the logits of the last position
    // CPU: allocation of the row.
    let mut row = Tensor::empty(Code::Bf16, &[width]);
    // Q2:600 the logits of the last position
    // CPU: one copy row of the host.
    tensor::copy(
        // Q2:600 the logits row  (the output)
        // CPU: the output view.
        row.out(),
        // Q2:600 logits  ([rows, vocab])
        // CPU: view metadata.
        logits
            // Q2:600 logits  ([rows, vocab])
            // CPU: the view of the logits.
            .view()
            // Q2:600 logits  ([rows, vocab])
            // CPU: the rows and the vocabulary width.
            .view(&[rows, width])
            // Q2:600 the last row
            // CPU: view metadata.
            .select(0, rows.checked_sub(1)?),
    )
    // Q2:600 the logits of the last position
    // CPU: the call's answer.
    .ok()?;
    // Q2:600 return self.compute_logits(model_output)
    Some(row)
}

/// `torch.argmax(scores, dim=-1)`.
fn argmax(scores: Operand) -> Option<usize> {
    // PARAMS:121 Zero means greedy sampling.  (torch.argmax)
    // CPU: allocation of the token id.
    let mut next_tokens = Tensor::empty(Code::I64, &[]);
    // PARAMS:121 Zero means greedy sampling.  (torch.argmax)
    // CPU: one argmax row of the host over the vocabulary.
    tensor::argmax(next_tokens.out(), scores, &[0]).ok()?;
    // PARAMS:121 the greedy token id
    // CPU: one conversion.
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
        // COMPLETIONS:114 self.async_llm_engine.generate(prompt, ...)
        // CPU: the KV cache of the request, notes in each model.rs.
        let mut cache = model.cache(prompt.len().checked_add(limit)?)?;
        // COMPLETIONS:114 self.async_llm_engine.generate(prompt, ...)
        // CPU: the I64 tensor of the prompt ids.
        let input_ids = layer::input_ids(prompt)?;
        // COMPLETIONS:114 self.async_llm_engine.generate(prompt, ...)
        // RNGD: the prefill stage of the model, notes in each model.rs.
        let logits =
            last_row(model.forward(input_ids.view(), &mut cache, 0)?)?;
        // COMPLETIONS:114 self.async_llm_engine.generate(...)  (its state)
        // CPU: the generation state of one request.
        Some(Self {
            // COMPLETIONS:114 self.async_llm_engine  (the served model)
            // CPU: a borrow of the model.
            model,
            cache,
            // COMPLETIONS:99 prompt_tokens=len(tokens_prompt[...])
            // CPU: the positions the cache holds.
            past: prompt.len(),
            logits,
            pending: None,
            grammar,
            extent,
            stops,
            limit,
            produced: 0,
            // PARAMS:149 logprobs: Number of log probabilities to return ...
            // CPU: the report table of the request.
            report: probabilities
                // PARAMS:149 logprobs  (the alternatives per token)
                // CPU: allocation of the report table.
                .map(|count| (Bf16Table::allocated(TOP_LOGPROBS), count)),
            // PARAMS:121 Zero means greedy sampling.
            // CPU: the greedy policy.
            sampling: Sampling::greedy(),
            // PARAMS:105 SamplingParams  (the seed of the draws)
            // CPU: the draw state.
            draws: Draws::new(0),
            // PARAMS:115 repetition_penalty  (the tokens it covers)
            // CPU: an empty set.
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
        // PARAMS:105 SamplingParams  (seed)
        // CPU: the draw state from the seed.
        self.draws = Draws::new(sampling.seed.unwrap_or(0));
        self.seen = if sampling.repetition_penalty == 1.0 {
            // PARAMS:115 repetition_penalty  (1.0 keeps the set empty)
            // CPU: an empty set.
            BTreeSet::new()
        } else {
            // PARAMS:116 they appear in the prompt and the generated text
            // CPU: the prompt's tokens.
            prompt.iter().copied().collect()
        };
        self.sampling = sampling;
        self
    }

    /// Whether the selection is the plain argmax: zero temperature, no
    /// penalty, and no stop token held back.
    fn argmax_only(&self) -> bool {
        // PARAMS:121 Zero means greedy sampling.; PARAMS:146 min_tokens
        // CPU: three comparisons.
        sampling::greedy(&self.sampling)
            && self.sampling.repetition_penalty == 1.0
            && self.produced >= self.sampling.min_tokens
    }

    /// `scores.masked_fill(~allowed, -inf)` over the grammar's tokens.
    fn masked(&self, grammar: &G) -> Option<Tensor> {
        // PARAMS:38 StructuredOutputsParams  (the allowed tokens)
        // CPU: allocation of the Bool8 mask.
        let mut allowed = Tensor::empty(Code::Bool8, self.logits.sizes());
        // PARAMS:39 One of these fields will be used to build a logit ...
        // CPU: the grammar writes the mask.
        grammar.allowed(allowed.out())?;
        // PARAMS:39 a logit processor  (masked scores)
        // CPU: allocation of the scores.
        let mut scores = Tensor::empty(Code::Bf16, self.logits.sizes());
        // PARAMS:39 a logit processor: scores.masked_fill(~allowed, -inf)
        // CPU: one select row of the host.
        tensor::where_scalar_other(
            // PARAMS:39 the masked scores  (the output)
            // CPU: the output view.
            scores.out(),
            // PARAMS:39 the allowed tokens
            // CPU: a view of the mask.
            allowed.view(),
            // LOGITS:106 logits
            // CPU: a view of the logits.
            self.logits.view(),
            f64::NEG_INFINITY,
        )
        // PARAMS:39 the masked scores
        // CPU: the call's answer.
        .ok()?;
        // PARAMS:39 the masked scores
        Some(scores)
    }

    /// The token `sampling` takes over the grammar's or the open
    /// vocabulary's scores: stop tokens held back below `min_tokens`, the
    /// repetition penalty on every token seen, then the draw.
    fn drawn(&mut self, masked: Option<&Tensor>) -> Option<usize> {
        // PARAMS:105 SamplingParams  (the scores the policy reads)
        // CPU: the width of the open vocabulary.
        let extent = self.extent.min(self.logits.halves().len());
        let row = match masked {
            // PARAMS:39 the masked scores
            // CPU: the BF16 scores.
            Some(masked) => masked.halves(),
            // LOGITS:106 logits[..., : self.org_vocab_size]
            // CPU: the BF16 scores.
            None => self.logits.halves().get(..extent)?,
        };
        // PARAMS:105 SamplingParams  (FP32 scores)
        // CPU: one widening per score.
        let mut scores = row
            // PARAMS:105 SamplingParams  (FP32 scores)
            // CPU: each score.
            .iter()
            // PARAMS:105 SamplingParams  (FP32 scores)
            // CPU: one widening per score.
            .map(|&bits| sampling::widened(bits))
            .collect::<Vec<_>>();
        if self.produced < self.sampling.min_tokens {
            for &stop in self.stops {
                // PARAMS:146 min_tokens ... before EOS or stop_token_ids
                // CPU: one store per stop token.
                if let Some(score) = scores.get_mut(stop) {
                    *score = f32::NEG_INFINITY;
                }
            }
        }
        let penalty = self.sampling.repetition_penalty;
        if penalty != 1.0 {
            for &token in &self.seen {
                // PARAMS:115 repetition_penalty: Float that penalizes ...
                // CPU: one divide or multiply per seen token.
                if let Some(score) = scores.get_mut(token) {
                    *score = if *score > 0.0 {
                        *score / penalty
                    } else {
                        *score * penalty
                    };
                }
            }
        }
        // PARAMS:119 temperature, PARAMS:122 top_p, PARAMS:124 top_k
        // CPU: the draw, notes in sampling.rs.
        sampling::draw(&scores, &self.sampling, &mut self.draws)
    }

    /// The next token, or what ends the generation; `None` on a failed
    /// step. The caller stops at the first [`Step::Finish`].
    pub fn step(&mut self) -> Option<Step> {
        if self.produced == self.limit {
            // PARAMS:144 max_tokens: Maximum number of tokens to generate
            // CPU: the finish reason length.
            return Some(Step::Finish(Finish::Length));
        }
        // COMPLETIONS:161 async for prompt_idx, output in result_generator:
        // CPU: the decode step of the pending token.
        if let Some(token) = self.pending.take() {
            // COMPLETIONS:114 the one input id of the decode step
            // CPU: the I64 tensor of one token.
            let input_ids = layer::input_ids(core::slice::from_ref(&token))?;
            // COMPLETIONS:114 self.async_llm_engine.generate(...)  (one decode)
            // RNGD: the decode stage of the model, notes in each model.rs.
            let logits = self.model.forward(
                input_ids.view(),
                &mut self.cache,
                self.past,
            )?;
            // Q2:600 the logits of the last position
            // CPU: view metadata, rows == 1.
            self.logits = last_row(logits)?;
            self.past += 1;
        }
        // PARAMS:121 Zero means greedy sampling.
        // CPU: three comparisons.
        let argmax_only = self.argmax_only();
        let masked = match &self.grammar {
            // PARAMS:39 a logit processor  (the grammar's mask)
            // CPU: one select row of the host.
            Some(grammar) => Some(self.masked(grammar)?),
            None => None,
        };
        // PARAMS:149 logprobs  (of the greedy token)
        // CPU: the report the greedy scan answers with its token.
        let mut picked = None;
        let token = if argmax_only {
            match (&masked, &mut self.report) {
                // PARAMS:121 greedy over the masked scores  (torch.argmax)
                // CPU: one argmax row of the host.
                (Some(scores), _) => argmax(scores.view())?,
                (None, Some((table, count))) => {
                    // LOGITS:106 logits[..., : self.org_vocab_size]
                    // CPU: the width of the open vocabulary.
                    let extent = self.extent.min(self.logits.halves().len());
                    // PARAMS:121 Zero means greedy sampling.; PARAMS:149
                    // CPU: one scan of the host for the argmax and the report.
                    match table.greedy(self.logits.halves(), *count, extent) {
                        Some((token, sample)) => {
                            picked = Some(sample);
                            token
                        }
                        // PARAMS:121 Zero means greedy sampling.  (argmax)
                        // CPU: one argmax row of the host, the report at None.
                        None => argmax(Operand::of(
                            // LOGITS:106 logits[..., : self.org_vocab_size]
                            // CPU: a view of the BF16 logits.
                            self.logits.halves().get(..extent)?,
                            Code::Bf16,
                        ))?,
                    }
                }
                (None, None) => {
                    // LOGITS:106 logits[..., : self.org_vocab_size]
                    // CPU: the width of the open vocabulary.
                    let extent = self.extent.min(self.logits.halves().len());
                    // PARAMS:121 Zero means greedy sampling.  (torch.argmax)
                    // CPU: one argmax row of the host.
                    argmax(Operand::of(
                        // LOGITS:106 logits[..., : self.org_vocab_size]
                        // CPU: a view of the BF16 logits.
                        self.logits.halves().get(..extent)?,
                        Code::Bf16,
                    ))?
                }
            }
        } else {
            // PARAMS:119 temperature  (a draw of the request's policy)
            // CPU: the draw, notes in sampling.rs.
            self.drawn(masked.as_ref())?
        };
        // PARAMS:129 stop_token_ids: Token IDs that stop the generation
        // CPU: one search of the stop tokens.
        if self.stops.contains(&token) {
            // PARAMS:129 stop_token_ids  (the finish reason stop)
            return Some(Step::Finish(Finish::Stop));
        }
        // LOGITS:106 logits[..., : self.org_vocab_size]
        // CPU: the width of the open vocabulary.
        let extent = self.extent.min(self.logits.halves().len());
        let sample = match (&mut self.report, masked) {
            (Some((table, count)), Some(masked)) => {
                // PARAMS:149 logprobs  (over the masked scores)
                // CPU: the log-probability report, notes in sampling.rs.
                Some(table.report(masked.halves(), token, *count)?)
            }
            // PARAMS:149 logprobs  (of the greedy token)
            // CPU: the report of the greedy scan, notes in sampling.rs.
            (Some(_), None) if argmax_only => Some(picked?),
            // PARAMS:149 logprobs  (of a drawn token)
            // CPU: the log-probability report, notes in sampling.rs.
            (Some((table, count)), None) => Some(table.report(
                // LOGITS:106 logits[..., : self.org_vocab_size]
                // CPU: the BF16 logits.
                self.logits.halves().get(..extent)?,
                token,
                *count,
            )?),
            (None, _) => None,
        };
        if self.sampling.repetition_penalty != 1.0 {
            // PARAMS:116 the generated text so far
            // CPU: one set insertion.
            self.seen.insert(token);
        }
        if let Some(grammar) = &mut self.grammar {
            // PARAMS:39 the grammar's next state
            // CPU: the grammar advances by the token.
            grammar.advance(token);
        }
        self.produced += 1;
        // COMPLETIONS:161 async for prompt_idx, output in result_generator:
        // CPU: the token whose decode step runs next.
        self.pending = Some(token);
        // COMPLETIONS:161 async for prompt_idx, output in result_generator:
        // CPU: the step's token and report.
        Some(Step::Token { token, sample })
    }
}
