//! 원문 별칭: COMPLETIONS=furiosa_llm/server/serving_completions.py,
//! PARAMS=furiosa_llm/sampling_params.py, BACKEND=furiosa/models/core/attention/backends/llm.py.
//! SDK 2026.3.0의 NPU 패치본을 사용한다. NATIVE3는 같은 SDK의
//! furiosa/llm_native.cpython-312-x86_64-linux-gnu.so 가상주소다.
//! Python이 공개한 정책과 Rust 저장공간·상태 어댑터를 구분한다.
//! NPU 채택은 해당 실행의 stage·bucket에 따른다. 명령 기능·전체 출력·성능은 각각 판정한다.
//! 공식 host sampler의 CPU 명령은 RNGD 텐서 명령과 구분한다.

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
    // 원문 NATIVE3:0x27f4cb9-0x27f4cfd의 마지막 logits 행 선택.
    // CPU: 형상·소유권 어댑터; copy가 stage에 포함되면 RNGD DMA_W→WAIT.
    let width = *logits.sizes().last()?;
    // 원문 NATIVE3:0x27f4cb9-0x27f4cfd의 마지막 logits 행 선택.
    // CPU: 형상·소유권 어댑터; copy가 stage에 포함되면 RNGD DMA_W→WAIT.
    let rows = logits.sizes().iter().product::<usize>() / width;
    if rows == 1 {
        // 원문 NATIVE3:0x27f4cb9-0x27f4cfd의 마지막 logits 행 선택.
        // CPU: 형상·소유권 어댑터; copy가 stage에 포함되면 RNGD DMA_W→WAIT.
        return Some(logits.reshaped(&[width]));
    }
    // 원문 NATIVE3:0x27f4cb9-0x27f4cfd의 마지막 logits 행 선택.
    // CPU: 형상·소유권 어댑터; copy가 stage에 포함되면 RNGD DMA_W→WAIT.
    let mut row = Tensor::empty(code::BF16, &[width]);
    // 원문 NATIVE3:0x27f4cb9-0x27f4cfd의 마지막 logits 행 선택.
    // CPU: 형상·소유권 어댑터; copy가 stage에 포함되면 RNGD DMA_W→WAIT.
    op::copy(
        // 원문 NATIVE3:0x27f4cb9-0x27f4cfd의 마지막 logits 행 선택.
        // CPU: 형상·소유권 어댑터; copy가 stage에 포함되면 RNGD DMA_W→WAIT.
        row.out(),
        // 원문 NATIVE3:0x27f4cb9-0x27f4cfd의 마지막 logits 행 선택.
        // CPU: 형상·소유권 어댑터; copy가 stage에 포함되면 RNGD DMA_W→WAIT.
        logits
            .view()
            .view(&[rows, width])
            // 원문 NATIVE3:0x27f4cb9-0x27f4cfd의 마지막 logits 행 선택.
            // CPU: 형상·소유권 어댑터; copy가 stage에 포함되면 RNGD DMA_W→WAIT.
            .select(0, rows.checked_sub(1)?),
    )
    .ok()?;
    // 원문 NATIVE3:0x27f4cb9-0x27f4cfd의 마지막 logits 행 선택.
    // CPU: 형상·소유권 어댑터; copy가 stage에 포함되면 RNGD DMA_W→WAIT.
    Some(row)
}

/// `torch.argmax(scores, dim=-1)`.
fn argmax(scores: View) -> Option<usize> {
    // 원문 PARAMS:119-121의 temperature=0 선택 정책; Rust BF16 선택 어댑터.
    // CPU: 최초 최댓값 선택. NPU 경로의 채택·명령은 실행 stage에 기록한다.
    let mut next_tokens = Tensor::empty(code::I64, &[]);
    // 원문 PARAMS:119-121의 temperature=0 선택 정책; Rust BF16 선택 어댑터.
    // CPU: 최초 최댓값 선택. NPU 경로의 채택·명령은 실행 stage에 기록한다.
    op::argmax(next_tokens.out(), scores, &[0], false).ok()?;
    // 원문 PARAMS:119-121의 temperature=0 선택 정책; Rust BF16 선택 어댑터.
    // CPU: 최초 최댓값 선택. NPU 경로의 채택·명령은 실행 stage에 기록한다.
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
        // 원문 COMPLETIONS:97-114의 generate 진입; BACKEND:324-348의 KV 구성.
        // CPU: 요청 상태 구성; model.forward의 텐서 명령은 각 model.rs에 대응한다.
        let mut cache = model.cache(prompt.len().checked_add(limit)?)?;
        // 원문 COMPLETIONS:114의 native generate; 호출 모델의 Python forward 좌표는 model.rs.
        // CPU 호출→채택된 RNGD stage의 DMA_W/LOADSFR/EXEC/WAIT; 반환 logits를 다음 선택에 쓴다.
        let logits = last_row(model.forward(prompt, &mut cache, 0)?)?;
        // 원문 COMPLETIONS:97-114의 generate 진입; BACKEND:324-348의 KV 구성.
        // CPU: 요청 상태 구성; model.forward의 텐서 명령은 각 model.rs에 대응한다.
        Some(Self {
            // 원문 COMPLETIONS:97-114의 native 생성 상태; 빌린 모델 참조는 Rust 수명 어댑터.
            // CPU: run 3781755 stage-00007의 borrowed [0,312,1,0]으로 NPU 반환 뒤 guest 주소를 연결한다.
            model,
            cache,
            // 원문 COMPLETIONS:97-114의 generate 진입; BACKEND:324-348의 KV 구성.
            // CPU: 요청 상태 구성; model.forward의 텐서 명령은 각 model.rs에 대응한다.
            past: prompt.len(),
            logits,
            pending: None,
            grammar,
            extent,
            stops,
            limit,
            produced: 0,
            // 원문 COMPLETIONS:97-114의 generate 진입; BACKEND:324-348의 KV 구성.
            // CPU: 요청 상태 구성; model.forward의 텐서 명령은 각 model.rs에 대응한다.
            report: probabilities
                // 원문 COMPLETIONS:97-114의 generate 진입; BACKEND:324-348의 KV 구성.
                // CPU: 요청 상태 구성; model.forward의 텐서 명령은 각 model.rs에 대응한다.
                .map(|count| (Bf16Table::allocated(TOP_LOGPROBS), count)),
            // 원문 COMPLETIONS:97-114의 generate 진입; BACKEND:324-348의 KV 구성.
            // CPU: 요청 상태 구성; model.forward의 텐서 명령은 각 model.rs에 대응한다.
            sampling: Sampling::greedy(),
            // 원문 COMPLETIONS:97-114의 generate 진입; BACKEND:324-348의 KV 구성.
            // CPU: 요청 상태 구성; model.forward의 텐서 명령은 각 model.rs에 대응한다.
            draws: Draws::new(0),
            // 원문 COMPLETIONS:97-114의 generate 진입; BACKEND:324-348의 KV 구성.
            // CPU: 요청 상태 구성; model.forward의 텐서 명령은 각 model.rs에 대응한다.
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
        // 원문 PARAMS:115-128의 sampling 정책; 시드 보관은 Rust 고유 상태 어댑터.
        // CPU: 시드·기존 토큰·요청 상태를 보관한다.
        self.draws = Draws::new(sampling.seed.unwrap_or(0));
        self.seen = if sampling.repetition_penalty == 1.0 {
            // 원문 PARAMS:115-128의 sampling 정책; 시드 보관은 Rust 고유 상태 어댑터.
            // CPU: 시드·기존 토큰·요청 상태를 보관한다.
            BTreeSet::new()
        } else {
            // 원문 PARAMS:115-128의 sampling 정책; 시드 보관은 Rust 고유 상태 어댑터.
            // CPU: 시드·기존 토큰·요청 상태를 보관한다.
            prompt.iter().copied().collect()
        };
        self.sampling = sampling;
        self
    }

    /// Whether the selection is the plain argmax: zero temperature, no
    /// penalty, and no stop token held back.
    fn argmax_only(&self) -> bool {
        // 원문 PARAMS:27,119-121,146-147의 greedy·최소 토큰 조건.
        // CPU: 선택 경로의 조건 판단.
        sampling::greedy(&self.sampling)
            && self.sampling.repetition_penalty == 1.0
            && self.produced >= self.sampling.min_tokens
    }

    /// `scores.masked_fill(~allowed, -inf)` over the grammar's tokens.
    fn masked(&self, grammar: &G) -> Option<Tensor> {
        // 원문 PARAMS:38-49의 구조화 출력 정책; Rust grammar 마스크 어댑터.
        // CPU: 문법 상태; where가 채택되면 RNGD LOADSFR→EXEC(vector)→WAIT.
        let mut allowed = Tensor::empty(code::BOOL8, self.logits.sizes());
        // 원문 PARAMS:38-49의 구조화 출력 정책; Rust grammar 마스크 어댑터.
        // CPU: 문법 상태; where가 채택되면 RNGD LOADSFR→EXEC(vector)→WAIT.
        grammar.allowed(allowed.out())?;
        // 원문 PARAMS:38-49의 구조화 출력 정책; Rust grammar 마스크 어댑터.
        // CPU: 문법 상태; where가 채택되면 RNGD LOADSFR→EXEC(vector)→WAIT.
        let mut scores = Tensor::empty(code::BF16, self.logits.sizes());
        // 원문 PARAMS:38-49의 구조화 출력 정책; Rust grammar 마스크 어댑터.
        // CPU: 문법 상태; where가 채택되면 RNGD LOADSFR→EXEC(vector)→WAIT.
        op::where_scalar_other(
            // 원문 PARAMS:38-49의 구조화 출력 정책; Rust grammar 마스크 어댑터.
            // CPU: 문법 상태; where가 채택되면 RNGD LOADSFR→EXEC(vector)→WAIT.
            scores.out(),
            // 원문 PARAMS:38-49의 구조화 출력 정책; Rust grammar 마스크 어댑터.
            // CPU: 문법 상태; where가 채택되면 RNGD LOADSFR→EXEC(vector)→WAIT.
            allowed.view(),
            // 원문 PARAMS:38-49의 구조화 출력 정책; Rust grammar 마스크 어댑터.
            // CPU: 문법 상태; where가 채택되면 RNGD LOADSFR→EXEC(vector)→WAIT.
            self.logits.view(),
            f64::NEG_INFINITY,
        )
        .ok()?;
        // 원문 PARAMS:38-49의 구조화 출력 정책; Rust grammar 마스크 어댑터.
        // CPU: 문법 상태; where가 채택되면 RNGD LOADSFR→EXEC(vector)→WAIT.
        Some(scores)
    }

    /// The token `sampling` takes over the grammar's or the open
    /// vocabulary's scores: stop tokens held back below `min_tokens`, the
    /// repetition penalty on every token seen, then the draw.
    fn drawn(&mut self, masked: Option<&Tensor>) -> Option<usize> {
        // 원문 PARAMS:115-128,146-147의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 정책 적용과 추출; 난수열은 Rust SplitMix64 어댑터다.
        let extent = self.extent.min(self.logits.halves().len());
        let row = match masked {
            // 원문 PARAMS:115-128,146-147의 penalty·temperature·top-k/p/min-p 정책.
            // CPU: 정책 적용과 추출; 난수열은 Rust SplitMix64 어댑터다.
            Some(masked) => masked.halves(),
            // 원문 PARAMS:115-128,146-147의 penalty·temperature·top-k/p/min-p 정책.
            // CPU: 정책 적용과 추출; 난수열은 Rust SplitMix64 어댑터다.
            None => self.logits.halves().get(..extent)?,
        };
        // 원문 PARAMS:115-128,146-147의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 정책 적용과 추출; 난수열은 Rust SplitMix64 어댑터다.
        let mut scores = row
            .iter()
            // 원문 PARAMS:115-128,146-147의 penalty·temperature·top-k/p/min-p 정책.
            // CPU: 정책 적용과 추출; 난수열은 Rust SplitMix64 어댑터다.
            .map(|&bits| sampling::widened(bits))
            .collect::<Vec<_>>();
        if self.produced < self.sampling.min_tokens {
            for &stop in self.stops {
                // 원문 PARAMS:115-128,146-147의 penalty·temperature·top-k/p/min-p 정책.
                // CPU: 정책 적용과 추출; 난수열은 Rust SplitMix64 어댑터다.
                if let Some(score) = scores.get_mut(stop) {
                    *score = f32::NEG_INFINITY;
                }
            }
        }
        let penalty = self.sampling.repetition_penalty;
        if penalty != 1.0 {
            for &token in &self.seen {
                // 원문 PARAMS:115-128,146-147의 penalty·temperature·top-k/p/min-p 정책.
                // CPU: 정책 적용과 추출; 난수열은 Rust SplitMix64 어댑터다.
                if let Some(score) = scores.get_mut(token) {
                    *score = if *score > 0.0 {
                        *score / penalty
                    } else {
                        *score * penalty
                    };
                }
            }
        }
        // 원문 PARAMS:115-128,146-147의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 정책 적용과 추출; 난수열은 Rust SplitMix64 어댑터다.
        sampling::draw(&scores, &self.sampling, &mut self.draws)
    }

    /// The next token, or what ends the generation; `None` on a failed
    /// step. The caller stops at the first [`Step::Finish`].
    pub fn step(&mut self) -> Option<Step> {
        if self.produced == self.limit {
            // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
            // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
            return Some(Step::Finish(Finish::Length));
        }
        // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
        // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
        if let Some(token) = self.pending.take() {
            // 원문 COMPLETIONS:114의 native generate; 호출 모델의 Python forward 좌표는 model.rs.
            // CPU 호출→채택된 RNGD stage의 DMA_W/LOADSFR/EXEC/WAIT; 반환 logits를 다음 선택에 쓴다.
            let logits = self.model.forward(
                // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
                // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
                core::slice::from_ref(&token),
                &mut self.cache,
                self.past,
            )?;
            // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
            // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
            self.logits = last_row(logits)?;
            self.past += 1;
        }
        // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
        // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
        let argmax_only = self.argmax_only();
        let masked = match &self.grammar {
            // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
            // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
            Some(grammar) => Some(self.masked(grammar)?),
            None => None,
        };
        let token = if argmax_only {
            match &masked {
                // scores.masked_fill(~allowed, -inf), then torch.argmax.
                // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
                // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
                Some(scores) => argmax(scores.view())?,
                None => {
                    // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
                    // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
                    let extent = self.extent.min(self.logits.halves().len());
                    // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
                    // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
                    argmax(View::of(
                        // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
                        // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
                        self.logits.halves().get(..extent)?,
                        code::BF16,
                    ))?
                }
            }
        } else {
            // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
            // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
            self.drawn(masked.as_ref())?
        };
        // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
        // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
        if self.stops.contains(&token) {
            // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
            // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
            return Some(Step::Finish(Finish::Stop));
        }
        // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
        // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
        let extent = self.extent.min(self.logits.halves().len());
        let sample = match (&mut self.report, masked) {
            (Some((table, count)), Some(masked)) => {
                // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
                // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
                Some(table.report(masked.halves(), token, *count)?)
            }
            // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
            // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
            (Some((table, count)), None) if argmax_only => Some(table.greedy(
                // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
                // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
                self.logits.halves(),
                token,
                *count,
                extent,
            )?),
            // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
            // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
            (Some((table, count)), None) => Some(table.report(
                // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
                // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
                self.logits.halves().get(..extent)?,
                token,
                *count,
            )?),
            (None, _) => None,
        };
        if self.sampling.repetition_penalty != 1.0 {
            // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
            // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
            self.seen.insert(token);
        }
        if let Some(grammar) = &mut self.grammar {
            // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
            // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
            grammar.advance(token);
        }
        self.produced += 1;
        self.pending = Some(token);
        // 원문 COMPLETIONS:114,161-163의 generate 결과 반복; Rust 생성 상태 어댑터.
        // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
        // CPU: 상태 전이; model.forward만 해당 모델의 RNGD 텐서 경로로 연결한다.
        Some(Step::Token { token, sample })
    }
}
