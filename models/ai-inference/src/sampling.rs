//! Source coordinates of the line notes: PARAMS =
//! furiosa_llm/sampling_params.py of the SDK 2026.3.0, NATIVE3 = a virtual
//! address of the same SDK's furiosa/llm_native.cpython-312-x86_64-linux-gnu
//! .so, the official host sampler. The host CPU follows its BF16 logits to
//! FP32 exp, 16-lane sum and BF16 probability boundaries; the SplitMix64
//! draws, the tables and the heap are Rust state of the same policy.

//! Token probability reporting over the selected model logit row, and the
//! draw of a sampled token.

use alloc::{vec, vec::Vec};

use wasm_direct_core::{
    math::math::{Elementary, Tolerance},
    primitive::Primitive,
};

use crate::{
    consts::sampling::{
        BLOCK, GREEDY_BELOW, LANES, PATTERNS, SPLITMIX_FIRST, SPLITMIX_GAMMA,
        SPLITMIX_SECOND, UNIT_BITS,
    },
    request::Sampling,
};

/// The SplitMix64 sequence of one generation's draws.
#[derive(Clone, Debug)]
pub struct Draws(u64);

impl Draws {
    /// The sequence `seed` starts.
    pub const fn new(seed: u64) -> Self {
        // 원문 PARAMS:119-128의 샘플링 정책; 시드는 Rust 고유 상태 어댑터.
        // CPU: SplitMix64의 상태를 보관한다.
        Self(seed)
    }

    /// The next 64 bits.
    fn next(&mut self) -> u64 {
        // 원문 PARAMS:119-128의 샘플링 정책; Rust 고유 SplitMix64 구현.
        // CPU: add/xor/multiply. 공식 난수열과의 동일성은 별도 비교 범위다.
        self.0 = self.0.wrapping_add(SPLITMIX_GAMMA);
        let mut value = self.0;
        // 원문 PARAMS:119-128의 샘플링 정책; Rust 고유 SplitMix64 구현.
        // CPU: add/xor/multiply. 공식 난수열과의 동일성은 별도 비교 범위다.
        value = (value ^ (value >> 30)).wrapping_mul(SPLITMIX_FIRST);
        // 원문 PARAMS:119-128의 샘플링 정책; Rust 고유 SplitMix64 구현.
        // CPU: add/xor/multiply. 공식 난수열과의 동일성은 별도 비교 범위다.
        value = (value ^ (value >> 27)).wrapping_mul(SPLITMIX_SECOND);
        // 원문 PARAMS:119-128의 샘플링 정책; Rust 고유 SplitMix64 구현.
        // CPU: add/xor/multiply. 공식 난수열과의 동일성은 별도 비교 범위다.
        value ^ (value >> 31)
    }

    /// One uniform draw in `[0, 1)`.
    fn unit(&mut self) -> f32 {
        // 원문 PARAMS:119-128의 샘플링 정책; Rust 고유 균등 추출 어댑터.
        // CPU: 정수 난수의 FP32 변환.
        let bits = self.next() >> (u64::BITS - UNIT_BITS);
        // 원문 PARAMS:119-128의 샘플링 정책; Rust 고유 균등 추출 어댑터.
        // CPU: 정수 난수의 FP32 변환.
        bits.to_f32_rounded() / (1_u64 << UNIT_BITS).to_f32_rounded()
    }
}

/// The BF16 pattern `bits` as `f32`.
pub fn widened(bits: u16) -> f32 {
    // 원문 NATIVE3:0x290268f-0x2902733의 BF16→FP32 확장.
    // CPU: 비트 확장; NPU 텐서 명령과 구분한다.
    f32::from_bits(u32::from(bits) << 16)
}

/// Whether `sampling` takes the likeliest token.
pub fn greedy(sampling: &Sampling) -> bool {
    sampling.temperature < GREEDY_BELOW
}

/// The token `sampling` takes from `scores`, one score per token, where
/// negative infinity leaves a token out: the first likeliest at zero
/// temperature (`torch.argmax`); else one draw from the softmax of the
/// scores over the temperature, kept to the `top_k` likeliest tokens, then
/// to the likeliest of them that hold `top_p` of their mass, then to those
/// at `min_p` of the likeliest probability or above.
pub fn draw(
    scores: &[f32],
    sampling: &Sampling,
    draws: &mut Draws,
) -> Option<usize> {
    // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
    // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
    if greedy(sampling) {
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        let mut best: Option<(usize, f32)> = None;
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        for (index, &score) in scores.iter().enumerate() {
            // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
            // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
            if score.is_nan() {
                return None;
            }
            // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
            // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
            if best.is_none_or(|(_, held)| score > held) {
                // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
                // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
                best = Some((index, score));
            }
        }
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        return best.map(|(index, _)| index);
    }
    let mut kept = scores
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        .iter()
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        .enumerate()
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        .filter(|(_, score)| **score > f32::NEG_INFINITY)
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        .map(|(index, &score)| (index, score / sampling.temperature))
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        .collect::<Vec<_>>();
    // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
    // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
    if kept.iter().any(|(_, score)| score.is_nan()) {
        return None;
    }
    // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
    // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
    let descending = |left: &(usize, f32), right: &(usize, f32)| {
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        right.1.total_cmp(&left.1).then(left.0.cmp(&right.0))
    };
    // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
    // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
    if sampling.top_k > 0 && sampling.top_k < kept.len() {
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        kept.select_nth_unstable_by(sampling.top_k - 1, descending);
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        kept.truncate(sampling.top_k);
    }
    if sampling.top_p < 1.0 {
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        kept.sort_unstable_by(descending);
    }
    let maximum = kept
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        .iter()
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        .map(|&(_, score)| score)
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        .fold(f32::NEG_INFINITY, f32::max);
    for entry in &mut kept {
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        entry.1 =
            <f32 as Elementary<{ Tolerance::Exact }>>::exp(entry.1 - maximum);
    }
    if sampling.top_p < 1.0 {
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        let bound = sampling.top_p * kept.iter().map(|&(_, p)| p).sum::<f32>();
        let mut mass = 0.0_f32;
        let end = kept
            // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
            // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
            .iter()
            // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
            // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
            .position(|&(_, weight)| {
                mass += weight;
                mass >= bound
            })
            // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
            // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
            .map_or(kept.len(), |at| at + 1);
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        kept.truncate(end);
    }
    // The likeliest token weighs one after the shift by the maximum.
    if sampling.min_p > 0.0 {
        // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
        // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
        kept.retain(|&(_, weight)| weight >= sampling.min_p);
    }
    // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
    // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
    let total = kept.iter().map(|&(_, weight)| weight).sum::<f32>();
    // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
    // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
    let mut target = draws.unit() * total;
    // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
    // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
    for &(index, weight) in &kept {
        if target < weight {
            // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
            // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
            return Some(index);
        }
        target -= weight;
    }
    // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
    // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
    kept.last().map(|&(index, _)| index)
}

/// The report of one selected token.
#[derive(Clone)]
pub struct Sample {
    /// The selected token.
    pub token: usize,
    /// The log probability of [`Sample::token`].
    pub logprob: f32,
    /// The ranked alternatives and their log probabilities.
    // 원문 PARAMS:115-128의 penalty·temperature·top-k/p/min-p 정책.
    // CPU: 순위·정규화·추출의 Rust 어댑터; 난수열은 SplitMix64.
    pub top: Vec<(usize, f32)>,
}

/// Rounds `value` to the nearest BF16, ties to even.
fn rounded_bf16(value: f32) -> f32 {
    // 원문 NATIVE3:0x290243b-0x2902463의 RNE(+0x7fff+상위비트 parity).
    // CPU: 공식 host sampler와 같은 유한 FP32의 BF16 RNE 수식.
    let raw = value.to_bits();
    // 원문 NATIVE3:0x290243b-0x2902463의 RNE(+0x7fff+상위비트 parity).
    // CPU: 공식 host sampler와 같은 유한 FP32의 BF16 RNE 수식.
    f32::from_bits(raw.wrapping_add(0x7fff + ((raw >> 16) & 1)) & 0xffff0000)
}

/// The key of a BF16 pattern whose unsigned order is the value order.
fn ordered_bf16(bits: u16) -> u16 {
    // 원문 PARAMS:119-125의 최댓값·순위 정책; Rust 순서 키 어댑터.
    // CPU: BF16 비트의 부호·순서 변환.
    let sign = 0_u16.wrapping_sub(bits >> 15);
    // 원문 PARAMS:119-125의 최댓값·순위 정책; Rust 순서 키 어댑터.
    // CPU: BF16 비트의 부호·순서 변환.
    ((bits & 0x7fff) ^ sign)
        // 원문 PARAMS:119-125의 최댓값·순위 정책; Rust 순서 키 어댑터.
        // CPU: BF16 비트의 부호·순서 변환.
        .wrapping_sub(sign)
        // 원문 PARAMS:119-125의 최댓값·순위 정책; Rust 순서 키 어댑터.
        // CPU: BF16 비트의 부호·순서 변환.
        .wrapping_add(0x8000)
}

/// The largest of `start` and the BF16 patterns of `logits`; a NaN pattern
/// in `logits` stops the scan with `None`.
fn maximum_bf16(start: u16, logits: &[u16]) -> Option<f32> {
    let mut maximum_bits = start;
    // 원문 PARAMS:119-121; NATIVE3:0x290243b 앞의 최대값 기준 softmax.
    // CPU: BF16 최대값과 NaN 처리.
    let mut maximum_key = ordered_bf16(start);
    for &bits in logits {
        if bits & 0x7fff > 0x7f80 {
            return None;
        }
        // 원문 PARAMS:119-121; NATIVE3:0x290243b 앞의 최대값 기준 softmax.
        // CPU: BF16 최대값과 NaN 처리.
        let key = ordered_bf16(bits);
        if key > maximum_key {
            maximum_key = key;
            maximum_bits = bits;
        }
    }
    // 원문 PARAMS:119-121; NATIVE3:0x290243b 앞의 최대값 기준 softmax.
    // CPU: BF16 최대값과 NaN 처리.
    Some(f32::from_bits(u32::from(maximum_bits) << 16))
}

/// The first largest BF16 pattern of `logits[..extent]` (`torch.argmax`)
/// with the largest of it and the patterns past `extent`, from one scan
/// that marks every pattern of `logits` in `seen`; a NaN pattern or an
/// infinite largest pattern answers `None` with every mark at zero.
fn marked_maximum(
    seen: &mut [u8],
    logits: &[u16],
    extent: usize,
) -> Option<(usize, f32)> {
    let mut selected = 0;
    // 원문 PARAMS:121 torch.argmax; NATIVE3:0x290243b 앞의 최대값.
    // CPU: 첫 BF16 pattern에서 시작한다.
    let mut maximum_bits = *logits.first()?;
    // 원문 PARAMS:121 torch.argmax; NATIVE3:0x290243b 앞의 최대값.
    // CPU: BF16 argmax·최대값·pattern 표시를 한 번의 scan으로.
    let mut maximum_key = ordered_bf16(maximum_bits);
    let mut nan = false;
    // 원문 PARAMS:121 torch.argmax; NATIVE3:0x290243b-0x2902733
    // CPU: logits 전체를 원소 순서로 한 번 읽는다.
    for (index, &bits) in logits.iter().enumerate() {
        // 원문 NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
        // CPU: pattern마다 표시 byte 하나.
        seen[usize::from(bits)] = 1;
        nan |= bits & 0x7fff > 0x7f80;
        // 원문 PARAMS:121 torch.argmax; NATIVE3:0x290243b 앞의 최대값.
        // CPU: BF16 argmax·최대값·pattern 표시를 한 번의 scan으로.
        let key = ordered_bf16(bits);
        if key > maximum_key {
            maximum_key = key;
            maximum_bits = bits;
            if index < extent {
                selected = index;
            }
        }
    }
    // 원문 PARAMS:119-121; NATIVE3:0x290243b 앞의 최대값 기준 softmax.
    // CPU: BF16 최대값과 NaN 처리.
    let maximum = f32::from_bits(u32::from(maximum_bits) << 16);
    // 원문 PARAMS:119-121; NATIVE3:0x290243b 앞의 최대값 기준 softmax.
    // CPU: NaN·무한대 최대값·빈 선택 범위에서 표시를 지우고 None을 답한다.
    if nan || !maximum.is_finite() || extent == 0 {
        for &bits in logits {
            // 원문 NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: pattern마다 표시 byte를 0으로.
            seen[usize::from(bits)] = 0;
        }
        return None;
    }
    Some((selected, maximum))
}

/// Restores the min-heap order of `values` below `parent`.
fn sift_min(values: &mut [(usize, u32)], mut parent: usize) {
    loop {
        let left = parent * 2 + 1;
        // 원문 PARAMS:149-155의 top logprobs; Rust heap 어댑터.
        // CPU: 최소 heap의 인덱스·원소 교환.
        if left >= values.len() {
            break;
        }
        let right = left + 1;
        // 원문 PARAMS:149-155의 top logprobs; Rust heap 어댑터.
        // CPU: 최소 heap의 인덱스·원소 교환.
        let child = if right < values.len() && values[right].1 < values[left].1
        {
            right
        } else {
            left
        };
        if values[child].1 >= values[parent].1 {
            break;
        }
        // 원문 PARAMS:149-155의 top logprobs; Rust heap 어댑터.
        // CPU: 최소 heap의 인덱스·원소 교환.
        values.swap(parent, child);
        parent = child;
    }
}

/// Reusable report state: one value and one mark byte per BF16 pattern and
/// the patterns the current report set. A decoder keeps one across tokens,
/// so each report touches only the patterns its logits hold.
#[derive(Default)]
pub struct Bf16Table {
    values: Vec<u32>,
    seen: Vec<u8>,
    used: Vec<u16>,
    // 원문 PARAMS:149-155의 top logprobs; Rust heap 어댑터.
    // CPU: 최소 heap의 인덱스·원소 교환.
    heap: Vec<(usize, u32)>,
    /// Selected token, its log probability and the answer length of the
    /// ranked report `take` answers.
    // 원문 PARAMS:149-155의 top logprobs; Rust heap 어댑터.
    // CPU: 최소 heap의 인덱스·원소 교환.
    ranked: Option<(usize, f32, usize)>,
}

impl Bf16Table {
    /// A table whose passes write only buffers it already holds: the heap
    /// takes `top` entries. The buffers come in heap, list, mark and value
    /// order.
    pub fn allocated(top: usize) -> Self {
        // 원문 PARAMS:149-155의 logprobs; Rust 버퍼 어댑터.
        // CPU: 표·heap 할당. 채택 stage 내부 할당은 NPU PE 주소 계산.
        let heap = Vec::with_capacity(top);
        // 원문 PARAMS:149-155의 logprobs; Rust 버퍼 어댑터.
        // CPU: 표·heap 할당. 채택 stage 내부 할당은 NPU PE 주소 계산.
        let used = Vec::with_capacity(PATTERNS);
        let seen = vec![0u8; PATTERNS];
        let values = vec![0u32; PATTERNS];
        Self {
            values,
            seen,
            used,
            heap,
            ranked: None,
        }
    }

    /// Reports the BF16 host-softmax boundary independently of greedy
    /// selection.
    pub fn report(
        &mut self,
        logits: &[u16],
        selected: usize,
        count: usize,
    ) -> Option<Sample> {
        self.ranked = None;
        // 원문 PARAMS:149-155; NATIVE3:0x290243b-0x2902733의 확률 계산.
        // CPU: 전체 vocabulary의 확률과 선택 토큰 보고.
        let maximum = maximum_bf16(0xff80, logits)?;
        // 원문 PARAMS:149-155; NATIVE3:0x290243b-0x2902733의 확률 계산.
        // CPU: 전체 vocabulary의 확률과 선택 토큰 보고.
        self.with_maximum(logits, selected, count, maximum, false)?;
        // 원문 PARAMS:149-155; NATIVE3:0x290243b-0x2902733의 확률 계산.
        // CPU: 전체 vocabulary의 확률과 선택 토큰 보고.
        self.take()
    }

    /// The greedy pick over `logits[..selection_extent]` (`torch.argmax`,
    /// the first likeliest) and the BF16 softmax report of `logits` around
    /// it.
    pub fn greedy(
        &mut self,
        logits: &[u16],
        count: usize,
        selection_extent: usize,
    ) -> Option<(usize, Sample)> {
        // PARAMS:121 Zero means greedy sampling.; NATIVE3:0x290243b-0x2902733
        // CPU: the greedy policy and the BF16 probability report.
        let selected = self.rank(logits, count, selection_extent)?;
        // PARAMS:121 Zero means greedy sampling.; NATIVE3:0x290243b-0x2902733
        // CPU: the greedy policy and the BF16 probability report.
        Some((selected, self.take()?))
    }

    /// The passes of [`Bf16Table::greedy`] over `logits`: one scan for the
    /// pick, the maximum and the pattern marks, then the probabilities and
    /// the ranked heap, which stay in this table until [`Bf16Table::take`].
    pub fn rank(
        &mut self,
        logits: &[u16],
        count: usize,
        selection_extent: usize,
    ) -> Option<usize> {
        self.ranked = None;
        // 원문 PARAMS:149-155; NATIVE3:0x290243b-0x2902733의 확률 계산.
        // CPU: 선택 범위와 정규화 vocabulary를 유지한다.
        if selection_extent > logits.len() {
            return None;
        }
        // 원문 NATIVE3:0x290243b-0x2902733; Rust 확률 표 어댑터.
        // CPU: 입력·버퍼 관리 후 fill의 수치 경계를 실행한다.
        if self.seen.len() < PATTERNS {
            self.seen = vec![0u8; PATTERNS];
        }
        let (selected, maximum) =
            // 원문 PARAMS:121 torch.argmax; NATIVE3:0x290243b 앞의 최대값.
            // CPU: BF16 argmax·최대값·pattern 표시를 한 번의 scan으로.
            marked_maximum(&mut self.seen, logits, selection_extent)?;
        // 원문 PARAMS:149-155; NATIVE3:0x290243b-0x2902733의 확률 계산.
        // CPU: 선택 범위와 정규화 vocabulary를 유지한다.
        self.with_maximum(logits, selected, count, maximum, true)?;
        Some(selected)
    }

    /// The report the latest [`Bf16Table::rank`] holds.
    pub fn take(&mut self) -> Option<Sample> {
        // 원문 PARAMS:149-155의 선택 토큰과 top logprobs 보고.
        // CPU: 저장된 BF16 확률의 FP32 자연로그와 응답 벡터.
        let (selected, logprob, count) = self.ranked.take()?;
        // 원문 PARAMS:149-155의 선택 토큰과 top logprobs 보고.
        // CPU: 저장된 BF16 확률의 FP32 자연로그와 응답 벡터.
        let mut top = Vec::with_capacity(count);
        if count > 0 {
            // 원문 PARAMS:149-155의 선택 토큰과 top logprobs 보고.
            // CPU: 저장된 BF16 확률의 FP32 자연로그와 응답 벡터.
            top.push((selected, logprob));
        }
        // 원문 PARAMS:149-155의 선택 토큰과 top logprobs 보고.
        // CPU: 저장된 BF16 확률의 FP32 자연로그와 응답 벡터.
        for &(index, value) in self.heap.iter() {
            // 원문 PARAMS:149-155의 선택 토큰과 top logprobs 보고.
            // CPU: 저장된 BF16 확률의 FP32 자연로그와 응답 벡터.
            if top.len() == count {
                break;
            }
            if index != selected {
                // 원문 PARAMS:149-155의 선택 토큰과 top logprobs 보고.
                // CPU: 저장된 BF16 확률의 FP32 자연로그와 응답 벡터.
                top.push((
                    index,
                    <f32 as Elementary<{ Tolerance::Exact }>>::ln(
                        f32::from_bits(value),
                    ),
                ));
            }
        }
        // 원문 PARAMS:149-155의 선택 토큰과 top logprobs 보고.
        // CPU: 저장된 BF16 확률의 FP32 자연로그와 응답 벡터.
        Some(Sample {
            token: selected,
            logprob,
            top,
        })
    }

    /// Runs [`Bf16Table::fill`] around `maximum` and clears the values it
    /// set; `marked` names logits whose patterns a scan already marked.
    fn with_maximum(
        &mut self,
        logits: &[u16],
        selected: usize,
        count: usize,
        maximum: f32,
        marked: bool,
    ) -> Option<()> {
        // 원문 NATIVE3:0x290243b-0x2902733; Rust 확률 표 어댑터.
        // CPU: 입력·버퍼 관리 후 fill의 수치 경계를 실행한다.
        if !maximum.is_finite() {
            return None;
        }
        // 원문 NATIVE3:0x290243b-0x2902733; Rust 확률 표 어댑터.
        // CPU: 입력·버퍼 관리 후 fill의 수치 경계를 실행한다.
        if self.values.len() < PATTERNS {
            self.values = vec![0u32; PATTERNS];
        }
        // 원문 NATIVE3:0x290243b-0x2902733; Rust 확률 표 어댑터.
        // CPU: 입력·버퍼 관리 후 fill의 수치 경계를 실행한다.
        if self.seen.len() < PATTERNS {
            self.seen = vec![0u8; PATTERNS];
        }
        // 원문 NATIVE3:0x290243b-0x2902733; Rust 확률 표 어댑터.
        // CPU: 입력·버퍼 관리 후 fill의 수치 경계를 실행한다.
        let sample = self.fill(logits, selected, count, maximum, marked);
        for &bits in &self.used {
            // 원문 NATIVE3:0x290243b-0x2902733; Rust 확률 표 어댑터.
            // CPU: 입력·버퍼 관리 후 fill의 수치 경계를 실행한다.
            self.values[usize::from(bits)] = 0;
        }
        // 원문 NATIVE3:0x290243b-0x2902733; Rust 확률 표 어댑터.
        // CPU: 입력·버퍼 관리 후 fill의 수치 경계를 실행한다.
        self.used.clear();
        sample
    }

    /// The exponential of every pattern the logits hold, then the lane sums
    /// in element order and the BF16 probabilities; `marked` names logits
    /// whose patterns a scan already marked.
    fn fill(
        &mut self,
        logits: &[u16],
        selected: usize,
        count: usize,
        maximum: f32,
        marked: bool,
    ) -> Option<()> {
        // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
        // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
        let count = count.min(logits.len());
        let Self {
            values,
            seen,
            used,
            heap,
            ranked,
        } = self;
        // One mark byte per pattern the logits hold; the pattern list comes
        // from the marked blocks, and the scan leaves every mark at zero.
        if !marked {
            for &bits in logits {
                // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                seen[usize::from(bits)] = 1;
            }
        }
        // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
        // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
        for (block_index, block) in
            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
            seen.as_chunks_mut::<BLOCK>().0.iter_mut().enumerate()
        {
            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
            if block.iter().fold(0, |any, &mark| any | mark) == 0 {
                continue;
            }
            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
            for (offset, mark) in block.iter_mut().enumerate() {
                if *mark != 0 {
                    *mark = 0;
                    // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                    // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                    used.push(
                        // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                        // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                        u16::try_from(block_index * BLOCK + offset).ok()?,
                    );
                }
            }
        }
        // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
        // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
        for &bits in used.iter() {
            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
            values[usize::from(bits)] =
                // 원문 NATIVE3:0x290243b-0x2902475 앞의 FP32 exp(x-max).
                // CPU: FP32 exp to the lane sum, its BF16 RNE to the numerator.
                <f32 as Elementary<{ Tolerance::Exact }>>::exp(f32::from_bits(u32::from(bits) << 16) - maximum).to_bits();
        }
        let mut partial = [0.0_f32; LANES];
        // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
        // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
        let (chunks, remainder) = logits.as_chunks::<LANES>();
        for chunk in chunks {
            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
            for (lane, &bits) in partial.iter_mut().zip(chunk) {
                // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                *lane += f32::from_bits(values[usize::from(bits)]);
            }
        }
        let mut sum = partial[0];
        for &lane in &partial[1..] {
            sum += lane;
        }
        let mut tail = 0.0_f32;
        for &bits in remainder {
            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
            tail += f32::from_bits(values[usize::from(bits)]);
        }
        sum += tail;
        // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
        // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
        if !sum.is_finite() || sum <= 0.0 {
            return None;
        }
        // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
        // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
        for &bits in used.iter() {
            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
            let value = &mut values[usize::from(bits)];
            // NATIVE3:0x290243b-0x2902463, 0x290268f-0x2902733 (BF16 stores)
            // CPU: BF16_RNE(BF16_RNE(exp) / FP32_sum), as NATIVE3's formula.
            *value = rounded_bf16(rounded_bf16(f32::from_bits(*value)) / sum)
                // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                .to_bits();
        }
        let values = &*values;
        let logprob =
            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
            <f32 as Elementary<{ Tolerance::Exact }>>::ln(f32::from_bits(values[usize::from(*logits.get(selected)?)]));
        // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
        // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
        heap.clear();
        // The report leads with the selected token, so a report of one
        // alternative reads zero heap entries.
        if count > 1 {
            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
            heap.extend(
                logits[..count]
                    // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                    // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                    .iter()
                    // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                    // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                    .enumerate()
                    // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                    // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                    .map(|(index, &bits)| (index, values[usize::from(bits)])),
            );
            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
            for parent in (0..=count / 2).rev() {
                // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                sift_min(heap, parent);
            }
            // A probability grows with the ordered key of its pattern or
            // stays equal: every value of a block whose keys stay at or below
            // the key of the heap minimum stays at or below that minimum, and
            // the element scan runs in the other blocks.
            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
            let (blocks, remainder) = logits[count..].as_chunks::<BLOCK>();
            let mut start = count;
            for block in blocks {
                // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                let floor = ordered_bf16(logits[heap[0].0]);
                // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                if block.iter().fold(false, |any, &bits| {
                    // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                    // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                    any | (ordered_bf16(bits) > floor)
                }) {
                    // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                    // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                    for (offset, &bits) in block.iter().enumerate() {
                        // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                        // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                        let value = values[usize::from(bits)];
                        if value > heap[0].1 {
                            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                            heap[0] = (start + offset, value);
                            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                            sift_min(heap, 0);
                        }
                    }
                }
                start += BLOCK;
            }
            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
            for (offset, &bits) in remainder.iter().enumerate() {
                // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                let value = values[usize::from(bits)];
                if value > heap[0].1 {
                    // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                    // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                    heap[0] = (start + offset, value);
                    // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                    // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                    sift_min(heap, 0);
                }
            }
            // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
            // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
            for end in (1..count).rev() {
                // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                heap.swap(0, end);
                // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
                // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
                sift_min(&mut heap[..end], 0);
            }
        }
        // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
        // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
        *ranked = Some((selected, logprob, count));
        // NATIVE3:0x290243b-0x2902733; PARAMS:149 logprobs
        // CPU: FP32 exp, 16-lane sum, two BF16 RNE stores.
        Some(())
    }
}

/// Reports the BF16 host-softmax boundary independently of greedy selection.
pub fn bf16(logits: &[u16], selected: usize, count: usize) -> Option<Sample> {
    // 원문 PARAMS:149-155; NATIVE3:0x290243b-0x2902733의 확률 계산.
    // CPU: BF16 확률 보고 호출 어댑터.
    Bf16Table::default().report(logits, selected, count)
}
