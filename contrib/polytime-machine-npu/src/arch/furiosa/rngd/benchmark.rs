//! Published-throughput conditions and measurement plans for RNGD.
//!
//! Every published RNGD serving-throughput number appears here with the
//! conditions its publication states, its source URL, a verbatim excerpt and
//! the device schedule that reproduces it. The module also emits the timed
//! control task a probe launches: an AArch64 task that brackets a bounded
//! Tensor DMA schedule with `CNTVCT_EL0` reads and publishes the counter
//! frequency, the counter span, the retired iteration count and a status word
//! to caller-owned DRAM. `CNTVCT_EL0` and `CNTFRQ_EL0` read at EL1 under the
//! architecture's own rules, so the timed task keeps its device clock inside
//! the same session that carries the work.
//!
//! Three timing boundaries divide one generation: request throughput counts
//! every generated token over the whole request span, decode throughput counts
//! the tokens after the first over the span after the first token, and prefill
//! throughput counts the prompt tokens over the first launch that carries them.
//! [`Plan`] folds the prompt into the first launch precisely so the third
//! boundary reads off the same schedule, and [`tokens_per_second`] reproduces
//! the arithmetic of all three for a probe that runs outside the acceptance
//! gate in `hack/polytime/furiosa-npu/validate-rngd-end-to-end.py`.

use super::tuc::{self, TensorDma};
use crate::{Error, Result};

/// Bytes the timed control task publishes at the record address.
pub const RECORD_BYTES: usize = 64;
/// Bytes the emitted timed control task occupies.
pub const TASK_BYTES: usize = 768;
/// Byte offset of the Tensor DMA descriptor inside the emitted task.
pub const DESCRIPTOR_OFFSET: usize = 512;
/// Poll iterations the timed task spends waiting for one queue retirement
/// before it reports an exhausted budget.
pub const POLL_BUDGET: u32 = 0x0010_0000;
/// Bytes one Tensor DMA loop element carries on the established path.
pub const ELEMENT_BYTES: u32 = 32;

/// Timing boundary a throughput number counts under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metric {
    /// Generated tokens after the first, over the span after the first token.
    DecodeTokensPerSecond,
    /// Prompt tokens over the first launch, which carries the whole prefill.
    PrefillTokensPerSecond,
    /// Every generated token over the whole request span, prefill included.
    RequestTokensPerSecond,
}

impl Metric {
    /// Every boundary, in the order a probe reports them.
    pub const ALL: [Self; 3] = [
        Self::DecodeTokensPerSecond,
        Self::PrefillTokensPerSecond,
        Self::RequestTokensPerSecond,
    ];

    /// The name the acceptance gate reads for this boundary.
    pub const fn name(self) -> &'static str {
        match self {
            Self::DecodeTokensPerSecond => "decode_tokens_per_second",
            Self::PrefillTokensPerSecond => "prefill_tokens_per_second",
            Self::RequestTokensPerSecond => "request_tokens_per_second",
        }
    }

    /// The boundary counts tokens the prompt supplies.
    pub const fn counts_prompt_tokens(self) -> bool {
        matches!(self, Self::PrefillTokensPerSecond)
    }
}

/// Clock that supplies the per-token durations one case derives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock {
    /// The device counter the timed control task reads.
    Device,
    /// The host clock that brackets each launch.
    Host,
}

impl Clock {
    /// Both clocks, in the order a probe reports them.
    pub const ALL: [Self; 2] = [Self::Device, Self::Host];

    /// The name a probe row carries for this clock.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Device => "device-cntvct",
            Self::Host => "host-monotonic",
        }
    }
}

/// Numeric precision a publication names for its measured run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Precision {
    /// Sixteen-bit brain floating point.
    Bf16,
    /// Eight-bit floating point.
    Fp8,
    /// Eight-bit integer.
    Int8,
    /// Four-bit integer.
    Int4,
    /// The publication leaves the precision open.
    Unstated,
}

impl Precision {
    /// The name a probe row carries for this precision.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bf16 => "BF16",
            Self::Fp8 => "FP8",
            Self::Int8 => "INT8",
            Self::Int4 => "INT4",
            Self::Unstated => "unstated",
        }
    }
}

/// Population one published number counts over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scale {
    /// One number for every concurrent stream on every card together.
    Aggregate,
    /// One number for each served user.
    PerStream,
}

impl Scale {
    /// The name a probe row carries for this population.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aggregate => "aggregate",
            Self::PerStream => "per-stream",
        }
    }
}

/// Conditions a publication states for one throughput number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conditions {
    /// Checkpoint identity the publication names.
    pub model_id: &'static str,
    /// Precision the publication names.
    pub precision: Precision,
    /// Cards the measured system holds.
    pub cards: u32,
    /// Concurrent request count the publication names.
    pub batch_size: Option<u32>,
    /// Prompt token count the publication names.
    pub prompt_tokens: Option<u32>,
    /// Generated token count the publication names.
    pub generated_tokens: Option<u32>,
    /// Software release the publication names.
    pub release: Option<&'static str>,
    /// Checkpoint revision the publication names.
    pub checkpoint_revision: Option<&'static str>,
    /// Timing boundary the publication fixes for its number.
    pub timing_boundary: Option<Metric>,
}

impl Conditions {
    /// Condition names this publication leaves open, in a fixed order.
    ///
    /// The pinned evidence in `tests/reference/rngd-published-performance.json`
    /// names precision, prompt tokens, generated tokens, the checkpoint
    /// revision and the throughput timing boundary as the conditions the
    /// Qwen3-32B publication leaves open, so this list carries all six slots
    /// the evidence distinguishes.
    pub fn open(&self) -> [Option<&'static str>; 6] {
        [
            match self.precision {
                Precision::Unstated => Some("precision"),
                _ => None,
            },
            self.batch_size.map_or(Some("batch_size"), |_| None),
            self.prompt_tokens.map_or(Some("prompt_tokens"), |_| None),
            self.generated_tokens.map_or(Some("generated_tokens"), |_| None),
            self.checkpoint_revision
                .map_or(Some("checkpoint_revision"), |_| None),
            self.timing_boundary
                .map_or(Some("throughput_timing_boundary"), |_| None),
        ]
    }

    /// The boundary this publication fixes, as a probe row names it.
    pub fn boundary_name(&self) -> &'static str {
        match self.timing_boundary {
            Some(metric) => metric.name(),
            None => "open",
        }
    }
}

/// Device schedule that reproduces one claim on the direct backend.
///
/// The schedule issues `steps_per_token` Tensor DMA pairs for every token,
/// each moving `tile_bytes` between two caller-owned DRAM windows. Prefill
/// carries the prompt's share of that schedule inside the first token's
/// launch, so the first launch holds the whole prefill span and the acceptance
/// gate's decode boundary drops it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Prompt tokens this plan feeds the device schedule.
    pub prompt_tokens: u32,
    /// Tokens this plan generates, each with its own launch.
    pub generated_tokens: u32,
    /// Tensor DMA pairs one token step retires.
    pub steps_per_token: u32,
    /// Bytes one Tensor DMA pair moves.
    pub tile_bytes: u32,
    /// Cards this plan occupies.
    pub cards: u32,
    /// Concurrent streams this plan runs.
    pub batch_size: u32,
}

impl Plan {
    /// Tensor DMA iterations the launch for `token` retires. Token zero
    /// carries the prompt's prefill share alongside its own step.
    ///
    /// # Errors
    /// Rejects a token index outside the plan and a schedule whose iteration
    /// count overflows a 32-bit word.
    pub fn iterations(&self, token: u32) -> Result<u32> {
        if token >= self.generated_tokens {
            return Err(Error::Invalid("token index exceeds the plan"));
        }
        let step = self.steps_per_token;
        if step == 0 {
            return Err(Error::Invalid("a token step needs one iteration"));
        }
        if token > 0 {
            return Ok(step);
        }
        self.prompt_tokens
            .checked_mul(step)
            .and_then(|prefill| prefill.checked_add(step))
            .ok_or(Error::Invalid("prefill iteration count overflows"))
    }

    /// Bytes the whole plan moves across every launch.
    ///
    /// # Errors
    /// Rejects a schedule whose byte total overflows a 64-bit word.
    pub fn total_bytes(&self) -> Result<u64> {
        let mut total: u64 = 0;
        for token in 0..self.generated_tokens {
            let bytes = u64::from(self.iterations(token)?)
                .checked_mul(u64::from(self.tile_bytes))
                .ok_or(Error::Invalid("plan byte total overflows"))?;
            total = total
                .checked_add(bytes)
                .ok_or(Error::Invalid("plan byte total overflows"))?;
        }
        Ok(total)
    }

    /// Encode the Tensor DMA descriptor one iteration of this plan runs.
    ///
    /// # Errors
    /// Rejects a tile that misses the 32-byte element granularity, a tile
    /// wider than the eight-axis loop reaches, and an empty tile.
    pub fn tile_descriptor(
        &self,
        source: u64,
        destination: u64,
    ) -> Result<[u8; 256]> {
        if self.tile_bytes == 0 || !self.tile_bytes.is_multiple_of(ELEMENT_BYTES)
        {
            return Err(Error::Invalid(
                "a benchmark tile spans whole 32-byte elements",
            ));
        }
        let elements = u16::try_from(self.tile_bytes / ELEMENT_BYTES)
            .map_err(|_| Error::Invalid("benchmark tile exceeds one axis"))?;
        let stride = i32::try_from(ELEMENT_BYTES)
            .map_err(|_| Error::Invalid("element stride exceeds a word"))?;
        TensorDma {
            source,
            destination,
            source_limits: [elements, 1, 1, 1, 1, 1, 1, 1],
            source_strides: [stride, 0, 0, 0, 0, 0, 0, 0],
            destination_limits: [elements, 1, 1, 1, 1, 1, 1, 1],
            destination_strides: [stride, 0, 0, 0, 0, 0, 0, 0],
        }
        .encode()
    }
}

/// One published RNGD serving-throughput claim and the plan that measures it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Claim {
    /// Stable name a probe row and the pinned evidence share.
    pub slug: &'static str,
    /// Conditions the publication states.
    pub conditions: Conditions,
    /// Population the published number counts over.
    pub scale: Scale,
    /// Tokens per second the publication reports.
    pub tokens_per_second: f64,
    /// The publication marks the number as approximate.
    pub approximate: bool,
    /// Address of the publication.
    pub source_url: &'static str,
    /// Sentence the publication carries for this number.
    pub source_excerpt: &'static str,
    /// Publication date in ISO-8601 form.
    pub published_on: &'static str,
    /// Device schedule that reproduces the number.
    pub plan: Plan,
}

impl Claim {
    /// Tokens per second one stream reaches when the published number holds.
    ///
    /// An aggregate number divides by the streams it covers, so a single
    /// stream on a single card compares against a per-stream target.
    ///
    /// # Errors
    /// Rejects a claim whose stream count reads zero.
    pub fn per_stream_target(&self) -> Result<f64> {
        match self.scale {
            Scale::PerStream => Ok(self.tokens_per_second),
            Scale::Aggregate => {
                let batch = self.conditions.batch_size.unwrap_or(1);
                let streams = self
                    .conditions
                    .cards
                    .checked_mul(batch)
                    .ok_or(Error::Invalid("claim stream count overflows"))?;
                if streams == 0 {
                    return Err(Error::Invalid("a claim covers one stream"));
                }
                Ok(self.tokens_per_second / f64::from(streams))
            }
        }
    }
}

/// Every published RNGD serving-throughput claim, with the device schedule
/// that reproduces each one.
pub const CLAIMS: [Claim; 10] = [
    Claim {
        slug: "qwen3-32b-4card-b64-sdk-2026-03-13",
        conditions: Conditions {
            model_id: "Qwen/Qwen3-32B",
            precision: Precision::Unstated,
            cards: 4,
            batch_size: Some(64),
            prompt_tokens: None,
            generated_tokens: None,
            release: Some("Furiosa SDK 2026-03-13"),
            checkpoint_revision: None,
            timing_boundary: None,
        },
        scale: Scale::Aggregate,
        tokens_per_second: 1500.0,
        approximate: true,
        source_url: QWEN3_BENCHMARK_URL,
        source_excerpt: QWEN3_BATCH_EXCERPT,
        published_on: "2026-04-02",
        plan: QWEN3_32B_PLAN,
    },
    Claim {
        slug: "qwen3-32b-4card-b64-sdk-2026-02-14",
        conditions: Conditions {
            model_id: "Qwen/Qwen3-32B",
            precision: Precision::Unstated,
            cards: 4,
            batch_size: Some(64),
            prompt_tokens: None,
            generated_tokens: None,
            release: Some("Furiosa SDK 2026-02-14"),
            checkpoint_revision: None,
            timing_boundary: None,
        },
        scale: Scale::Aggregate,
        tokens_per_second: 1200.0,
        approximate: true,
        source_url: QWEN3_BENCHMARK_URL,
        source_excerpt: QWEN3_BATCH_EXCERPT,
        published_on: "2026-04-02",
        plan: QWEN3_32B_PLAN,
    },
    Claim {
        slug: "qwen3-32b-4card-b32-sdk-2026-03-13",
        conditions: Conditions {
            model_id: "Qwen/Qwen3-32B",
            precision: Precision::Unstated,
            cards: 4,
            batch_size: Some(32),
            prompt_tokens: None,
            generated_tokens: None,
            release: Some("Furiosa SDK 2026-03-13"),
            checkpoint_revision: None,
            timing_boundary: None,
        },
        scale: Scale::Aggregate,
        tokens_per_second: 1100.0,
        approximate: true,
        source_url: QWEN3_BENCHMARK_URL,
        source_excerpt: QWEN3_BATCH_EXCERPT,
        published_on: "2026-04-02",
        plan: QWEN3_32B_PLAN,
    },
    Claim {
        slug: "qwen3-32b-4card-b32-sdk-2026-02-14",
        conditions: Conditions {
            model_id: "Qwen/Qwen3-32B",
            precision: Precision::Unstated,
            cards: 4,
            batch_size: Some(32),
            prompt_tokens: None,
            generated_tokens: None,
            release: Some("Furiosa SDK 2026-02-14"),
            checkpoint_revision: None,
            timing_boundary: None,
        },
        scale: Scale::Aggregate,
        tokens_per_second: 750.0,
        approximate: true,
        source_url: QWEN3_BENCHMARK_URL,
        source_excerpt: QWEN3_BATCH_EXCERPT,
        published_on: "2026-04-02",
        plan: QWEN3_32B_PLAN,
    },
    Claim {
        slug: "qwen3-32b-4card-slo-20-tps-per-user",
        conditions: Conditions {
            model_id: "Qwen/Qwen3-32B",
            precision: Precision::Unstated,
            cards: 4,
            batch_size: None,
            prompt_tokens: None,
            generated_tokens: None,
            release: Some("Furiosa SDK 2026-03-13"),
            checkpoint_revision: None,
            timing_boundary: None,
        },
        scale: Scale::PerStream,
        tokens_per_second: 20.0,
        approximate: false,
        source_url: QWEN3_BENCHMARK_URL,
        source_excerpt: QWEN3_SLO_EXCERPT,
        published_on: "2026-04-02",
        plan: QWEN3_32B_PLAN,
    },
    Claim {
        slug: "qwen3-32b-4card-slo-30-tps-per-user",
        conditions: Conditions {
            model_id: "Qwen/Qwen3-32B",
            precision: Precision::Unstated,
            cards: 4,
            batch_size: None,
            prompt_tokens: None,
            generated_tokens: None,
            release: Some("Furiosa SDK 2026-03-13"),
            checkpoint_revision: None,
            timing_boundary: None,
        },
        scale: Scale::PerStream,
        tokens_per_second: 30.0,
        approximate: false,
        source_url: QWEN3_BENCHMARK_URL,
        source_excerpt: QWEN3_SLO_EXCERPT,
        published_on: "2026-04-02",
        plan: QWEN3_32B_PLAN,
    },
    Claim {
        slug: "qwen3-32b-4card-slo-40-tps-per-user",
        conditions: Conditions {
            model_id: "Qwen/Qwen3-32B",
            precision: Precision::Unstated,
            cards: 4,
            batch_size: None,
            prompt_tokens: None,
            generated_tokens: None,
            release: Some("Furiosa SDK 2026-03-13"),
            checkpoint_revision: None,
            timing_boundary: None,
        },
        scale: Scale::PerStream,
        tokens_per_second: 40.0,
        approximate: false,
        source_url: QWEN3_BENCHMARK_URL,
        source_excerpt: QWEN3_SLO_EXCERPT,
        published_on: "2026-04-02",
        plan: QWEN3_32B_PLAN,
    },
    Claim {
        slug: "llama-3-1-8b-fp8-1card-180w",
        conditions: Conditions {
            model_id: "meta-llama/Llama-3.1-8B",
            precision: Precision::Fp8,
            cards: 1,
            batch_size: None,
            prompt_tokens: None,
            generated_tokens: None,
            release: Some("Furiosa SDK 2025-02"),
            checkpoint_revision: None,
            timing_boundary: None,
        },
        scale: Scale::Aggregate,
        tokens_per_second: 3000.0,
        approximate: false,
        source_url: LLAMA_THROUGHPUT_URL,
        source_excerpt: LLAMA_THROUGHPUT_EXCERPT,
        published_on: "2025-02-24",
        plan: LLAMA_8B_PLAN,
    },
    Claim {
        slug: "ten-billion-class-1card-low",
        conditions: Conditions {
            model_id: "ten-billion-parameter class",
            precision: Precision::Unstated,
            cards: 1,
            batch_size: None,
            prompt_tokens: None,
            generated_tokens: None,
            release: None,
            checkpoint_revision: None,
            timing_boundary: None,
        },
        scale: Scale::Aggregate,
        tokens_per_second: 2000.0,
        approximate: false,
        source_url: HOT_CHIPS_URL,
        source_excerpt: HOT_CHIPS_EXCERPT,
        published_on: "2024-08-26",
        plan: TEN_BILLION_PLAN,
    },
    Claim {
        slug: "ten-billion-class-1card-high",
        conditions: Conditions {
            model_id: "ten-billion-parameter class",
            precision: Precision::Unstated,
            cards: 1,
            batch_size: None,
            prompt_tokens: None,
            generated_tokens: None,
            release: None,
            checkpoint_revision: None,
            timing_boundary: None,
        },
        scale: Scale::Aggregate,
        tokens_per_second: 3000.0,
        approximate: false,
        source_url: HOT_CHIPS_URL,
        source_excerpt: HOT_CHIPS_EXCERPT,
        published_on: "2024-08-26",
        plan: TEN_BILLION_PLAN,
    },
];

/// Address of the four-card Qwen3-32B publication.
pub const QWEN3_BENCHMARK_URL: &str =
    "https://furiosa.ai/blog/rngd-rtx-pro-6000-real-world-efficiency-benchmark-qwen3";
/// Sentence the Qwen3-32B publication carries for its batch numbers.
pub const QWEN3_BATCH_EXCERPT: &str =
    "RNGD's performance for batch size of 64 (b64) improved from \
     approximately 1,200 TPS to 1,500 TPS, and batch size of 32 (b32) \
     improved from approximately 750 TPS to 1,100 TPS";
/// Sentence the Qwen3-32B publication carries for its per-user target.
pub const QWEN3_SLO_EXCERPT: &str =
    "RNGD delivered this level of performance at industry-standard SLO of \
     20-40 Tokens Per Second (TPS) per user";
/// Address of the single-card Llama 3.1 8B publication.
pub const LLAMA_THROUGHPUT_URL: &str =
    "https://furiosa.ai/blog/demonstrating-high-speed-inference-throughput-with-the-furiosa-sdk";
/// Sentence the single-card Llama 3.1 8B publication carries.
pub const LLAMA_THROUGHPUT_EXCERPT: &str =
    "industry-leading average throughput of 3,000 tokens per second at 180W";
/// Address of the RNGD introduction press release.
pub const HOT_CHIPS_URL: &str =
    "https://furiosa.ai/blog/rngd-hot-chips-press-release";
/// Sentence the RNGD introduction press release carries.
pub const HOT_CHIPS_EXCERPT: &str =
    "A single RNGD PCIe card delivers 2,000 to 3,000 tokens per second \
     throughput performance (depending on context length) for models with \
     around 10 billion parameters.";

/// Device schedule for the four-card Qwen3-32B claims: one Tensor DMA pair
/// for each of the checkpoint's 32 billion parameters, scaled to one pair per
/// billion.
pub const QWEN3_32B_PLAN: Plan = Plan {
    prompt_tokens: 128,
    generated_tokens: 32,
    steps_per_token: 32,
    tile_bytes: 4096,
    cards: 1,
    batch_size: 1,
};
/// Device schedule for the single-card Llama 3.1 8B claim, at one Tensor DMA
/// pair per billion parameters.
pub const LLAMA_8B_PLAN: Plan = Plan {
    prompt_tokens: 128,
    generated_tokens: 32,
    steps_per_token: 8,
    tile_bytes: 4096,
    cards: 1,
    batch_size: 1,
};
/// Device schedule for the ten-billion-parameter class claims, at one Tensor
/// DMA pair per billion parameters.
pub const TEN_BILLION_PLAN: Plan = Plan {
    prompt_tokens: 128,
    generated_tokens: 32,
    steps_per_token: 10,
    tile_bytes: 4096,
    cards: 1,
    batch_size: 1,
};

/// One published peak device rate from the hardware specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeakRate {
    /// Stable name the pinned evidence carries.
    pub slug: &'static str,
    /// Unit the specification states.
    pub unit: &'static str,
    /// Value the specification states in that unit.
    pub value: u32,
    /// Address of the specification.
    pub source_url: &'static str,
}

/// Address of the RNGD hardware specification.
pub const SPECIFICATION_URL: &str =
    "https://developer.furiosa.ai/docs/v2024.2.1/en/overview/rngd.html";

/// Peak device rates the hardware specification publishes. The serving cases
/// report the share each measured run takes of [`HBM3_BANDWIDTH`], the one
/// rate a Tensor DMA schedule delivers against directly, and the arithmetic
/// rows stand beside the serving claims as the specification's own
/// denominators for a contraction schedule.
pub const PEAK_RATES: [PeakRate; 5] = [
    PeakRate {
        slug: "bf16-tflops",
        unit: "TFLOPS",
        value: 256,
        source_url: SPECIFICATION_URL,
    },
    PeakRate {
        slug: "fp8-tflops",
        unit: "TFLOPS",
        value: 512,
        source_url: SPECIFICATION_URL,
    },
    PeakRate {
        slug: "int8-tops",
        unit: "TOPS",
        value: 512,
        source_url: SPECIFICATION_URL,
    },
    PeakRate {
        slug: "int4-tops",
        unit: "TOPS",
        value: 1024,
        source_url: SPECIFICATION_URL,
    },
    HBM3_BANDWIDTH,
];

/// Memory bandwidth the hardware specification publishes, in decimal
/// gigabytes per second. A Tensor DMA schedule moves bytes against this rate,
/// so every serving case reports the share of it the run delivers.
pub const HBM3_BANDWIDTH: PeakRate = PeakRate {
    slug: "hbm3-bandwidth-gb-per-second",
    unit: "GB/s",
    value: 1500,
    source_url: SPECIFICATION_URL,
};

/// Convert a device counter value to a double exactly for every value a
/// 53-bit significand holds.
pub fn widen(value: u64) -> f64 {
    let high = u32::try_from(value >> 32).unwrap_or(u32::MAX);
    let low = u32::try_from(value & 0xffff_ffff).unwrap_or(0);
    f64::from(high) * 4_294_967_296.0 + f64::from(low)
}

/// Tokens per second one generation reaches under one timing boundary.
///
/// `token_seconds[i]` holds the wall duration of generated token `i`, and
/// index zero holds the prefill span alongside the first token. Request
/// throughput divides every generated token by the whole span, decode
/// throughput drops the first token and its span, and prefill throughput
/// divides `prompt_tokens` by the first launch that carries them.
///
/// # Errors
/// Rejects an empty schedule, a duration that reads zero or negative, a
/// duration outside the finite range, a decode boundary over a single
/// generated token, and a prefill boundary over an empty prompt.
pub fn tokens_per_second(
    metric: Metric,
    prompt_tokens: u32,
    token_seconds: &[f64],
) -> Result<f64> {
    if token_seconds.is_empty() {
        return Err(Error::Invalid("a generation carries one token"));
    }
    if token_seconds.iter().any(|value| !(value.is_finite() && *value > 0.0)) {
        return Err(Error::Invalid("token durations stay finite and positive"));
    }
    let total = token_seconds.iter().sum::<f64>();
    let first = match token_seconds.first() {
        Some(value) => *value,
        None => return Err(Error::Invalid("a generation carries one token")),
    };
    let (tokens, span) = match metric {
        Metric::RequestTokensPerSecond => (token_seconds.len(), total),
        Metric::DecodeTokensPerSecond => {
            if token_seconds.len() < 2 {
                return Err(Error::Invalid(
                    "a decode boundary counts a second token",
                ));
            }
            (token_seconds.len() - 1, total - first)
        }
        Metric::PrefillTokensPerSecond => {
            if prompt_tokens == 0 {
                return Err(Error::Invalid(
                    "a prefill boundary counts one prompt token",
                ));
            }
            let counted = usize::try_from(prompt_tokens)
                .map_err(|_| Error::Invalid("prompt count exceeds a word"))?;
            (counted, first)
        }
    };
    let counted = u32::try_from(tokens)
        .map_err(|_| Error::Invalid("token count exceeds a word"))?;
    if !(span.is_finite() && span > 0.0) {
        return Err(Error::Invalid("a counted span stays finite and positive"));
    }
    Ok(f64::from(counted) / span)
}

/// Gigabytes per second a schedule delivers when it moves `bytes` in
/// `seconds`, on the decimal gigabyte the hardware specification states.
///
/// # Errors
/// Rejects a span outside the finite positive range.
pub fn gigabytes_per_second(bytes: u64, seconds: f64) -> Result<f64> {
    if !(seconds.is_finite() && seconds > 0.0) {
        return Err(Error::Invalid("a delivered span stays positive"));
    }
    Ok(widen(bytes) / seconds / 1_000_000_000.0)
}

/// Measured throughput divided by a published throughput.
///
/// # Errors
/// Rejects a published or measured value outside the finite positive range.
pub fn ratio(measured: f64, published: f64) -> Result<f64> {
    if !(published.is_finite() && published > 0.0) {
        return Err(Error::Invalid("a published rate stays positive"));
    }
    if !(measured.is_finite() && measured >= 0.0) {
        return Err(Error::Invalid("a measured rate stays finite"));
    }
    Ok(measured / published)
}

/// One timed device run as the control task publishes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// `CNTFRQ_EL0` as the device reports it, in ticks per second.
    pub frequency: u64,
    /// `CNTVCT_EL0` the task reads before the first queue submission.
    pub start: u64,
    /// `CNTVCT_EL0` the task reads after the last queue retirement.
    pub end: u64,
    /// Tensor DMA iterations the queue retires inside the span.
    pub iterations: u64,
    /// Status word: 0 for a complete run, 1 for an occupied queue, 2 for an
    /// exhausted poll budget.
    pub status: u64,
}

impl Timing {
    /// Read the 64-byte record the timed task publishes.
    ///
    /// # Errors
    /// Rejects a status word outside the three the task writes.
    pub fn decode(record: &[u8; RECORD_BYTES]) -> Result<Self> {
        let word = |index: usize| {
            u64::from_le_bytes(
                record[index * 8..index * 8 + 8]
                    .try_into()
                    .unwrap_or([0; 8]),
            )
        };
        let status = word(4);
        if status > 2 {
            return Err(Error::Invalid("unknown timed record status"));
        }
        Ok(Self {
            frequency: word(0),
            start: word(1),
            end: word(2),
            iterations: word(3),
            status,
        })
    }

    /// Counter ticks the timed span covers.
    ///
    /// # Errors
    /// Rejects a span whose end reads below its start.
    pub fn ticks(&self) -> Result<u64> {
        self.end
            .checked_sub(self.start)
            .ok_or(Error::Invalid("the device counter runs forward"))
    }

    /// Seconds the timed span covers at the device counter frequency.
    ///
    /// # Errors
    /// Rejects a frequency of zero and a span whose end reads below its start.
    pub fn seconds(&self) -> Result<f64> {
        if self.frequency == 0 {
            return Err(Error::Invalid("the device counter reports a rate"));
        }
        Ok(widen(self.ticks()?) / widen(self.frequency))
    }
}

fn movz(register: u32, immediate: u16) -> u32 {
    0xd280_0000 | (u32::from(immediate) << 5) | register
}

fn movk(register: u32, immediate: u16, shift: u32) -> u32 {
    0xf280_0000 | (shift << 21) | (u32::from(immediate) << 5) | register
}

fn branch(delta: i32) -> u32 {
    0x1400_0000 | (delta.cast_unsigned() & 0x03ff_ffff)
}

fn branch_if(delta: i32, condition: u32) -> u32 {
    0x5400_0000 | ((delta.cast_unsigned() & 0x0007_ffff) << 5) | condition
}

fn branch_if_zero(register: u32, delta: i32) -> u32 {
    0xb400_0000 | ((delta.cast_unsigned() & 0x0007_ffff) << 5) | register
}

fn load(destination: u32, base: u32, offset: u32) -> u32 {
    0xf940_0000 | ((offset / 8) << 10) | (base << 5) | destination
}

fn store(source: u32, base: u32, offset: u32) -> u32 {
    0xf900_0000 | ((offset / 8) << 10) | (base << 5) | source
}

fn add_immediate(destination: u32, base: u32, immediate: u32) -> u32 {
    0x9100_0000 | (immediate << 10) | (base << 5) | destination
}

/// Word index of the queue-busy status writer inside the timed task.
const BUSY: usize = 55;
/// Word index of the record writer inside the timed task.
const FINISH: usize = 56;
/// Word index of the loop head inside the timed task.
const LOOP: usize = 20;
/// Word index of the retirement poll inside the timed task.
const POLL: usize = 45;
/// Word index of the iteration accounting inside the timed task.
const NEXT: usize = 52;

fn offset(from: usize, to: usize) -> Result<i32> {
    let from = i32::try_from(from)
        .map_err(|_| Error::Invalid("task index exceeds a word"))?;
    let to = i32::try_from(to)
        .map_err(|_| Error::Invalid("task index exceeds a word"))?;
    Ok(to - from)
}

/// Emit an ARM control task that runs `iterations` Tensor DMA pairs through
/// the Tensor Unit Controller queue and publishes the device counter span the
/// run occupies.
///
/// The `record` address receives five little-endian words: `CNTFRQ_EL0`, the
/// `CNTVCT_EL0` reading before the first submission, the reading after the
/// last retirement, the retired iteration count, and a status word. The
/// address lies in caller-owned DRAM on a 64-byte boundary so the task's
/// single cache-line clean publishes the whole record. The task exits with
/// status zero for every outcome, so one timed run leaves the session
/// available for the next one.
///
/// # Errors
/// Rejects an empty schedule, a record address off a 64-byte boundary, and a
/// record address of zero.
pub fn timed_task(
    descriptor: &[u8; 256],
    iterations: u32,
    record: u64,
) -> Result<[u8; TASK_BYTES]> {
    if iterations == 0 {
        return Err(Error::Invalid("a timed run carries one iteration"));
    }
    if record == 0 || !record.is_multiple_of(64) {
        return Err(Error::Invalid("a timed record needs a 64-byte alignment"));
    }
    let dma = u32::from_le_bytes(tuc::dma_write([0, 1, 2, 3])?);
    let wait = u32::from_le_bytes(tuc::wait_dma_zero());
    let part = |value: u64, shift: u32| -> u16 {
        u16::try_from((value >> shift) & 0xffff).unwrap_or(0)
    };
    let low = |value: u32| part(u64::from(value), 0);
    let high = |value: u32| part(u64::from(value), 16);
    let descriptor_delta = offset(12 * 4, DESCRIPTOR_OFFSET)?;
    let words: [u32; 70] = [
        // 0x00: x10 = TUC base.
        movz(10, 0),
        movk(10, 0x0c00, 1),
        // 0x08: x16 = record address.
        movz(16, part(record, 0)),
        movk(16, part(record, 16), 1),
        movk(16, part(record, 32), 2),
        movk(16, part(record, 48), 3),
        // 0x18: x14 = remaining iterations; x6, x5, x7, x8 = accounting.
        movz(14, low(iterations)),
        movk(14, high(iterations), 1),
        movz(6, 0),
        movz(5, 0),
        movz(7, 0),
        movz(8, 0),
        // 0x30: x13 = descriptor address; x9 = counter frequency.
        0x1000_0000 | (descriptor_delta.cast_unsigned() >> 2 << 5) | 13,
        0xd53b_e009,
        // 0x38: read head and tail; an occupied queue reports status 1.
        load(11, 10, 0x20),
        load(12, 10, 0x28),
        0xeb0c_017f,
        branch_if(offset(17, BUSY)?, 1),
        // 0x48: fence the counter read, then open the timed span.
        0xd503_3fdf,
        0xd53b_e048,
        // 0x50: loop head; an exhausted schedule closes the span.
        branch_if_zero(14, offset(LOOP, FINISH)?),
        // 0x54: registers 0..=3 carry the descriptor and three sentinels.
        add_immediate(17, 10, 0x200),
        store(13, 17, 0),
        movz(1, 0xffff),
        movk(1, 0xffff, 1),
        store(1, 17, 8),
        store(1, 17, 16),
        store(1, 17, 24),
        // 0x70: x2 = queue entries; publish DMA_W at the tail.
        add_immediate(2, 10, 0x100),
        movz(1, low(dma)),
        movk(1, high(dma), 1),
        0x8b0c_0843,
        0xb900_0061,
        add_immediate(12, 12, 1),
        0xd340_158c,
        // 0x8c: publish WAIT at the next tail entry.
        movz(1, low(wait)),
        movk(1, high(wait), 1),
        0x8b0c_0843,
        0xb900_0061,
        add_immediate(12, 12, 1),
        0xd340_158c,
        // 0xa4: fence the entries, publish the tail, arm the poll budget.
        0xd503_3f9f,
        store(12, 10, 0x28),
        movz(15, low(POLL_BUDGET)),
        movk(15, high(POLL_BUDGET), 1),
        // 0xb4: bounded poll for the head to reach the published tail.
        load(11, 10, 0x20),
        0xeb0c_017f,
        branch_if(offset(47, NEXT)?, 0),
        0xf100_05ef,
        branch_if(offset(49, POLL)?, 1),
        // 0xc8: an exhausted budget reports status 2 and closes the span.
        movz(5, 2),
        branch(offset(51, FINISH)?),
        // 0xd0: one retirement advances the accounting.
        0x9100_04c6,
        0xd100_05ce,
        branch(offset(54, LOOP)?),
        // 0xdc: an occupied queue reports status 1.
        movz(5, 1),
        // 0xe0: close the timed span and publish the record.
        0xd503_3fdf,
        0xd53b_e047,
        store(9, 16, 0),
        store(8, 16, 8),
        store(7, 16, 16),
        store(6, 16, 24),
        store(5, 16, 32),
        0xd503_3f9f,
        0xd50b_7a30,
        0xd503_3f9f,
        // 0x108: exit(0) through the pinned firmware coroutine.
        0xd280_0000,
        0x5282_1809,
        0x72a0_0029,
        0xd61f_0120,
    ];
    let mut bytes = [0; TASK_BYTES];
    for (output, word) in bytes[..DESCRIPTOR_OFFSET]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(words)
    {
        output.copy_from_slice(&word.to_le_bytes());
    }
    bytes[DESCRIPTOR_OFFSET..].copy_from_slice(descriptor);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: u64 = 0xc0_1098_0000;

    fn descriptor() -> [u8; 256] {
        QWEN3_32B_PLAN
            .tile_descriptor(0xc0_1098_1000, 0xc0_1098_2000)
            .expect("tile descriptor")
    }

    fn word(task: &[u8; TASK_BYTES], index: usize) -> u32 {
        u32::from_le_bytes(
            task[index * 4..index * 4 + 4].try_into().expect("word"),
        )
    }

    #[test]
    fn every_claim_keeps_its_source_and_a_positive_published_rate() {
        for claim in CLAIMS {
            assert!(claim.source_url.starts_with("https://"), "{}", claim.slug);
            assert!(!claim.source_excerpt.is_empty(), "{}", claim.slug);
            assert!(claim.tokens_per_second > 0.0, "{}", claim.slug);
            assert_eq!(claim.published_on.len(), 10, "{}", claim.slug);
            assert!(claim.plan.generated_tokens >= 2, "{}", claim.slug);
            assert!(claim.per_stream_target().expect("target") > 0.0);
        }
    }

    #[test]
    fn claim_slugs_stay_distinct() {
        for (index, claim) in CLAIMS.iter().enumerate() {
            for other in &CLAIMS[index + 1..] {
                assert_ne!(claim.slug, other.slug);
            }
        }
    }

    #[test]
    fn an_aggregate_claim_divides_by_the_streams_it_covers() {
        let claim = CLAIMS[0];
        assert_eq!(claim.scale, Scale::Aggregate);
        // Four cards times batch 64 carry 256 streams of the 1,500 TPS total.
        assert!((claim.per_stream_target().expect("target") - 1500.0 / 256.0)
            .abs()
            < 1e-12);
        let per_user = CLAIMS[4];
        assert_eq!(per_user.scale, Scale::PerStream);
        assert_eq!(per_user.per_stream_target().expect("target"), 20.0);
    }

    #[test]
    fn request_throughput_counts_every_token_over_the_whole_span() {
        let seconds = [4.0, 1.0, 1.0, 2.0];
        let value =
            tokens_per_second(Metric::RequestTokensPerSecond, 128, &seconds)
                .expect("request throughput");
        assert!((value - 4.0 / 8.0).abs() < 1e-12);
    }

    #[test]
    fn decode_throughput_drops_the_first_token_and_its_span() {
        let seconds = [4.0, 1.0, 1.0, 2.0];
        let value =
            tokens_per_second(Metric::DecodeTokensPerSecond, 128, &seconds)
                .expect("decode throughput");
        assert!((value - 3.0 / 4.0).abs() < 1e-12);
        assert!(
            tokens_per_second(Metric::DecodeTokensPerSecond, 128, &[1.0])
                .is_err()
        );
        assert!(
            tokens_per_second(Metric::RequestTokensPerSecond, 128, &[]).is_err()
        );
        assert!(
            tokens_per_second(Metric::RequestTokensPerSecond, 128, &[0.0])
                .is_err()
        );
    }

    #[test]
    fn prefill_throughput_counts_the_prompt_over_the_first_launch() {
        let seconds = [4.0, 1.0, 1.0, 2.0];
        let value =
            tokens_per_second(Metric::PrefillTokensPerSecond, 128, &seconds)
                .expect("prefill throughput");
        assert!((value - 128.0 / 4.0).abs() < 1e-12);
        // An empty prompt leaves the prefill boundary without a numerator.
        assert!(
            tokens_per_second(Metric::PrefillTokensPerSecond, 0, &seconds)
                .is_err()
        );
        assert!(Metric::PrefillTokensPerSecond.counts_prompt_tokens());
        assert!(!Metric::DecodeTokensPerSecond.counts_prompt_tokens());
    }

    #[test]
    fn three_boundaries_divide_one_generation() {
        assert_eq!(Metric::ALL.len(), 3);
        let names: Vec<&str> = Metric::ALL.iter().map(|m| m.name()).collect();
        assert_eq!(
            names,
            [
                "decode_tokens_per_second",
                "prefill_tokens_per_second",
                "request_tokens_per_second"
            ]
        );
    }

    #[test]
    fn delivered_bandwidth_divides_moved_bytes_by_the_span() {
        let value = gigabytes_per_second(3_000_000_000, 2.0)
            .expect("delivered bandwidth");
        assert!((value - 1.5).abs() < 1e-12);
        assert!(gigabytes_per_second(1, 0.0).is_err());
        assert_eq!(HBM3_BANDWIDTH.value, 1500);
        assert_eq!(HBM3_BANDWIDTH.unit, "GB/s");
    }

    #[test]
    fn ratio_divides_a_measured_rate_by_a_published_rate() {
        assert_eq!(ratio(150.0, 1500.0).expect("ratio"), 0.1);
        assert!(ratio(1.0, 0.0).is_err());
        assert!(ratio(f64::NAN, 1.0).is_err());
    }

    #[test]
    fn the_first_launch_carries_the_prompt_and_later_launches_one_step() {
        let plan = QWEN3_32B_PLAN;
        assert_eq!(
            plan.iterations(0).expect("prefill"),
            plan.prompt_tokens * plan.steps_per_token + plan.steps_per_token
        );
        assert_eq!(plan.iterations(1).expect("step"), plan.steps_per_token);
        assert!(plan.iterations(plan.generated_tokens).is_err());
        let expected = u64::from(plan.tile_bytes)
            * u64::from(
                plan.steps_per_token * (plan.prompt_tokens + 1)
                    + plan.steps_per_token * (plan.generated_tokens - 1),
            );
        assert_eq!(plan.total_bytes().expect("total"), expected);
    }

    #[test]
    fn a_tile_descriptor_spans_whole_thirty_two_byte_elements() {
        let bytes = descriptor();
        let limit = u16::from_le_bytes(
            bytes[32..34].try_into().expect("first source limit"),
        );
        assert_eq!(u32::from(limit) * ELEMENT_BYTES, QWEN3_32B_PLAN.tile_bytes);
        let stride = i32::from_le_bytes(
            bytes[48..52].try_into().expect("first source stride"),
        );
        assert_eq!(stride, 32);
        let mut odd = QWEN3_32B_PLAN;
        odd.tile_bytes = 33;
        assert!(odd.tile_descriptor(0, 256).is_err());
    }

    #[test]
    fn the_timed_task_appends_its_descriptor_at_a_256_byte_boundary() {
        let bytes = descriptor();
        let task = timed_task(&bytes, 4, RECORD).expect("task");
        assert_eq!(&task[DESCRIPTOR_OFFSET..], &bytes[..]);
        assert!(DESCRIPTOR_OFFSET.is_multiple_of(256));
    }

    #[test]
    fn the_timed_task_reads_the_architectural_virtual_counter() {
        let task = timed_task(&descriptor(), 4, RECORD).expect("task");
        // MRS x9, CNTFRQ_EL0 and MRS x8/x7, CNTVCT_EL0.
        assert_eq!(word(&task, 13), 0xd53b_e009);
        assert_eq!(word(&task, 19), 0xd53b_e048);
        assert_eq!(word(&task, 57), 0xd53b_e047);
        // Each counter read follows an instruction barrier.
        assert_eq!(word(&task, 18), 0xd503_3fdf);
        assert_eq!(word(&task, 56), 0xd503_3fdf);
    }

    #[test]
    fn the_timed_task_materializes_its_iteration_count_and_record() {
        let task = timed_task(&descriptor(), 0x0002_0003, RECORD).expect("task");
        let immediate = |index: usize| u64::from((word(&task, index) >> 5) & 0xffff);
        assert_eq!(immediate(6) | (immediate(7) << 16), 0x0002_0003);
        let mut rebuilt = 0_u64;
        for (index, slot) in (2..6).enumerate() {
            rebuilt |= immediate(slot) << (16 * index);
        }
        assert_eq!(rebuilt, RECORD);
    }

    #[test]
    fn the_timed_task_branches_land_on_their_status_writers() {
        let task = timed_task(&descriptor(), 4, RECORD).expect("task");
        let conditional = |index: usize| {
            let raw = word(&task, index);
            let delta = (raw >> 5) & 0x7ffff;
            let delta = i64::from(delta)
                - if delta & 0x40000 != 0 { 0x80000 } else { 0 };
            usize::try_from(i64::try_from(index).expect("index") + delta)
                .expect("target")
        };
        assert_eq!(conditional(17), BUSY, "an occupied queue");
        assert_eq!(conditional(20), FINISH, "an exhausted schedule");
        assert_eq!(conditional(47), NEXT, "one retirement");
        assert_eq!(conditional(49), POLL, "another poll");
        assert_eq!(word(&task, BUSY), movz(5, 1));
        assert_eq!(word(&task, 50), movz(5, 2));
        let unconditional = |index: usize| {
            let raw = word(&task, index);
            assert_eq!(raw & 0xfc00_0000, 0x1400_0000, "unconditional branch");
            let delta = raw & 0x03ff_ffff;
            let delta = i64::from(delta)
                - if delta & 0x0200_0000 != 0 { 0x0400_0000 } else { 0 };
            usize::try_from(i64::try_from(index).expect("index") + delta)
                .expect("target")
        };
        assert_eq!(unconditional(51), FINISH, "an exhausted budget");
        assert_eq!(unconditional(54), LOOP, "the next iteration");
    }

    #[test]
    fn the_timed_task_publishes_the_command_pair_the_queue_consumes() {
        let task = timed_task(&descriptor(), 4, RECORD).expect("task");
        let published = |low: usize, high: usize| {
            ((word(&task, high) >> 5) & 0xffff) << 16
                | ((word(&task, low) >> 5) & 0xffff)
        };
        assert_eq!(
            published(29, 30),
            u32::from_le_bytes(tuc::dma_write([0, 1, 2, 3]).expect("DMA_W"))
        );
        assert_eq!(
            published(35, 36),
            u32::from_le_bytes(tuc::wait_dma_zero())
        );
    }

    #[test]
    fn the_timed_task_exits_with_status_zero_for_every_outcome() {
        let task = timed_task(&descriptor(), 4, RECORD).expect("task");
        assert_eq!(&task[264..280], &super::super::task::exit(0)[..]);
    }

    #[test]
    fn empty_schedules_and_misaligned_records_are_rejected() {
        let bytes = descriptor();
        assert!(timed_task(&bytes, 0, RECORD).is_err());
        assert!(timed_task(&bytes, 4, RECORD + 32).is_err());
        assert!(timed_task(&bytes, 4, 0).is_err());
    }

    #[test]
    fn a_timed_record_decodes_into_a_span() {
        let mut record = [0; RECORD_BYTES];
        record[..8].copy_from_slice(&25_000_000_u64.to_le_bytes());
        record[8..16].copy_from_slice(&1_000_u64.to_le_bytes());
        record[16..24].copy_from_slice(&26_000_000_u64.to_le_bytes());
        record[24..32].copy_from_slice(&96_u64.to_le_bytes());
        let timing = Timing::decode(&record).expect("timing");
        assert_eq!(timing.iterations, 96);
        assert_eq!(timing.status, 0);
        assert_eq!(timing.ticks().expect("ticks"), 25_999_000);
        assert!((timing.seconds().expect("seconds") - 1.03996).abs() < 1e-9);
        record[32] = 7;
        assert!(Timing::decode(&record).is_err());
    }

    #[test]
    fn widening_a_counter_value_keeps_every_bit_below_the_significand() {
        assert_eq!(widen(0), 0.0);
        assert_eq!(widen(1), 1.0);
        assert_eq!(widen(u64::from(u32::MAX)), 4_294_967_295.0);
        assert_eq!(widen(1 << 40), 1_099_511_627_776.0);
    }

    #[test]
    fn peak_rates_keep_the_specification_numbers() {
        assert_eq!(PEAK_RATES[0].value, 256);
        assert_eq!(PEAK_RATES[3].value, 1024);
        for rate in PEAK_RATES {
            assert_eq!(rate.source_url, SPECIFICATION_URL);
            assert!(rate.value > 0);
        }
    }

    #[test]
    fn open_conditions_name_what_a_publication_leaves_out() {
        assert_eq!(
            CLAIMS[0].conditions.open(),
            [
                Some("precision"),
                None,
                Some("prompt_tokens"),
                Some("generated_tokens"),
                Some("checkpoint_revision"),
                Some("throughput_timing_boundary"),
            ]
        );
        assert_eq!(
            CLAIMS[7].conditions.open(),
            [
                None,
                Some("batch_size"),
                Some("prompt_tokens"),
                Some("generated_tokens"),
                Some("checkpoint_revision"),
                Some("throughput_timing_boundary"),
            ]
        );
        // Every publication leaves its timing boundary open, so a probe row
        // names the boundary it measures under and the publication reads
        // "open" beside it.
        for claim in CLAIMS {
            assert_eq!(claim.conditions.boundary_name(), "open", "{}", claim.slug);
        }
    }
}
