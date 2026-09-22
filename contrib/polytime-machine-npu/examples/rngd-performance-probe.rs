//! Measure decode, prefill and request throughput on hardware and report the
//! ratio against every published RNGD serving-throughput claim in one run.
//!
//! The run covers the whole field space of the requirement: ten published
//! claims, each under the three timing boundaries a serving generation
//! divides into (request throughput over the whole span, decode throughput
//! over the span after the first token, prefill throughput over the first
//! launch that carries the prompt) and under both clocks that observe one
//! generation (the device `CNTVCT_EL0` counter the timed control task reads,
//! and the host monotonic clock that brackets each launch). Sixty cases leave
//! one session.
//!
//! Each claim runs its own device schedule: one launch per generated token,
//! with the prompt's prefill share folded into the first launch, so the three
//! timing boundaries separate exactly as a serving stack's own boundaries do.
//! Every case carries the published number, the measured number, the ratio, an
//! independent recomputation this example performs from the recorded per-token
//! spans alone, and a match flag.
//!
//! The device clock takes its rate from `CNTFRQ_EL0` alone. A counter that
//! reports no rate leaves its cases marked as missing their measurement model,
//! so a device span never borrows the host span it stands beside.
use polytime_machine_npu::arch::furiosa::rngd::{
    benchmark::{self, Claim, Clock, Metric, Plan, RECORD_BYTES, Timing},
    runtime::Session,
};
use std::{
    error::Error,
    thread::sleep,
    time::{Duration, Instant},
};

/// Probe window: a 64-KiB region distinct from every other probe's window.
const RECORD: u64 = 0xc010_9800_00;
/// Source tile the timed Tensor DMA schedule reads.
const SOURCE: u64 = 0xc010_9810_00;
/// Destination tile the timed Tensor DMA schedule writes.
const DESTINATION: u64 = 0xc010_9820_00;
const REOPEN_ATTEMPTS: u32 = 40;
const REOPEN_PAUSE: Duration = Duration::from_millis(1500);
const SETTLE_PAUSE: Duration = Duration::from_millis(200);
/// Relative distance the library metric and the independent recomputation
/// keep from each other.
const TOLERANCE: f64 = 1e-9;
/// Nanoseconds in one second.
const NANOS: f64 = 1_000_000_000.0;

fn open(chip: u8, boot: &[u8], firmware: &[u8]) -> Result<Session, Box<dyn Error>> {
    let mut last = None;
    for attempt in 0..REOPEN_ATTEMPTS {
        match Session::open(chip, boot, firmware, Duration::from_secs(5)) {
            Ok(session) => return Ok(session),
            Err(error) => {
                eprintln!("chip {chip} reopen attempt {attempt}: {error}");
                last = Some(error);
                sleep(REOPEN_PAUSE);
            }
        }
    }
    Err(last.map_or_else(|| "no reopen attempt ran".into(), Box::<dyn Error>::from))
}

/// Chip holder that reopens the session after any launch error, so one held
/// queue costs one launch and the remaining cases keep running.
struct Chip<'a> {
    chip: u8,
    boot: &'a [u8],
    firmware: &'a [u8],
    session: Option<Session>,
}

impl<'a> Chip<'a> {
    /// A holder that opens its session on first use.
    fn new(chip: u8, boot: &'a [u8], firmware: &'a [u8]) -> Self {
        Self { chip, boot, firmware, session: None }
    }

    /// The live session, opening the chip when a previous launch dropped it.
    fn ready(&mut self) -> Result<&mut Session, String> {
        if self.session.is_none() {
            sleep(SETTLE_PAUSE);
            match open(self.chip, self.boot, self.firmware) {
                Ok(session) => self.session = Some(session),
                Err(error) => return Err(error.to_string()),
            }
        }
        self.session
            .as_mut()
            .ok_or_else(|| "the chip stays closed".to_string())
    }

    /// Drop the session so the next launch reopens the chip.
    fn reset(&mut self) {
        self.session = None;
    }
}

/// One launch of one token step, as the device and the host each observe it.
struct Launch {
    timing: Timing,
    ticks: u64,
    host_nanos: u64,
    planned_iterations: u32,
}

/// Throughput the example computes without the crate's own helper: request
/// throughput counts every generated token over the summed spans, decode
/// throughput counts the tokens after the first over the spans after the
/// first, and prefill throughput counts the prompt over the first span.
fn independent_model(
    metric: Metric,
    prompt_tokens: u32,
    seconds: &[f64],
) -> Result<f64, String> {
    let first = match seconds.first() {
        Some(value) => *value,
        None => return Err("a generation carries one token".to_string()),
    };
    if seconds.iter().any(|value| !(value.is_finite() && *value > 0.0)) {
        return Err("token durations stay finite and positive".to_string());
    }
    if metric.counts_prompt_tokens() && prompt_tokens == 0 {
        return Err("a prefill boundary counts one prompt token".to_string());
    }
    let counted: &[f64] = match metric {
        Metric::RequestTokensPerSecond => seconds,
        Metric::PrefillTokensPerSecond => &seconds[..1],
        Metric::DecodeTokensPerSecond => match seconds.get(1..) {
            Some(tail) if !tail.is_empty() => tail,
            _ => {
                return Err("a decode boundary counts a second token".to_string())
            }
        },
    };
    let mut span = 0.0_f64;
    let mut tokens = 0.0_f64;
    for value in counted {
        span += *value;
        tokens += 1.0;
    }
    if metric.counts_prompt_tokens() {
        // The prefill boundary counts the prompt the plan feeds over the one
        // launch that carries it.
        tokens = f64::from(prompt_tokens);
        span = first;
    }
    if !(span.is_finite() && span > 0.0) {
        return Err("a counted span stays finite and positive".to_string());
    }
    Ok(tokens / span)
}

/// Relative distance between two rates.
fn distance(left: f64, right: f64) -> f64 {
    let scale = if right.abs() > 0.0 { right.abs() } else { 1.0 };
    (left - right).abs() / scale
}

/// Seconds a host duration covers.
fn host_seconds(nanos: u64) -> f64 {
    benchmark::widen(nanos) / NANOS
}

/// A finite value as JSON carries it. A value outside the finite range reads
/// as null, so a row never claims a number the arithmetic declined to produce.
fn number(value: f64) -> serde_json::Value {
    if value.is_finite() {
        serde_json::json!(value)
    } else {
        serde_json::Value::Null
    }
}

/// Per-token seconds under one clock. The device clock divides the counter
/// span by the rate `CNTFRQ_EL0` reports, and a rate of zero leaves the clock
/// without a reading.
fn token_seconds(
    launches: &[Launch],
    clock: Clock,
    frequency: u64,
) -> Result<Vec<f64>, String> {
    let mut seconds = Vec::with_capacity(launches.len());
    for launch in launches {
        let value = match clock {
            Clock::Host => host_seconds(launch.host_nanos),
            Clock::Device => {
                if frequency == 0 {
                    return Err(
                        "the device counter reports no rate".to_string()
                    );
                }
                benchmark::widen(launch.ticks) / benchmark::widen(frequency)
            }
        };
        if !(value.is_finite() && value > 0.0) {
            return Err(format!("{} reads an empty span", clock.name()));
        }
        seconds.push(value);
    }
    if seconds.is_empty() {
        return Err("a generation carries one token".to_string());
    }
    Ok(seconds)
}

/// Conditions the publication states, as a probe row carries them.
fn conditions(claim: &Claim) -> serde_json::Value {
    let open: Vec<&str> = claim.conditions.open().into_iter().flatten().collect();
    serde_json::json!({
        "model_id": claim.conditions.model_id,
        "precision": claim.conditions.precision.name(),
        "cards": claim.conditions.cards,
        "batch_size": claim.conditions.batch_size,
        "prompt_tokens": claim.conditions.prompt_tokens,
        "generated_tokens": claim.conditions.generated_tokens,
        "release": claim.conditions.release,
        "checkpoint_revision": claim.conditions.checkpoint_revision,
        "published_timing_boundary": claim.conditions.boundary_name(),
        "scale": claim.scale.name(),
        "open_conditions": open,
    })
}

/// The device schedule a probe row carries.
fn plan_row(plan: &Plan) -> serde_json::Value {
    serde_json::json!({
        "prompt_tokens": plan.prompt_tokens,
        "generated_tokens": plan.generated_tokens,
        "steps_per_token": plan.steps_per_token,
        "tile_bytes": plan.tile_bytes,
        "cards": plan.cards,
        "batch_size": plan.batch_size,
        "total_bytes": plan.total_bytes().unwrap_or(0),
    })
}

/// One launch of one token step, with the session reopened after a fault.
fn launch(
    chip: &mut Chip,
    plan: &Plan,
    descriptor: &[u8; 256],
    tile: &[u8],
    token: u32,
) -> Result<Launch, String> {
    let planned_iterations =
        plan.iterations(token).map_err(|error| error.to_string())?;
    let task = benchmark::timed_task(descriptor, planned_iterations, RECORD)
        .map_err(|error| error.to_string())?;
    let zeros = [0_u8; RECORD_BYTES];
    let seeded: Vec<(u64, &[u8])> = if token == 0 {
        vec![(RECORD, &zeros[..]), (SOURCE, tile), (DESTINATION, tile)]
    } else {
        vec![(RECORD, &zeros[..])]
    };
    let session = chip.ready()?;
    let mut record = [0_u8; RECORD_BYTES];
    let started = Instant::now();
    let outcome = unsafe { session.execute_task(&task, &seeded, RECORD, &mut record) };
    let elapsed = started.elapsed();
    if let Err(error) = outcome {
        // A held queue survives the launch, so the chip reopens before the
        // next launch starts.
        chip.reset();
        return Err(error.to_string());
    }
    let host_nanos = u64::try_from(elapsed.as_nanos())
        .map_err(|_| "a host span exceeds a 64-bit nanosecond count".to_string())?;
    let timing = Timing::decode(&record).map_err(|error| {
        chip.reset();
        error.to_string()
    })?;
    let ticks = timing.ticks().map_err(|error| error.to_string())?;
    if timing.status != 0 {
        // A status word above zero reports an occupied queue or an exhausted
        // poll budget, both of which leave the queue holding work.
        chip.reset();
    }
    Ok(Launch { timing, ticks, host_nanos, planned_iterations })
}

/// Run one claim's whole generation and return every launch it produces
/// beside the first fault the run meets.
fn generate(chip: &mut Chip, plan: &Plan) -> (Vec<Launch>, Option<String>) {
    let descriptor = match plan.tile_descriptor(SOURCE, DESTINATION) {
        Ok(value) => value,
        Err(error) => return (Vec::new(), Some(error.to_string())),
    };
    let width = match usize::try_from(plan.tile_bytes) {
        Ok(value) => value,
        Err(_) => return (Vec::new(), Some("a tile exceeds an address".into())),
    };
    let tile = vec![0x5a_u8; width];
    let mut launches = Vec::new();
    let mut fault = None;
    for token in 0..plan.generated_tokens {
        match launch(chip, plan, &descriptor, &tile, token) {
            Ok(value) => launches.push(value),
            Err(error) => {
                eprintln!("token {token}: {error}");
                if fault.is_none() {
                    fault = Some(error);
                }
            }
        }
    }
    (launches, fault)
}

/// One measured case, as the row and the counters read it.
struct Case {
    observed: f64,
    expected: f64,
    matches: bool,
    reaches: bool,
    note: Option<String>,
}

/// Emit every case one claim produces and return how many miss their
/// measurement model and how many leave their published number unreached.
fn report(claim: &Claim, launches: &[Launch], fault: Option<&str>) -> (u32, u32) {
    let plan = claim.plan;
    let planned = usize::try_from(plan.generated_tokens).unwrap_or(usize::MAX);
    let frequency = launches.first().map_or(0, |launch| launch.timing.frequency);
    let complete = launches.len() == planned && fault.is_none();
    let schedule_holds = complete
        && launches.iter().all(|launch| {
            launch.timing.status == 0
                && launch.timing.iterations == u64::from(launch.planned_iterations)
                && launch.ticks > 0
        });
    let host_total: f64 =
        launches.iter().map(|launch| host_seconds(launch.host_nanos)).sum();
    let device_total: f64 = if frequency > 0 {
        launches
            .iter()
            .map(|launch| {
                benchmark::widen(launch.ticks) / benchmark::widen(frequency)
            })
            .sum()
    } else {
        f64::NAN
    };
    let device_inside_host = frequency > 0
        && device_total.is_finite()
        && device_total > 0.0
        && device_total <= host_total
        && launches.iter().all(|launch| {
            benchmark::widen(launch.ticks) / benchmark::widen(frequency)
                <= host_seconds(launch.host_nanos)
        });
    let target = claim.per_stream_target().unwrap_or(f64::NAN);
    let moved = plan.total_bytes().unwrap_or(0);
    let mut missed = 0;
    let mut unreached = 0;
    for clock in Clock::ALL {
        let spans = token_seconds(launches, clock, frequency);
        let delivered = spans.as_ref().ok().and_then(|seconds| {
            benchmark::gigabytes_per_second(moved, seconds.iter().sum()).ok()
        });
        for metric in Metric::ALL {
            let case = measure(
                claim,
                metric,
                spans.as_ref(),
                fault,
                schedule_holds,
                device_inside_host,
                target,
            );
            missed += u32::from(!case.matches);
            unreached += u32::from(!case.reaches);
            let seconds: &[f64] = spans.as_ref().map_or(&[], |value| value);
            println!(
                "{}",
                serde_json::json!({
                    "case": format!("{}/{}/{}", claim.slug, metric.name(), clock.name()),
                    "claim": claim.slug,
                    "metric": metric.name(),
                    "clock": clock.name(),
                    "conditions": conditions(claim),
                    "plan": plan_row(&plan),
                    "source_url": claim.source_url,
                    "source_excerpt": claim.source_excerpt,
                    "published_on": claim.published_on,
                    "published_tokens_per_second": claim.tokens_per_second,
                    "published_is_approximate": claim.approximate,
                    "comparison_basis": "the per-stream target the published conditions imply",
                    "per_stream_target_tokens_per_second": number(target),
                    "observed_tokens_per_second": number(case.observed),
                    "expected_tokens_per_second": number(case.expected),
                    "relative_distance": number(distance(case.observed, case.expected)),
                    "ratio_against_published": number(
                        benchmark::ratio(case.observed, claim.tokens_per_second)
                            .unwrap_or(f64::NAN),
                    ),
                    "ratio_against_per_stream_target": number(
                        benchmark::ratio(case.observed, target).unwrap_or(f64::NAN),
                    ),
                    "device_counter_frequency": frequency,
                    "device_span_seconds": number(device_total),
                    "host_span_seconds": number(host_total),
                    "device_span_inside_host_span": device_inside_host,
                    "schedule_holds": schedule_holds,
                    "launches_retired": launches.len(),
                    "launches_planned": plan.generated_tokens,
                    "bytes_moved": moved,
                    "delivered_gigabytes_per_second": delivered.map_or(
                        serde_json::Value::Null, number,
                    ),
                    "published_hbm3_gigabytes_per_second": benchmark::HBM3_BANDWIDTH.value,
                    "token_seconds": seconds,
                    "error": case.note,
                    "matches_measurement_model": case.matches,
                    "meets_published_claim": case.reaches,
                    "meets_aggregate_claim": case.observed >= claim.tokens_per_second,
                }),
            );
        }
    }
    (missed, unreached)
}

/// Compute one case: the library metric, the independent recomputation, and
/// the flags that decide whether the two agree on one sound measurement.
fn measure(
    claim: &Claim,
    metric: Metric,
    spans: Result<&Vec<f64>, &String>,
    fault: Option<&str>,
    schedule_holds: bool,
    device_inside_host: bool,
    target: f64,
) -> Case {
    let seconds = match spans {
        Ok(value) => value,
        Err(note) => {
            return Case {
                observed: f64::NAN,
                expected: f64::NAN,
                matches: false,
                reaches: false,
                note: Some(note.clone()),
            };
        }
    };
    let prompt = claim.plan.prompt_tokens;
    let observed = benchmark::tokens_per_second(metric, prompt, seconds);
    let expected = independent_model(metric, prompt, seconds);
    let (observed, expected, mut note) = match (observed, expected) {
        (Ok(left), Ok(right)) => (left, right, None),
        (Err(error), _) => (f64::NAN, f64::NAN, Some(error.to_string())),
        (_, Err(error)) => (f64::NAN, f64::NAN, Some(error)),
    };
    if note.is_none() {
        note = fault.map(str::to_string);
    }
    let agrees = observed.is_finite()
        && expected.is_finite()
        && distance(observed, expected) <= TOLERANCE;
    let matches = agrees && schedule_holds && device_inside_host && note.is_none();
    let reaches = target.is_finite() && observed.is_finite() && observed >= target;
    Case { observed, expected, matches, reaches, note }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: rngd-performance-probe CHIP BOOT FIRMWARE".into());
    }
    let chip_index = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let mut chip = Chip::new(chip_index, &boot, &firmware);
    let mut missed = 0_u32;
    let mut unreached = 0_u32;
    for claim in benchmark::CLAIMS {
        // A per-stream claim compares against one stream directly; an
        // aggregate claim divides its number by the streams its conditions
        // cover, because one plan runs one stream on one card.
        let (launches, fault) = generate(&mut chip, &claim.plan);
        if let Some(reason) = fault.as_deref() {
            eprintln!("claim {} ({}): {reason}", claim.slug, claim.scale.name());
        }
        let (claim_missed, claim_unreached) =
            report(&claim, &launches, fault.as_deref());
        missed += claim_missed;
        unreached += claim_unreached;
        if fault.is_some()
            || launches.iter().any(|launch| launch.timing.status != 0)
        {
            chip.reset();
        }
    }
    if missed > 0 || unreached > 0 {
        return Err(format!(
            "{missed} performance cases miss their measurement model and \
             {unreached} cases leave their published claim unreached"
        )
        .into());
    }
    Ok(())
}
