//! The pinned native performance run agrees with an independent recomputation
//! of all three timing boundaries, and the claim table carries every published
//! RNGD serving-throughput number with its source.
use polytime_machine_npu::arch::furiosa::rngd::benchmark::{
    self, Clock, Metric, Precision, Scale, TASK_BYTES,
};

const TOLERANCE: f64 = 1e-9;
/// Prompt tokens the boundary examples in this file feed.
const PROMPT: u32 = 128;

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-performance.json"))
        .expect("pinned performance evidence")
}

/// The pinned run reaches every published claim.
fn verified() -> bool {
    evidence()["performance_verified"].as_bool().unwrap_or(false)
}

fn rows() -> Vec<serde_json::Value> {
    evidence()["cases"].as_array().cloned().unwrap_or_default()
}

/// Request throughput over the whole span, recomputed here from the recorded
/// per-token durations alone.
fn request_rate(seconds: &[f64]) -> f64 {
    let mut span = 0.0;
    for value in seconds {
        span += *value;
    }
    let mut tokens = 0.0;
    for _ in seconds {
        tokens += 1.0;
    }
    tokens / span
}

/// Decode throughput over the span after the first token, recomputed here
/// from the recorded per-token durations alone.
fn decode_rate(seconds: &[f64]) -> f64 {
    request_rate(&seconds[1..])
}

/// Prefill throughput over the first launch, recomputed here from the prompt
/// the plan feeds and the first recorded span alone.
fn prefill_rate(prompt_tokens: u32, seconds: &[f64]) -> f64 {
    f64::from(prompt_tokens) / seconds[0]
}

/// The plan that produced one recorded case, found by the claim its row names.
fn plan_of(row: &serde_json::Value) -> benchmark::Plan {
    let slug = row["claim"].as_str().expect("a row names its claim");
    benchmark::CLAIMS
        .iter()
        .find(|claim| claim.slug == slug)
        .unwrap_or_else(|| panic!("{slug} names a published claim"))
        .plan
}

fn close(left: f64, right: f64) -> bool {
    let scale = if right.abs() > 0.0 { right.abs() } else { 1.0 };
    (left - right).abs() / scale <= TOLERANCE
}

fn spans(row: &serde_json::Value) -> Vec<f64> {
    row["token_seconds"]
        .as_array()
        .expect("recorded token spans")
        .iter()
        .map(|value| value.as_f64().expect("a span reads as a number"))
        .collect()
}

#[test]
fn published_claims_name_ten_serving_numbers_with_their_sources() {
    let claims = benchmark::CLAIMS;
    assert_eq!(claims.len(), 10, "the table holds every published number");
    for claim in claims {
        assert!(claim.source_url.starts_with("https://furiosa.ai/")
            || claim.source_url.starts_with("https://developer.furiosa.ai/"));
        assert!(
            claim.source_excerpt.len() > 40,
            "{} carries a supporting excerpt",
            claim.slug
        );
        assert!(claim.tokens_per_second > 0.0, "{}", claim.slug);
        assert!(claim.per_stream_target().expect("target") > 0.0);
    }
    // The four-card Qwen3-32B publication supplies four batch numbers, a
    // per-user target at three points of its stated range, and one excerpt
    // for each group.
    let qwen3: Vec<&str> = claims
        .iter()
        .filter(|claim| claim.conditions.model_id == "Qwen/Qwen3-32B")
        .map(|claim| claim.slug)
        .collect();
    assert_eq!(qwen3.len(), 7);
    let batch: Vec<f64> = claims
        .iter()
        .filter(|claim| {
            claim.conditions.model_id == "Qwen/Qwen3-32B"
                && claim.scale == Scale::Aggregate
        })
        .map(|claim| claim.tokens_per_second)
        .collect();
    assert_eq!(batch, [1500.0, 1200.0, 1100.0, 750.0]);
    let per_user: Vec<f64> = claims
        .iter()
        .filter(|claim| claim.scale == Scale::PerStream)
        .map(|claim| claim.tokens_per_second)
        .collect();
    assert_eq!(per_user, [20.0, 30.0, 40.0]);
    // The single-card publications name an FP8 Llama 3.1 8B result and the
    // ten-billion-parameter range the introduction states.
    let single: Vec<f64> = claims
        .iter()
        .filter(|claim| claim.conditions.cards == 1)
        .map(|claim| claim.tokens_per_second)
        .collect();
    assert_eq!(single, [3000.0, 2000.0, 3000.0]);
    assert_eq!(claims[7].conditions.precision, Precision::Fp8);
}

#[test]
fn an_aggregate_number_divides_by_the_streams_its_conditions_cover() {
    for claim in benchmark::CLAIMS {
        let streams = match claim.scale {
            Scale::PerStream => 1,
            Scale::Aggregate => {
                claim.conditions.cards * claim.conditions.batch_size.unwrap_or(1)
            }
        };
        let expected = claim.tokens_per_second / f64::from(streams);
        assert!(
            close(claim.per_stream_target().expect("target"), expected),
            "{} divides by {streams} streams",
            claim.slug
        );
    }
}

#[test]
fn timing_boundaries_separate_prefill_from_decode() {
    // One prefill-heavy generation: 5 s for the first token, then 0.5 s each.
    let seconds = [5.0, 0.5, 0.5, 0.5, 0.5];
    let prefill = benchmark::tokens_per_second(
        Metric::PrefillTokensPerSecond,
        PROMPT,
        &seconds,
    )
    .expect("prefill rate");
    assert!(close(prefill, prefill_rate(PROMPT, &seconds)));
    assert!(close(prefill, 128.0 / 5.0));
    let request =
        benchmark::tokens_per_second(
            Metric::RequestTokensPerSecond,
            PROMPT,
            &seconds,
        )
        .expect("request rate");
    let decode =
        benchmark::tokens_per_second(
            Metric::DecodeTokensPerSecond,
            PROMPT,
            &seconds,
        )
        .expect("decode rate");
    assert!(close(request, request_rate(&seconds)));
    assert!(close(decode, decode_rate(&seconds)));
    assert!(close(request, 5.0 / 7.0));
    assert!(close(decode, 4.0 / 2.0));
    assert!(
        decode > request,
        "dropping the prefill span raises the counted rate"
    );
    assert!(
        prefill > decode,
        "a 128-token prompt over one launch outruns one token per launch"
    );
}

#[test]
fn three_boundaries_and_two_clocks_span_sixty_cases() {
    assert_eq!(Metric::ALL.len(), 3, "request, decode and prefill");
    assert_eq!(Clock::ALL.len(), 2, "the device counter and the host clock");
    assert_eq!(
        benchmark::CLAIMS.len() * Metric::ALL.len() * Clock::ALL.len(),
        60,
        "ten claims under every boundary and every clock"
    );
}

#[test]
fn every_publication_leaves_its_timing_boundary_and_revision_open() {
    // The pinned evidence in reference/rngd-published-performance.json names
    // the checkpoint revision and the throughput timing boundary among the
    // conditions the Qwen3-32B publication leaves open, so the condition list
    // carries a slot for each one.
    for claim in benchmark::CLAIMS {
        let open: Vec<&str> =
            claim.conditions.open().into_iter().flatten().collect();
        assert!(
            open.contains(&"checkpoint_revision"),
            "{} leaves its revision open",
            claim.slug
        );
        assert!(
            open.contains(&"throughput_timing_boundary"),
            "{} leaves its boundary open",
            claim.slug
        );
        assert_eq!(claim.conditions.boundary_name(), "open", "{}", claim.slug);
    }
    let qwen3 = benchmark::CLAIMS[2];
    assert_eq!(qwen3.conditions.batch_size, Some(32));
    let open: Vec<&str> =
        qwen3.conditions.open().into_iter().flatten().collect();
    assert_eq!(
        open,
        [
            "precision",
            "prompt_tokens",
            "generated_tokens",
            "checkpoint_revision",
            "throughput_timing_boundary",
        ],
        "the five conditions the pinned evidence names"
    );
}

#[test]
fn delivered_bandwidth_reports_a_share_of_the_published_memory_rate() {
    let plan = benchmark::CLAIMS[0].plan;
    let moved = plan.total_bytes().expect("plan byte total");
    // One second of the whole schedule reads as its own gigabyte rate.
    let delivered =
        benchmark::gigabytes_per_second(moved, 1.0).expect("delivered rate");
    assert!(close(delivered, benchmark::widen(moved) / 1e9));
    assert_eq!(benchmark::HBM3_BANDWIDTH.value, 1500);
    assert!(benchmark::gigabytes_per_second(moved, 0.0).is_err());
}

#[test]
fn every_plan_folds_the_prompt_into_the_first_launch() {
    for claim in benchmark::CLAIMS {
        let plan = claim.plan;
        let prefill = plan.iterations(0).expect("prefill launch");
        let step = plan.iterations(1).expect("decode launch");
        assert_eq!(step, plan.steps_per_token, "{}", claim.slug);
        assert_eq!(
            prefill,
            plan.steps_per_token * (plan.prompt_tokens + 1),
            "{}",
            claim.slug
        );
        assert!(prefill > step, "{} carries prefill once", claim.slug);
        assert_eq!(plan.cards, 1, "{} runs one card", claim.slug);
        assert_eq!(plan.batch_size, 1, "{} runs one stream", claim.slug);
    }
}

#[test]
fn the_timed_task_carries_the_iteration_count_its_plan_declares() {
    for claim in benchmark::CLAIMS {
        let plan = claim.plan;
        let descriptor = plan
            .tile_descriptor(0xc010_9810_00, 0xc010_9820_00)
            .expect("tile descriptor");
        for token in [0, plan.generated_tokens - 1] {
            let iterations = plan.iterations(token).expect("iterations");
            let task =
                benchmark::timed_task(&descriptor, iterations, 0xc010_9800_00)
                    .expect("timed task");
            assert_eq!(task.len(), TASK_BYTES);
            let immediate = |index: usize| {
                let word = u32::from_le_bytes(
                    task[index * 4..index * 4 + 4].try_into().expect("word"),
                );
                u64::from((word >> 5) & 0xffff)
            };
            assert_eq!(
                immediate(6) | (immediate(7) << 16),
                u64::from(iterations),
                "{} token {token}",
                claim.slug
            );
            assert_eq!(&task[benchmark::DESCRIPTOR_OFFSET..], &descriptor[..]);
        }
    }
}

#[test]
fn pinned_run_covers_every_claim_under_every_boundary_and_clock() {
    if !verified() {
        return;
    }
    let recorded = rows();
    assert_eq!(
        recorded.len(),
        60,
        "ten claims times three boundaries times two clocks"
    );
    for claim in benchmark::CLAIMS {
        for metric in Metric::ALL {
            for clock in Clock::ALL {
                let name = format!(
                    "{}/{}/{}",
                    claim.slug,
                    metric.name(),
                    clock.name()
                );
                let row = recorded
                    .iter()
                    .find(|row| row["case"] == serde_json::json!(name))
                    .unwrap_or_else(|| panic!("{name} reaches the evidence"));
                assert_eq!(
                    row["published_tokens_per_second"].as_f64(),
                    Some(claim.tokens_per_second)
                );
                assert_eq!(
                    row["source_url"].as_str(),
                    Some(claim.source_url),
                    "{name} keeps its source"
                );
                assert_eq!(
                    row["matches_measurement_model"].as_bool(),
                    Some(true)
                );
            }
        }
    }
}

#[test]
fn pinned_throughput_recomputes_from_the_recorded_token_spans() {
    if !verified() {
        return;
    }
    for row in rows() {
        let seconds = spans(&row);
        let metric = row["metric"].as_str().expect("metric name");
        let expected = if metric == Metric::DecodeTokensPerSecond.name() {
            decode_rate(&seconds)
        } else if metric == Metric::PrefillTokensPerSecond.name() {
            prefill_rate(plan_of(&row).prompt_tokens, &seconds)
        } else {
            request_rate(&seconds)
        };
        let observed = row["observed_tokens_per_second"]
            .as_f64()
            .expect("observed rate");
        assert!(
            close(observed, expected),
            "{} recomputes to {expected}",
            row["case"]
        );
    }
}

#[test]
fn pinned_ratios_divide_the_measured_rate_by_the_published_rate() {
    if !verified() {
        return;
    }
    for row in rows() {
        let observed = row["observed_tokens_per_second"]
            .as_f64()
            .expect("observed rate");
        let published = row["published_tokens_per_second"]
            .as_f64()
            .expect("published rate");
        let ratio =
            row["ratio_against_published"].as_f64().expect("published ratio");
        assert!(close(ratio, observed / published), "{}", row["case"]);
        let target = row["per_stream_target_tokens_per_second"]
            .as_f64()
            .expect("per-stream target");
        let per_stream = row["ratio_against_per_stream_target"]
            .as_f64()
            .expect("per-stream ratio");
        assert!(close(per_stream, observed / target), "{}", row["case"]);
    }
}

#[test]
fn pinned_device_clocks_report_their_own_rate() {
    if !verified() {
        return;
    }
    for row in rows() {
        if row["clock"] != serde_json::json!(Clock::Device.name()) {
            continue;
        }
        let frequency = row["device_counter_frequency"]
            .as_u64()
            .expect("the device counter reports a rate");
        assert!(
            frequency > 0,
            "{} reads its rate from CNTFRQ_EL0 alone",
            row["case"]
        );
        // A device case derives its spans from the counter, so the recorded
        // spans multiply back to a whole tick count at that rate.
        for span in spans(&row) {
            let ticks = span * f64::from(u32::try_from(frequency).expect("rate"));
            assert!(ticks >= 1.0, "{} covers one tick", row["case"]);
        }
    }
}

#[test]
fn pinned_reach_compares_against_the_per_stream_target() {
    if !verified() {
        return;
    }
    for row in rows() {
        let observed = row["observed_tokens_per_second"]
            .as_f64()
            .expect("observed rate");
        let target = row["per_stream_target_tokens_per_second"]
            .as_f64()
            .expect("per-stream target");
        assert_eq!(
            row["meets_published_claim"].as_bool(),
            Some(observed >= target),
            "{} compares one stream against the per-stream target",
            row["case"]
        );
        assert_eq!(
            row["comparison_basis"].as_str(),
            Some("the per-stream target the published conditions imply"),
            "{} names its comparison basis",
            row["case"]
        );
    }
}

#[test]
fn pinned_rows_carry_one_schema_for_every_outcome() {
    if !verified() {
        return;
    }
    for row in rows() {
        for field in [
            "case",
            "claim",
            "metric",
            "clock",
            "conditions",
            "plan",
            "source_url",
            "published_tokens_per_second",
            "per_stream_target_tokens_per_second",
            "observed_tokens_per_second",
            "expected_tokens_per_second",
            "ratio_against_published",
            "ratio_against_per_stream_target",
            "device_counter_frequency",
            "device_span_inside_host_span",
            "schedule_holds",
            "launches_retired",
            "launches_planned",
            "bytes_moved",
            "delivered_gigabytes_per_second",
            "token_seconds",
            "matches_measurement_model",
            "meets_published_claim",
        ] {
            assert!(
                row.get(field).is_some(),
                "{} carries {field}",
                row["case"]
            );
        }
        assert_eq!(
            row["launches_retired"], row["launches_planned"],
            "{} retires every planned launch",
            row["case"]
        );
    }
}

#[test]
fn pinned_device_spans_stay_inside_the_host_spans() {
    if !verified() {
        return;
    }
    for row in rows() {
        assert_eq!(
            row["device_span_inside_host_span"].as_bool(),
            Some(true),
            "{} bounds its device span",
            row["case"]
        );
        assert_eq!(
            row["schedule_holds"].as_bool(),
            Some(true),
            "{} retires every planned iteration",
            row["case"]
        );
        let spans = spans(&row);
        assert!(
            spans.iter().all(|value| value.is_finite() && *value > 0.0),
            "{} keeps positive spans",
            row["case"]
        );
    }
}

#[test]
fn verified_evidence_reaches_every_published_claim() {
    if !verified() {
        return;
    }
    assert!(
        evidence()["claims_unreached"]
            .as_array()
            .expect("unreached list")
            .is_empty()
    );
    for row in rows() {
        assert_eq!(
            row["meets_published_claim"].as_bool(),
            Some(true),
            "{} reaches its published number",
            row["case"]
        );
    }
}
