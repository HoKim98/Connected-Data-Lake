mod affinity;

use std::{hint::black_box, time::Instant};

use polyasm_compiler::performance::{
    DualModelVerifier, FERIVER_ARCHITECTURE, FERIVER_SCENARIOS,
    FeriverErrorRate, MismatchPolicy, POLYASM_VERIFICATION_ARCHITECTURE,
    RV32_STATE_WORDS, VerificationCampaign, VerificationThroughput,
};

use self::affinity::{assert_pinned, pin_to_one_cpu};

const MIN_SAMPLE_VERIFIED_INSTRUCTIONS: u64 = 250_000;
const SAMPLE_COUNT: usize = 21;
const WARMUP_COUNT: usize = 3;

fn main() {
    require_release();
    let (affinity, cpu) = pin_to_one_cpu();
    assert!(
        POLYASM_VERIFICATION_ARCHITECTURE
            .covers_observation_surface(FERIVER_ARCHITECTURE),
        "the measured path must cover FERIVer's published dual-model architectural observation surface",
    );
    assert!(
        POLYASM_VERIFICATION_ARCHITECTURE
            .removes_published_framework_stages(FERIVER_ARCHITECTURE),
        "the measured path must remove FERIVer's published transport, QEMU, replay, and reconstruction stages",
    );
    let mut cells = 0_usize;
    let mut minimum = u128::MAX;
    for (workload, error_rate) in FERIVER_SCENARIOS {
        let program = workload.program();
        let mut verifier = DualModelVerifier::new(&program, error_rate);
        let mut per_run = 0_u64;
        for _ in 0..WARMUP_COUNT {
            verifier.reset();
            let result = black_box(&mut verifier)
                .verify(black_box(MismatchPolicy::FailThrough))
                .unwrap();
            assert_run(&verifier, result, error_rate);
            if per_run == 0 {
                per_run = result.verified_instructions();
            }
            assert_eq!(result.verified_instructions(), per_run);
            black_box(result);
        }
        assert_ne!(per_run, 0);
        let repetitions = MIN_SAMPLE_VERIFIED_INSTRUCTIONS.div_ceil(per_run);
        let mut samples = [VerificationThroughput::new(0, 0); SAMPLE_COUNT];
        for (sample_index, measurement) in samples.iter_mut().enumerate() {
            let started = Instant::now();
            let mut mismatches = 0_u64;
            let mut state_words = 0_u64;
            let mut verified = 0_u64;
            for _ in 0..repetitions {
                verifier.reset();
                let result = black_box(&mut verifier)
                    .verify(black_box(MismatchPolicy::FailThrough))
                    .unwrap();
                assert_run(&verifier, result, error_rate);
                verified = verified
                    .checked_add(result.verified_instructions())
                    .unwrap();
                mismatches =
                    mismatches.checked_add(result.mismatches()).unwrap();
                state_words = state_words
                    .checked_add(result.compared_state_words())
                    .unwrap();
                black_box(result);
            }
            let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap();
            assert_ne!(elapsed, 0);
            *measurement = VerificationThroughput::new(verified, elapsed);
            let throughput = measurement.instructions_per_second().unwrap();
            assert_eq!(
                state_words,
                verified.checked_mul(RV32_STATE_WORDS as u64).unwrap(),
            );
            assert!(
                measurement.exceeds_feriver(),
                "{} at {}% error sample {} reached {} dual-model verified instructions/s, not above FERIVer's published 5.31 MIPS peak",
                workload.name(),
                error_rate.percent(),
                sample_index,
                throughput,
            );
            println!(
                "feriver-raw: cpu={} workload={} error={} sample={} verified={} compared-state-words={} mismatches={} elapsed-ns={} throughput={}",
                cpu,
                workload.name(),
                error_rate.percent(),
                sample_index,
                verified,
                state_words,
                mismatches,
                elapsed,
                throughput,
            );
        }
        assert_pinned(cpu);
        let campaign = VerificationCampaign::new(samples);
        assert!(campaign.strictly_exceeds_feriver());
        let cell_minimum = campaign.minimum_instructions_per_second().unwrap();
        let median = campaign.median_instructions_per_second().unwrap();
        minimum = minimum.min(cell_minimum);
        cells += 1;
        println!(
            "feriver-cell: cpu={} workload={} error={} samples={} warmups={} minimum-throughput={} median-throughput={}",
            cpu,
            workload.name(),
            error_rate.percent(),
            SAMPLE_COUNT,
            WARMUP_COUNT,
            cell_minimum,
            median,
        );
    }
    assert_eq!(cells, 12);
    assert_pinned(cpu);
    println!(
        "feriver-campaign: cpu={} cells={} samples-per-cell={} raw-samples={} minimum-throughput={} published-peak={}",
        cpu,
        cells,
        SAMPLE_COUNT,
        cells * SAMPLE_COUNT,
        minimum,
        polyasm_compiler::performance::FERIVER_PEAK_INSTRUCTIONS_PER_SECOND,
    );
    drop(affinity);
}

#[cfg(debug_assertions)]
fn require_release() {
    panic!(
        "the FERIVer throughput gate must run with the release bench profile"
    );
}

#[cfg(not(debug_assertions))]
fn require_release() {}

fn assert_run(
    verifier: &DualModelVerifier<'_>,
    result: polyasm_compiler::performance::Rv32Verification,
    error_rate: FeriverErrorRate,
) {
    let expected_mismatches = error_rate
        .mismatch_interval()
        .map_or(0, |interval| result.verified_instructions() / interval);
    assert!(result.is_complete());
    assert!(verifier.outputs_valid());
    assert_eq!(result.iss_instructions(), result.rtl_instructions());
    assert_eq!(result.mismatches(), expected_mismatches);
}
