//! The Fourier transform schedule must reproduce the discrete Fourier
//! transform for every mode the device supports, and the pinned native run
//! must agree with a model this file recomputes on its own.
#![cfg(feature = "std")]
use polytime_machine_npu::arch::furiosa::rngd::compute::{
    Direction, Domain, Radix, Transform, FFT_ARENA, FFT_ARENA_BYTES,
    FFT_MAX_POINTS, FFT_MIN_POINTS, FFT_SIZES,
};

/// Reachable DRAM the neighbouring probes leave free.
const FREE_REGION: (u64, u64) = (0xc010_9000_00, 0xc011_0000_00);
/// Bytes one probe window spans.
const WINDOW: u64 = 0x1_0000;
/// Relative bound every mode holds against the term-by-term transform.
const TOLERANCE: f64 = 4e-6;

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-fft.json"))
        .expect("pinned FFT evidence parses")
}

fn verified() -> bool {
    evidence()["fft_verified"].as_bool() == Some(true)
}

/// Discrete Fourier transform of `input`, evaluated term by term in f64.
fn discrete(input: &[(f64, f64)], sign: f64) -> Vec<(f64, f64)> {
    let count = input.len();
    let length = f64::from(u16::try_from(count).expect("transform length"));
    (0..count)
        .map(|bin| {
            let mut real = 0.0;
            let mut imaginary = 0.0;
            for (index, &(re, im)) in input.iter().enumerate() {
                let turns = f64::from(
                    u32::try_from((bin * index) % count).expect("phase index"),
                );
                let angle =
                    sign * 2.0 * core::f64::consts::PI * turns / length;
                let (sine, cosine) = angle.sin_cos();
                real += re * cosine - im * sine;
                imaginary += re * sine + im * cosine;
            }
            if sign > 0.0 {
                (real / length, imaginary / length)
            } else {
                (real, imaginary)
            }
        })
        .collect()
}

/// Results the mode produces, computed by the term-by-term transform.
fn model(mode: Transform, samples: &[f32]) -> Vec<f64> {
    let sign = match mode.direction {
        Direction::Forward => -1.0,
        Direction::Inverse => 1.0,
    };
    let input: Vec<(f64, f64)> = match (mode.domain, mode.direction) {
        (Domain::Real, Direction::Forward) => {
            samples.iter().map(|value| (f64::from(*value), 0.0)).collect()
        }
        _ => samples
            .chunks_exact(2)
            .map(|pair| (f64::from(pair[0]), f64::from(pair[1])))
            .collect(),
    };
    let spectrum = discrete(&input, sign);
    match (mode.domain, mode.direction) {
        (Domain::Real, Direction::Inverse) => {
            spectrum.iter().map(|value| value.0).collect()
        }
        _ => spectrum
            .iter()
            .flat_map(|value| [value.0, value.1])
            .collect(),
    }
}

/// Largest magnitude the model reaches, used as the error scale.
fn peak(values: &[f64]) -> f64 {
    values.iter().fold(0.0_f64, |seen, value| seen.max(value.abs()))
}

/// Bound one mode holds, scaled by the spectrum peak.
fn bound(expected: &[f64]) -> f64 {
    TOLERANCE * (1.0 + peak(expected))
}

fn deviation(observed: &[f32], expected: &[f64]) -> f64 {
    observed
        .iter()
        .zip(expected)
        .fold(0.0_f64, |seen, (value, reference)| {
            seen.max((f64::from(*value) - reference).abs())
        })
}

/// True when `length` is a whole power of `radix`.
fn power_of(length: usize, radix: usize) -> bool {
    let mut width = 1;
    while width < length {
        width *= radix;
    }
    width == length
}

#[test]
fn mode_sweep_covers_every_size_direction_domain_and_radix() {
    let modes = Transform::modes();
    assert_eq!(modes.len(), 68, "the sweep enumerates sixty-eight modes");
    let mut owed = Vec::new();
    for domain in Domain::ALL {
        for points in FFT_SIZES {
            for radix in Radix::ALL {
                for direction in Direction::ALL {
                    let length = match domain {
                        Domain::Complex => points,
                        Domain::Real => points / 2,
                    };
                    if length >= radix.points()
                        && power_of(length, radix.points())
                    {
                        owed.push(Transform {
                            points,
                            radix,
                            direction,
                            domain,
                        });
                    }
                }
            }
        }
    }
    for mode in &owed {
        assert!(
            modes.contains(mode),
            "{} joins the sweep",
            mode.name()
        );
    }
    assert_eq!(
        modes.len(),
        owed.len(),
        "the sweep holds exactly the modes the radix ladder reaches"
    );
    let mut names: Vec<String> = modes.iter().map(|mode| mode.name()).collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), modes.len(), "every mode carries its own name");
    assert_eq!(FFT_MAX_POINTS, 512);
    assert_eq!(FFT_MIN_POINTS, 2);
    assert_eq!(*FFT_SIZES.first().expect("smallest size"), FFT_MIN_POINTS);
    assert_eq!(*FFT_SIZES.last().expect("largest size"), FFT_MAX_POINTS);
}

#[test]
fn every_radix_of_the_ladder_carries_both_domains_and_both_directions() {
    let modes = Transform::modes();
    for radix in Radix::ALL {
        for domain in Domain::ALL {
            for direction in Direction::ALL {
                assert!(
                    modes.iter().any(|mode| mode.radix == radix
                        && mode.domain == domain
                        && mode.direction == direction),
                    "radix {} reaches {} {}",
                    radix.points(),
                    domain.name(),
                    direction.name()
                );
            }
        }
    }
    for points in FFT_SIZES {
        assert!(
            modes.iter().any(|mode| mode.points == points),
            "size {points} joins the sweep"
        );
    }
}

#[test]
fn emitted_butterfly_schedule_reproduces_the_discrete_fourier_transform() {
    for mode in Transform::modes() {
        let fixture = mode.fixture().expect("fixture");
        let observed = mode.evaluate(&fixture).expect("host replay");
        let expected = model(mode, &fixture);
        assert_eq!(observed.len(), expected.len(), "{}", mode.name());
        let allowed = bound(&expected);
        let seen = deviation(&observed, &expected);
        assert!(
            seen <= allowed,
            "{} deviates by {seen} against a bound of {allowed}",
            mode.name()
        );
    }
}

#[test]
fn real_modes_carry_a_hermitian_spectrum() {
    let mut checked = 0;
    for mode in Transform::modes()
        .into_iter()
        .filter(|mode| mode.domain == Domain::Real)
        .filter(|mode| mode.direction == Direction::Forward)
    {
        let fixture = mode.fixture().expect("fixture");
        let observed = mode.evaluate(&fixture).expect("host replay");
        let allowed = bound(&model(mode, &fixture));
        let gap = mode.hermitian_gap(&observed).expect("Hermitian gap");
        assert!(
            gap <= allowed,
            "{} breaks conjugate symmetry by {gap}",
            mode.name()
        );
        let half = mode.points / 2;
        assert!(
            f64::from(observed[1]).abs() <= allowed
                && f64::from(observed[half * 2 + 1]).abs() <= allowed,
            "{} holds real direct-current and Nyquist bins",
            mode.name()
        );
        checked += 1;
    }
    assert_eq!(checked, 16, "every real forward mode carries the check");
}

#[test]
fn a_complex_forward_transform_inverts_back_to_its_samples() {
    for mode in Transform::modes()
        .into_iter()
        .filter(|mode| mode.domain == Domain::Complex)
        .filter(|mode| mode.direction == Direction::Forward)
    {
        let samples = mode.fixture().expect("fixture");
        let spectrum = mode.evaluate(&samples).expect("forward replay");
        let back = Transform {
            direction: Direction::Inverse,
            ..mode
        };
        let recovered = back.evaluate(&spectrum).expect("inverse replay");
        let allowed = 4e-5 * (1.0 + peak(&samples.iter().map(|value| f64::from(*value)).collect::<Vec<_>>()));
        let seen = recovered.iter().zip(&samples).fold(
            0.0_f64,
            |widest, (value, sample)| {
                widest.max(f64::from(*value - *sample).abs())
            },
        );
        assert!(
            seen <= allowed,
            "{} round trips within {allowed}, seen {seen}",
            mode.name()
        );
    }
}

#[test]
fn a_real_inverse_fixture_carries_a_hermitian_spectrum_by_construction() {
    for mode in Transform::modes()
        .into_iter()
        .filter(|mode| mode.domain == Domain::Real)
        .filter(|mode| mode.direction == Direction::Inverse)
    {
        let fixture = mode.fixture().expect("fixture");
        let half = mode.points / 2;
        assert_eq!(fixture[1], 0.0, "{} holds a real direct-current bin", mode.name());
        assert_eq!(
            fixture[half * 2 + 1],
            0.0,
            "{} holds a real Nyquist bin",
            mode.name()
        );
        for bin in 1..half {
            let mirror = mode.points - bin;
            assert_eq!(fixture[bin * 2], fixture[mirror * 2]);
            assert_eq!(fixture[bin * 2 + 1], -fixture[mirror * 2 + 1]);
        }
        let recovered = model(mode, &fixture);
        assert_eq!(recovered.len(), mode.points);
    }
}

#[test]
fn higher_radices_retire_fewer_butterfly_groups_than_radix_two() {
    for points in [16_usize, 64, 256] {
        let mut counts = Vec::new();
        for radix in Radix::ALL {
            let mode = Transform {
                points,
                radix,
                direction: Direction::Forward,
                domain: Domain::Complex,
            };
            if mode.stages().is_ok() {
                let schedule = mode.schedule().expect("schedule");
                counts.push((
                    radix.points(),
                    schedule.operations(),
                    schedule.groups(),
                ));
            }
        }
        let base = *counts.first().expect("radix two schedules every size");
        assert_eq!(base.0, 2);
        for entry in &counts[1..] {
            assert!(
                entry.2 < base.2,
                "radix {} retires {} groups against {} at size {points}",
                entry.0,
                entry.2,
                base.2
            );
        }
        let four = counts
            .iter()
            .find(|entry| entry.0 == 4)
            .expect("radix four reaches these sizes");
        assert!(
            four.1 < base.1,
            "radix four retires {} operations against {} at size {points}",
            four.1,
            base.1
        );
    }
}

#[test]
fn every_schedule_carries_a_task_stream_and_a_stable_digest() {
    for mode in Transform::modes() {
        let schedule = mode.schedule().expect("schedule");
        assert!(schedule.chunks().len() > 0, "{} emits a chunk", mode.name());
        assert!(schedule.task_bytes() > 0, "{} emits bytes", mode.name());
        assert!(schedule.operations() > 0, "{} emits tasks", mode.name());
        assert!(schedule.groups() > 0, "{} retires groups", mode.name());
        assert_eq!(
            schedule.digest(),
            mode.schedule().expect("schedule").digest(),
            "{} digests the same bytes twice",
            mode.name()
        );
    }
    let left = Transform {
        points: 16,
        radix: Radix::Two,
        direction: Direction::Forward,
        domain: Domain::Complex,
    };
    let right = Transform {
        direction: Direction::Inverse,
        ..left
    };
    assert_ne!(
        left.schedule().expect("schedule").digest(),
        right.schedule().expect("schedule").digest(),
        "a direction change reaches the emitted bytes"
    );
}

#[test]
fn the_arena_owns_one_window_inside_the_free_probe_region() {
    let end = FFT_ARENA
        + u64::try_from(FFT_ARENA_BYTES).expect("arena span fits an address");
    assert_eq!(
        u64::try_from(FFT_ARENA_BYTES).expect("arena span fits an address"),
        WINDOW,
        "the arena spans one 64-KiB window"
    );
    assert!(FFT_ARENA >= FREE_REGION.0, "the arena starts above the used range");
    assert!(end <= FREE_REGION.1, "the arena ends inside the free range");
    assert_eq!(FFT_ARENA % WINDOW, 0, "the arena starts on a window boundary");
    let largest = Transform {
        points: FFT_MAX_POINTS,
        radix: Radix::Two,
        direction: Direction::Forward,
        domain: Domain::Complex,
    };
    assert!(
        largest.readback_bytes().expect("readback") <= FFT_ARENA_BYTES,
        "the longest readback stays inside the window"
    );
}

#[test]
fn unsupported_sizes_and_radices_are_refused() {
    for mode in [
        Transform { points: 1, radix: Radix::Two, direction: Direction::Forward, domain: Domain::Complex },
        Transform { points: 1024, radix: Radix::Two, direction: Direction::Forward, domain: Domain::Complex },
        Transform { points: 24, radix: Radix::Two, direction: Direction::Forward, domain: Domain::Complex },
        Transform { points: 32, radix: Radix::Four, direction: Direction::Forward, domain: Domain::Complex },
        Transform { points: 32, radix: Radix::Sixteen, direction: Direction::Forward, domain: Domain::Complex },
        Transform { points: 8, radix: Radix::Eight, direction: Direction::Forward, domain: Domain::Real },
        Transform { points: 2, radix: Radix::Two, direction: Direction::Inverse, domain: Domain::Real },
    ] {
        assert!(mode.stages().is_err(), "{} stays outside the sweep", mode.name());
        assert!(mode.schedule().is_err());
        assert!(mode.fixture().is_err());
        assert!(mode.evaluate(&[0.0; 8]).is_err());
        assert!(!Transform::modes().contains(&mode));
    }
}

#[test]
fn a_readback_or_fixture_of_the_wrong_length_is_refused() {
    let mode = Transform {
        points: 8,
        radix: Radix::Two,
        direction: Direction::Forward,
        domain: Domain::Complex,
    };
    assert!(mode.decode(&[0; 32]).is_err(), "a short readback is refused");
    assert!(mode.initial_bytes(&[0.0; 3]).is_err(), "a short fixture is refused");
    assert!(
        mode.initial_bytes(&[f32::NAN; 16]).is_err(),
        "a nonfinite fixture is refused"
    );
    assert!(
        mode.hermitian_gap(&[0.0; 16]).is_err(),
        "a complex mode publishes no Hermitian spectrum"
    );
    let real = Transform {
        domain: Domain::Real,
        ..mode
    };
    assert!(
        real.hermitian_gap(&[0.0; 4]).is_err(),
        "a short spectrum is refused"
    );
}

#[test]
fn pinned_run_covers_every_mode_the_sweep_enumerates() {
    if !verified() {
        return;
    }
    let pinned = evidence();
    let cases = pinned["cases"].as_array().expect("cases");
    let modes = Transform::modes();
    assert_eq!(
        pinned["modes_enumerated"].as_u64(),
        u64::try_from(modes.len()).ok(),
        "the run names the whole mode space"
    );
    for mode in modes {
        let name = mode.name();
        let rows: Vec<_> = cases
            .iter()
            .filter(|row| row["case"] == serde_json::json!(name))
            .collect();
        assert_eq!(rows.len(), 1, "the run records {name} once");
        let row = rows[0];
        assert_eq!(row["matches_reference"].as_bool(), Some(true), "{name}");
        assert_eq!(row["points"].as_u64(), u64::try_from(mode.points).ok());
        assert_eq!(
            row["radix"].as_u64(),
            u64::try_from(mode.radix.points()).ok()
        );
        assert_eq!(
            row["task_digest"].as_str(),
            Some(
                format!(
                    "{:#018x}",
                    mode.schedule().expect("schedule").digest()
                )
                .as_str()
            ),
            "{name} retires the bytes this build emits"
        );
        assert_eq!(
            row["arena_base"].as_str(),
            Some(format!("{FFT_ARENA:#x}").as_str())
        );
    }
}

#[test]
fn pinned_results_agree_with_an_independent_transform() {
    if !verified() {
        return;
    }
    let pinned = evidence();
    let cases = pinned["cases"].as_array().expect("cases");
    for mode in Transform::modes() {
        let name = mode.name();
        let row = cases
            .iter()
            .find(|row| row["case"] == serde_json::json!(name))
            .unwrap_or_else(|| panic!("the run records {name}"));
        let fixture = mode.fixture().expect("fixture");
        let expected = model(mode, &fixture);
        let allowed = bound(&expected);
        let head: Vec<f64> = row["observed_head"]
            .as_array()
            .expect("observed head")
            .iter()
            .map(|value| value.as_f64().expect("finite readback"))
            .collect();
        assert!(!head.is_empty(), "{name} publishes values");
        for (index, value) in head.iter().enumerate() {
            assert!(
                (value - expected[index]).abs() <= allowed,
                "{name} bin {index} reads {value} against {}",
                expected[index]
            );
        }
        if let Some(full) = row["observed"].as_array() {
            let observed: Vec<f64> = full
                .iter()
                .map(|value| value.as_f64().expect("finite readback"))
                .collect();
            assert_eq!(observed.len(), expected.len(), "{name} publishes every bin");
            let widest = observed.iter().zip(&expected).fold(
                0.0_f64,
                |seen, (value, reference)| seen.max((value - reference).abs()),
            );
            assert!(
                widest <= allowed,
                "{name} holds its bound across every bin, seen {widest}"
            );
        }
        assert!(
            row["max_absolute_error"].as_f64().expect("error") <= allowed,
            "{name} stays inside its bound"
        );
        if mode.domain == Domain::Real && mode.direction == Direction::Forward {
            assert!(
                row["hermitian_gap"].as_f64().expect("gap") <= allowed,
                "{name} publishes a Hermitian spectrum"
            );
        }
    }
}

