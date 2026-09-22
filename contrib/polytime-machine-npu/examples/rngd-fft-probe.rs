//! Sweep every Fourier transform mode the RNGD butterfly schedules support in
//! one session run. The device carries native FP32 vector tasks alone, so a
//! transform is a schedule of them: a digit-reversal permutation in the radix
//! base, a twiddle multiply per butterfly leg, and a radix-point core built
//! from two-point butterflies. The sweep covers sizes 2 through 512, both
//! directions, complex and real sample domains, and radix 2, 4, 8 and 16
//! wherever the radix powers reach the complex length, for sixty-eight modes in
//! total. Each mode prints one JSON line carrying its identity, the digest of
//! the bytes the device retires, the spectrum an independent term-by-term
//! transform predicts, the spectrum the device publishes, and a match flag.
use polytime_machine_npu::arch::furiosa::rngd::{
    compute::{
        Direction, Domain, Schedule, Transform, FFT_ARENA, FFT_ARENA_BYTES,
    },
    runtime::Session,
};
use std::{error::Error, thread::sleep, time::Duration, time::Instant};

const REOPEN_ATTEMPTS: u32 = 40;
const REOPEN_PAUSE: Duration = Duration::from_millis(1500);
/// Relative bound the FP32 butterfly network holds against the f64 model. The
/// host replay of the same schedule lands two orders of magnitude inside it for
/// every mode of the sweep.
const TOLERANCE: f64 = 4e-6;
/// Leading values every case records in full.
const HEAD: usize = 16;
/// Sizes at or below this record their whole spectrum.
const FULL_LIMIT: usize = 32;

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

/// Term-by-term discrete Fourier transform in f64. This model shares no code
/// with the butterfly schedule, so it stands as an independent reference.
fn discrete(input: &[(f64, f64)], sign: f64) -> Vec<(f64, f64)> {
    let count = input.len();
    let length =
        f64::from(u16::try_from(count).expect("a mode length fits a halfword"));
    (0..count)
        .map(|bin| {
            let mut real = 0.0;
            let mut imaginary = 0.0;
            for (index, &(re, im)) in input.iter().enumerate() {
                let turns = f64::from(
                    u32::try_from((bin * index) % count)
                        .expect("a phase index fits a word"),
                );
                let angle = sign * 2.0 * std::f64::consts::PI * turns / length;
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

/// Results the mode owes, laid out exactly as the device publishes them.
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

/// Largest magnitude the model reaches, the scale the bound rides on.
fn peak(values: &[f64]) -> f64 {
    values
        .iter()
        .fold(0.0_f64, |seen, value| seen.max(value.abs()))
}

/// Everything one mode owes before a launch: the fixture, the reference
/// spectrum, the lowered schedule, the arena image and the readback length.
struct Prepared {
    fixture: Vec<f32>,
    expected: Vec<f64>,
    schedule: Schedule,
    image: Vec<u8>,
    readback: usize,
}

/// Build the launch inputs for one mode. A rejection lands as a recorded miss,
/// so the sweep carries on with the next mode.
fn prepare(mode: Transform) -> Result<Prepared, Box<dyn Error>> {
    let fixture = mode.fixture()?;
    let expected = model(mode, &fixture);
    let schedule = mode.schedule()?;
    let image = mode.initial_bytes(&fixture)?;
    let readback = mode.readback_bytes()?;
    Ok(Prepared {
        fixture,
        expected,
        schedule,
        image,
        readback,
    })
}

/// Identity, cost and layout of one mode, recorded before the launch.
fn identity(mode: Transform, prepared: &Prepared) -> serde_json::Value {
    serde_json::json!({
        "case": mode.name(),
        "domain": mode.domain.name(),
        "direction": mode.direction.name(),
        "radix": mode.radix.points(),
        "points": mode.points,
        "complex_length": mode.complex_length(),
        "butterfly_groups": prepared.schedule.groups(),
        "device_operations": prepared.schedule.operations(),
        "task_bytes": prepared.schedule.task_bytes(),
        "task_digest": format!("{:#018x}", prepared.schedule.digest()),
        "chunks": prepared.schedule.chunks().len(),
        "arena_base": format!("{FFT_ARENA:#x}"),
        "arena_bytes": FFT_ARENA_BYTES,
        "sample_values": prepared.fixture.len(),
        "result_values": prepared.expected.len(),
        "readback_bytes": prepared.readback,
    })
}

/// Launch every chunk of one schedule, publishing the spectrum into `results`.
fn launch(
    session: &mut Session,
    prepared: &Prepared,
    results: &mut [u8],
) -> Result<(), Box<dyn Error>> {
    let chunks: Vec<&[u8]> = prepared.schedule.chunks().collect();
    let last = chunks.len().saturating_sub(1);
    let mut scratch = [0_u8; 32];
    for (index, chunk) in chunks.iter().enumerate() {
        let uploads: Vec<(u64, &[u8])> = if index == 0 {
            vec![(FFT_ARENA, prepared.image.as_slice())]
        } else {
            Vec::new()
        };
        // SAFETY: the schedule addresses the probe's own arena.
        let launched = unsafe {
            if index == last {
                session.execute_task(chunk, &uploads, FFT_ARENA, results)
            } else {
                session.execute_task(chunk, &uploads, FFT_ARENA, &mut scratch)
            }
        };
        launched?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: rngd-fft-probe CHIP BOOT FIRMWARE".into());
    }
    let chip: u8 = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let mut session = open(chip, &boot, &firmware)?;
    let modes = Transform::modes();
    let mut failures = 0_u32;
    for mode in modes.iter().copied() {
        let prepared = match prepare(mode) {
            Ok(prepared) => prepared,
            Err(error) => {
                // A mode the schedule rejects misses its reference without
                // reaching the device, so the session stays clean.
                failures += 1;
                println!(
                    "{}",
                    serde_json::json!({
                        "case": mode.name(),
                        "chip": chip,
                        "points": mode.points,
                        "radix": mode.radix.points(),
                        "error": error.to_string(),
                        "matches_reference": false,
                    })
                );
                continue;
            }
        };
        let mut row = identity(mode, &prepared);
        row["chip"] = serde_json::json!(chip);
        row["mode_count"] = serde_json::json!(modes.len());
        let mut results = vec![0_u8; prepared.readback];
        let started = Instant::now();
        let outcome = launch(&mut session, &prepared, &mut results);
        row["elapsed_us"] = serde_json::json!(started.elapsed().as_micros());
        let mut held = false;
        match outcome {
            Ok(()) => match mode.decode(&results) {
                Ok(observed) => {
                    let expected = &prepared.expected;
                    let reference = peak(expected);
                    let bound = TOLERANCE * (1.0 + reference);
                    let widest = observed.iter().zip(expected).fold(
                        0.0_f64,
                        |seen, (value, model)| {
                            seen.max((f64::from(*value) - model).abs())
                        },
                    );
                    let mut matched = widest <= bound
                        && observed.len() == expected.len()
                        && observed.iter().all(|value| value.is_finite());
                    row["reference_peak"] = serde_json::json!(reference);
                    row["max_absolute_error"] = serde_json::json!(widest);
                    row["relative_error"] =
                        serde_json::json!(widest / (1.0 + reference));
                    row["tolerance"] = serde_json::json!(bound);
                    row["expected_head"] = serde_json::json!(
                        expected.iter().take(HEAD).collect::<Vec<_>>()
                    );
                    row["observed_head"] = serde_json::json!(
                        observed
                            .iter()
                            .take(HEAD)
                            .map(|value| f64::from(*value))
                            .collect::<Vec<_>>()
                    );
                    if mode.points <= FULL_LIMIT {
                        row["expected"] = serde_json::json!(expected);
                        row["observed"] = serde_json::json!(
                            observed
                                .iter()
                                .map(|value| f64::from(*value))
                                .collect::<Vec<_>>()
                        );
                    }
                    if let Ok(gap) = mode.hermitian_gap(&observed) {
                        row["hermitian_gap"] = serde_json::json!(gap);
                        matched = matched && gap <= bound;
                    }
                    row["matches_reference"] = serde_json::json!(matched);
                    failures += u32::from(!matched);
                }
                Err(error) => {
                    row["error"] = serde_json::json!(error.to_string());
                    row["matches_reference"] = serde_json::json!(false);
                    failures += 1;
                }
            },
            Err(error) => {
                row["error"] = serde_json::json!(error.to_string());
                row["matches_reference"] = serde_json::json!(false);
                failures += 1;
                held = true;
            }
        }
        println!("{row}");
        if held {
            // A task the controller holds occupies the queue, so the chip
            // reboots before the next mode publishes its schedule.
            drop(session);
            session = open(chip, &boot, &firmware)?;
        }
    }
    if failures > 0 {
        return Err(
            format!("{failures} FFT modes miss the reference transform").into()
        );
    }
    Ok(())
}
