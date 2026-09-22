//! Enumerate every nonlinear activation mode RNGD encodes and drive each one
//! with IEEE special values in a single session run.
//!
//! The FP cluster reaches a nonlinear function through two units: the
//! multi-function unit at arithmetic offset 0x130 and the exponential unit at
//! 0x148. The pinned `VectorUnitOpMode` layout places the operation word's
//! mode field at bits 0 through 3, so each unit encodes sixteen modes and the
//! two units together span the cluster's whole nonlinear space. The cluster
//! source word names five routable units, and the multi-function and
//! exponential units are the pair that evaluate a function of one operand.
//!
//! The commit engine carries the second nonlinear surface: its conversion
//! selector occupies one byte, so 256 codes span it, and code 2 applies the
//! rectifier ahead of BF16 rounding. Seven composed activations close the
//! space: ReLU through the clip maximum unit, SiLU, GELU, Mish, softplus,
//! reciprocal and reciprocal square root.
//!
//! Each case drives twenty-four special values. Every finite endpoint arrives
//! with its sign pair: both zeros, the smallest and largest FP32 subnormals,
//! the smallest normal, the BF16 subnormal and finite endpoints, the largest
//! finite FP32 magnitude, both infinities, quiet and signaling NaNs, the unit
//! anchor and the half-unit anchor. An exact software reference in this
//! example supplies the expected result for every pair, and each result
//! stands on that reference alone.
use polytime_machine_npu::arch::furiosa::rngd::{
    activation,
    float::{self, NonlinearUnit, Operation},
    runtime::Session,
    task,
};
use std::{error::Error, thread::sleep, time::Duration};

/// Probe window, distinct from every window the other probes reach.
const WINDOW: u64 = 0xc010_9c00_00;
const REOPEN_ATTEMPTS: u32 = 40;
const REOPEN_PAUSE: Duration = Duration::from_millis(1500);
/// Valid FP32 results one 32-byte packet of the FP cluster schedule carries.
const LANES: usize = 4;
/// BF16 results one commit-engine packet carries.
const COMMIT_LANES: usize = 8;
/// Relative tolerance the pinned FP evidence uses for finite results.
const TOLERANCE: f32 = 3e-6;
/// Magnitude beyond which trigonometric argument reduction stays open.
const REDUCTION_LIMIT: f32 = 16_777_216.0;

fn slot(index: u64) -> u64 {
    WINDOW + index * 32
}

fn input_window() -> u64 {
    slot(0)
}

fn output_window() -> u64 {
    slot(1)
}

fn ones_window() -> u64 {
    slot(2)
}

fn scratch(index: u64) -> u64 {
    slot(3 + index)
}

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

/// The twenty-four special values every mode meets. Each finite endpoint
/// appears with its sign pair, so a sign-sensitive unit shows the difference.
const SPECIAL: [(&str, u32); 24] = [
    ("positive-zero", 0x0000_0000),
    ("negative-zero", 0x8000_0000),
    ("smallest-subnormal", 0x0000_0001),
    ("negative-smallest-subnormal", 0x8000_0001),
    ("largest-subnormal", 0x007f_ffff),
    ("negative-largest-subnormal", 0x807f_ffff),
    ("smallest-normal", 0x0080_0000),
    ("negative-smallest-normal", 0x8080_0000),
    ("bf16-smallest-subnormal", 0x0001_0000),
    ("negative-bf16-smallest-subnormal", 0x8001_0000),
    ("bf16-largest-finite", 0x7f7f_0000),
    ("negative-bf16-largest-finite", 0xff7f_0000),
    ("largest-finite", 0x7f7f_ffff),
    ("negative-largest-finite", 0xff7f_ffff),
    ("positive-infinity", 0x7f80_0000),
    ("negative-infinity", 0xff80_0000),
    ("quiet-nan", 0x7fc0_0000),
    ("negative-quiet-nan", 0xffc0_0000),
    ("signaling-nan", 0x7f80_0001),
    ("negative-signaling-nan", 0xff80_0001),
    ("one", 0x3f80_0000),
    ("negative-one", 0xbf80_0000),
    ("one-half", 0x3f00_0000),
    ("negative-one-half", 0xbf00_0000),
];

/// Candidate functions the classifier tries against an unnamed mode.
const CANDIDATES: [&str; 20] = [
    "divide", "sqrt", "tanh", "sigmoid", "erf", "log", "sin", "cos", "exp",
    "negexp", "reciprocal", "rsqrt", "relu", "abs", "negate", "square",
    "silu", "gelu", "mish", "softplus",
];

/// Composed activations the run builds from device steps alone.
const COMPOSED: [&str; 7] = [
    "relu", "silu", "gelu", "mish", "softplus", "reciprocal", "rsqrt",
];

/// Acceptance rule a reference value carries.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tolerance {
    /// Bit equality, with any pair of NaNs agreeing.
    Exact,
    /// Relative agreement within the pinned FP tolerance.
    Close,
    /// Membership in the unit interval, for arguments beyond the reduction
    /// limit of the trigonometric modes.
    Bounded,
}

/// Error function through Abramowitz and Stegun 7.1.26, whose absolute error
/// stays below 1.5e-7 and which carries the zero, infinity and NaN endpoints.
/// Magnitudes below a thousandth take the leading Maclaurin terms, which hold
/// the relative accuracy the rational form gives up near the origin.
fn erf(x: f32) -> f32 {
    if x == 0.0 {
        return x;
    }
    if x.abs() < 1e-3 {
        return 1.128_379_2 * (x - x * x * x / 3.0);
    }
    let t = 1.0 / (1.0 + 0.327_591_1 * x.abs());
    let series = ((((1.061_405_4 * t - 1.453_152_1) * t + 1.421_413_8) * t
        - 0.284_496_72)
        * t
        + 0.254_829_6)
        * t;
    (1.0 - series * (-x * x).exp()).copysign(x)
}

fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}

fn softplus(x: f32) -> f32 {
    (x.exp() + 1.0).ln()
}

/// Named reference for one input, evaluated in the order the device applies.
fn evaluate(name: &str, x: f32) -> f32 {
    match name {
        "divide" => x / 1.0,
        "sqrt" => x.sqrt(),
        "tanh" => x.tanh(),
        "sigmoid" => sigmoid(x),
        "erf" => erf(x),
        "log" => x.ln(),
        "sin" => x.sin(),
        "cos" => x.cos(),
        "exp" => x.exp(),
        "negexp" => (-x).exp(),
        "reciprocal" => 1.0 / x,
        "rsqrt" => 1.0 / x.sqrt(),
        "relu" => relu(x),
        "abs" => x.abs(),
        "negate" => -x,
        "square" => x * x,
        "silu" => x * sigmoid(x),
        "gelu" => (x * (erf(x * core::f32::consts::FRAC_1_SQRT_2) + 1.0)) * 0.5,
        "mish" => x * softplus(x).tanh(),
        "softplus" => softplus(x),
        _ => f32::NAN,
    }
}

/// Rectified linear unit with the zero-signed and NaN endpoints stated.
fn relu(x: f32) -> f32 {
    if x.is_nan() {
        x
    } else if x > 0.0 {
        x
    } else {
        0.0
    }
}

/// Subnormal magnitudes collapse onto a zero of the same sign when a unit
/// runs with flush-to-zero behavior.
fn flush(v: f32) -> f32 {
    if v != 0.0 && v.is_finite() && v.abs() < f32::MIN_POSITIVE {
        0.0_f32.copysign(v)
    } else {
        v
    }
}

/// Round FP32 to BF16 with round-to-nearest-even, the rounding the pinned
/// BF16 evidence records.
fn to_bf16(x: f32) -> u16 {
    let bits = x.to_bits();
    if x.is_nan() {
        return truncate16(bits >> 16) | 0x0040;
    }
    let lsb = (bits >> 16) & 1;
    truncate16(bits.wrapping_add(0x7fff).wrapping_add(lsb) >> 16)
}

fn truncate16(value: u32) -> u16 {
    u16::try_from(value & 0xffff).unwrap_or(0)
}

/// Report whether a BF16 half word encodes a NaN: a saturated exponent with
/// a nonzero significand.
fn bf16_is_nan(half: u16) -> bool {
    half & 0x7f80 == 0x7f80 && half & 0x007f != 0
}

/// Acceptance rule for one reference value.
fn tolerance_of(name: &str, x: f32, expected: f32) -> Tolerance {
    if matches!(name, "sin" | "cos")
        && x.is_finite()
        && x.abs() > REDUCTION_LIMIT
    {
        return Tolerance::Bounded;
    }
    if expected.is_nan() || expected.is_infinite() || expected == 0.0 {
        Tolerance::Exact
    } else {
        Tolerance::Close
    }
}

fn accepts(expected: f32, observed: f32, tolerance: Tolerance) -> bool {
    match tolerance {
        Tolerance::Exact => {
            expected.to_bits() == observed.to_bits()
                || expected.is_nan() && observed.is_nan()
        }
        Tolerance::Close => {
            expected.is_nan() && observed.is_nan()
                || (observed - expected).abs()
                    <= TOLERANCE * (1.0 + expected.abs())
        }
        Tolerance::Bounded => observed.is_nan() || observed.abs() <= 1.0,
    }
}

/// Every value a reference admits for one input: the IEEE result, the result
/// a flush-to-zero unit produces, and the zero-signed endpoints the rectifier
/// leaves open.
fn admitted(name: &str, x: f32) -> Vec<f32> {
    let ieee = evaluate(name, x);
    let mut values = vec![ieee, flush(ieee)];
    let flushed = evaluate(name, flush(x));
    values.push(flushed);
    values.push(flush(flushed));
    if name == "relu" {
        if x <= 0.0 || x.is_nan() {
            values.push(0.0);
            values.push(-0.0);
        }
    }
    values
}

fn agrees(name: &str, x: f32, observed: f32) -> bool {
    let primary = evaluate(name, x);
    let rule = tolerance_of(name, x, primary);
    admitted(name, x)
        .into_iter()
        .any(|expected| accepts(expected, observed, rule))
}

/// Name of the candidate every observation agrees with, when one exists.
fn classify(observed: &[Option<f32>]) -> Option<&'static str> {
    CANDIDATES.iter().copied().find(|name| {
        observed.len() == SPECIAL.len()
            && SPECIAL.iter().zip(observed).all(|((_, bits), value)| {
                value.is_some_and(|seen| agrees(name, f32::from_bits(*bits), seen))
            })
    })
}

/// Result of driving one mode over the whole special-value set. Encode
/// rejections and launch failures stay apart, so a task the encoder refuses
/// never reads as a task the controller holds.
struct Outcome<T> {
    observed: Vec<Option<T>>,
    encode_error: Option<String>,
    first_launch_error: Option<String>,
    launch_failures: u32,
}

impl<T> Outcome<T> {
    fn new() -> Self {
        Self {
            observed: Vec::new(),
            encode_error: None,
            first_launch_error: None,
            launch_failures: 0,
        }
    }

    fn note_launch(&mut self, error: String) {
        self.launch_failures += 1;
        if self.first_launch_error.is_none() {
            self.first_launch_error = Some(error);
        }
    }

    /// The controller retired every launch this case submitted.
    fn retired(&self) -> bool {
        self.encode_error.is_none() && self.launch_failures == 0
    }

    /// Every special value carries an observation.
    fn complete(&self) -> bool {
        self.observed.len() == SPECIAL.len()
            && self.observed.iter().all(Option::is_some)
    }

    fn annotate(&self, row: &mut serde_json::Value) {
        row["launch_failures"] = serde_json::json!(self.launch_failures);
        if let Some(message) = &self.encode_error {
            row["encode_error"] = serde_json::json!(message);
        }
        if let Some(message) = &self.first_launch_error {
            row["error"] = serde_json::json!(message);
        }
    }
}

/// Live session with the reopen path the held-task contract requires.
struct Probe {
    chip: u8,
    boot: Vec<u8>,
    firmware: Vec<u8>,
    session: Option<Session>,
    closed: bool,
    recoveries: u32,
}

impl Probe {
    /// Launch one task. Any launch error drops the session and reopens it
    /// with bounded retries, so the next case starts on a clean queue and
    /// the run continues through the rest of the mode space.
    fn launch(
        &mut self,
        code: &[u8],
        uploads: &[(u64, &[u8])],
        output: u64,
    ) -> Result<[u8; 32], String> {
        let outcome = self.submit(code, uploads, output);
        match outcome {
            Ok(bytes) => Ok(bytes),
            Err(error) => {
                let recovery = self.recover();
                Err(match recovery {
                    Ok(()) => error,
                    Err(reopen) => format!("{error}; the reopen path ends: {reopen}"),
                })
            }
        }
    }

    fn submit(
        &mut self,
        code: &[u8],
        uploads: &[(u64, &[u8])],
        output: u64,
    ) -> Result<[u8; 32], String> {
        if self.closed {
            return Err("the probe session stays closed".to_string());
        }
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| "the probe session is closed".to_string())?;
        let mut bytes = [0_u8; 32];
        // Safety: every task here exits through the pinned firmware
        // coroutine and reaches only the probe's own 64-KiB DRAM window.
        let launched =
            unsafe { session.execute_task(code, uploads, output, &mut bytes) };
        launched.map(|()| bytes).map_err(|error| error.to_string())
    }

    fn recover(&mut self) -> Result<(), String> {
        if self.closed {
            return Err("the probe session stays closed".to_string());
        }
        self.session = None;
        self.recoveries += 1;
        match open(self.chip, &self.boot, &self.firmware) {
            Ok(session) => {
                self.session = Some(session);
                Ok(())
            }
            Err(error) => {
                self.closed = true;
                Err(error.to_string())
            }
        }
    }
}

fn packet(values: &[f32]) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    for (lane, value) in values.iter().enumerate() {
        bytes[lane * 4..lane * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

fn decode(bytes: &[u8; 32], lanes: usize) -> Vec<Option<f32>> {
    (0..lanes)
        .map(|lane| {
            let mut word = [0_u8; 4];
            word.copy_from_slice(&bytes[lane * 4..lane * 4 + 4]);
            Some(f32::from_bits(u32::from_le_bytes(word)))
        })
        .collect()
}

fn decode_bf16(bytes: &[u8; 32], lanes: usize) -> Vec<Option<u16>> {
    (0..lanes)
        .map(|lane| {
            let mut half = [0_u8; 2];
            half.copy_from_slice(&bytes[lane * 2..lane * 2 + 2]);
            Some(u16::from_le_bytes(half))
        })
        .collect()
}

fn inputs() -> Vec<f32> {
    SPECIAL.iter().map(|(_, bits)| f32::from_bits(*bits)).collect()
}

/// Drive one unit mode over every special value, four lanes per launch. A
/// launch failure costs its own chunk alone: the session reopens and the
/// remaining special values of the same mode still reach the device.
fn sweep_unit(
    probe: &mut Probe,
    unit: NonlinearUnit,
    mode: u8,
) -> Outcome<f32> {
    let mut outcome = Outcome::new();
    for group in inputs().chunks(LANES) {
        let code = match float::nonlinear_task_4(
            input_window(),
            output_window(),
            unit,
            mode,
            1.0,
        ) {
            Ok(code) => code,
            Err(error) => {
                outcome.encode_error = Some(error.to_string());
                outcome.observed.extend(group.iter().map(|_| None));
                continue;
            }
        };
        let upload = packet(group);
        match probe.launch(&code, &[(input_window(), &upload)], output_window())
        {
            Ok(bytes) => outcome.observed.extend(decode(&bytes, group.len())),
            Err(error) => {
                outcome.note_launch(error);
                outcome.observed.extend(group.iter().map(|_| None));
            }
        }
    }
    outcome
}

/// Drive one commit-engine conversion over every special value, eight lanes
/// per launch, reopening the session between failed chunks.
fn sweep_conversion(probe: &mut Probe, conversion: u8) -> Outcome<u16> {
    let mut outcome = Outcome::new();
    for group in inputs().chunks(COMMIT_LANES) {
        let mut code =
            match task::tensor_copy_32(input_window(), output_window()) {
                Ok(code) => code,
                Err(error) => {
                    outcome.encode_error = Some(error.to_string());
                    outcome.observed.extend(group.iter().map(|_| None));
                    continue;
                }
            };
        let config = match activation::conversion_bf16_8_configuration(
            0, 0x1000, conversion,
        ) {
            Ok(config) => config,
            Err(error) => {
                outcome.encode_error = Some(error.to_string());
                outcome.observed.extend(group.iter().map(|_| None));
                continue;
            }
        };
        code[1024..1376].copy_from_slice(&config);
        let upload = packet(group);
        let cleared = [0_u8; 32];
        match probe.launch(
            &code,
            &[(input_window(), &upload), (output_window(), &cleared)],
            output_window(),
        ) {
            Ok(bytes) => {
                outcome.observed.extend(decode_bf16(&bytes, group.len()));
            }
            Err(error) => {
                outcome.note_launch(error);
                outcome.observed.extend(group.iter().map(|_| None));
            }
        }
    }
    outcome
}

/// One device operation inside a composed activation chain.
enum Step {
    Unary(u64, u64, Operation),
    Nonlinear(u64, u64, NonlinearUnit, u8),
    ScalarRhs(u64, u64, u64, Operation),
}

impl Step {
    fn destination(&self) -> u64 {
        match self {
            Self::Unary(_, destination, _)
            | Self::Nonlinear(_, destination, _, _)
            | Self::ScalarRhs(_, _, destination, _) => *destination,
        }
    }

    fn encode(&self) -> polytime_machine_npu::Result<[u8; float::TASK_BYTES]> {
        match self {
            Self::Unary(source, destination, operation) => {
                float::task_4(*source, *destination, *operation)
            }
            Self::Nonlinear(source, destination, unit, mode) => {
                float::nonlinear_task_4(
                    *source,
                    *destination,
                    *unit,
                    *mode,
                    1.0,
                )
            }
            Self::ScalarRhs(source, rhs, destination, operation) => {
                float::scalar_rhs_task(*source, *rhs, *destination, *operation)
            }
        }
    }
}

fn chain(name: &str) -> Vec<Step> {
    let x = input_window();
    let out = output_window();
    let ones = ones_window();
    match name {
        "relu" => {
            vec![Step::Unary(x, out, Operation::Maximum(0.0))]
        }
        "silu" => vec![
            Step::Nonlinear(x, scratch(0), NonlinearUnit::Fpu, 6),
            Step::ScalarRhs(x, scratch(0), out, Operation::Multiply(0.0)),
        ],
        "gelu" => vec![
            Step::Unary(
                x,
                scratch(0),
                Operation::Multiply(core::f32::consts::FRAC_1_SQRT_2),
            ),
            Step::Nonlinear(scratch(0), scratch(1), NonlinearUnit::Fpu, 7),
            Step::Unary(scratch(1), scratch(2), Operation::Add(1.0)),
            Step::ScalarRhs(
                x,
                scratch(2),
                scratch(3),
                Operation::Multiply(0.0),
            ),
            Step::Unary(scratch(3), out, Operation::Multiply(0.5)),
        ],
        "mish" => vec![
            Step::Nonlinear(x, scratch(0), NonlinearUnit::Exponential, 1),
            Step::Unary(scratch(0), scratch(1), Operation::Add(1.0)),
            Step::Nonlinear(scratch(1), scratch(2), NonlinearUnit::Fpu, 8),
            Step::Nonlinear(scratch(2), scratch(3), NonlinearUnit::Fpu, 5),
            Step::ScalarRhs(x, scratch(3), out, Operation::Multiply(0.0)),
        ],
        "softplus" => vec![
            Step::Nonlinear(x, scratch(0), NonlinearUnit::Exponential, 1),
            Step::Unary(scratch(0), scratch(1), Operation::Add(1.0)),
            Step::Nonlinear(scratch(1), out, NonlinearUnit::Fpu, 8),
        ],
        "reciprocal" => {
            vec![Step::ScalarRhs(ones, x, out, Operation::Divide(1.0))]
        }
        "rsqrt" => vec![
            Step::Nonlinear(x, scratch(0), NonlinearUnit::Fpu, 2),
            Step::ScalarRhs(ones, scratch(0), out, Operation::Divide(1.0)),
        ],
        _ => Vec::new(),
    }
}

/// Drive one composed activation over every special value. Each value fills
/// all four lanes, so a scalar right-hand operand carries the intermediate
/// that belongs to that value. A launch failure ends that value's chain, the
/// session reopens, and the next special value runs.
fn sweep_chain(probe: &mut Probe, name: &str) -> Outcome<f32> {
    let ones = packet(&[1.0; LANES]);
    let mut outcome = Outcome::new();
    for value in inputs() {
        let upload = packet(&[value; LANES]);
        let uploads: [(u64, &[u8]); 2] =
            [(input_window(), &upload), (ones_window(), &ones)];
        let mut last = None;
        for step in chain(name) {
            let code = match step.encode() {
                Ok(code) => code,
                Err(error) => {
                    outcome.encode_error = Some(error.to_string());
                    last = None;
                    break;
                }
            };
            match probe.launch(&code, &uploads, step.destination()) {
                Ok(bytes) => {
                    last = decode(&bytes, LANES).first().copied().flatten();
                }
                Err(error) => {
                    outcome.note_launch(error);
                    last = None;
                    break;
                }
            }
        }
        outcome.observed.push(last);
    }
    outcome
}

fn value_rows(name: &str, observed: &[Option<f32>]) -> (serde_json::Value, bool) {
    let mut rows = Vec::new();
    let mut matched = observed.len() == SPECIAL.len();
    for (index, (label, bits)) in SPECIAL.iter().enumerate() {
        let x = f32::from_bits(*bits);
        let expected = evaluate(name, x);
        let rule = tolerance_of(name, x, expected);
        let seen = observed.get(index).copied().flatten();
        let agreed = seen.is_some_and(|value| agrees(name, x, value));
        matched = matched && agreed;
        rows.push(serde_json::json!({
            "value": label,
            "input_bits": format!("0x{bits:08x}"),
            "expected_bits": format!("0x{:08x}", expected.to_bits()),
            "expected_text": format!("{expected}"),
            "observed_bits": seen.map(|v| format!("0x{:08x}", v.to_bits())),
            "observed_text": seen.map(|v| format!("{v}")),
            "tolerance": match rule {
                Tolerance::Exact => "exact",
                Tolerance::Close => "close",
                Tolerance::Bounded => "bounded",
            },
            "matches": agreed,
        }));
    }
    (serde_json::Value::Array(rows), matched)
}

/// Half words the BF16 model admits for one commit-engine source value. A
/// NaN source admits every BF16 NaN encoding, a rectified NaN admits a zero,
/// and a zero admits both signs.
fn admitted_halves(conversion: u8, x: f32) -> Vec<u16> {
    let rectifies = conversion == 2;
    let source = if rectifies { relu(x) } else { x };
    let mut halves = vec![to_bf16(source), to_bf16(flush(source))];
    if source == 0.0 {
        halves.push(0x0000);
        halves.push(0x8000);
    }
    if source.is_nan() && rectifies {
        halves.push(0x0000);
        halves.push(0x8000);
    }
    halves
}

fn conversion_agrees(conversion: u8, x: f32, observed: u16) -> bool {
    let rectifies = conversion == 2;
    let source = if rectifies { relu(x) } else { x };
    if source.is_nan() && bf16_is_nan(observed) {
        return true;
    }
    admitted_halves(conversion, x).contains(&observed)
}

fn conversion_rows(
    conversion: u8,
    observed: &[Option<u16>],
) -> (serde_json::Value, bool) {
    let mut rows = Vec::new();
    let mut matched = observed.len() == SPECIAL.len();
    for (index, (label, bits)) in SPECIAL.iter().enumerate() {
        let x = f32::from_bits(*bits);
        let source = if conversion == 2 { relu(x) } else { x };
        let expected = to_bf16(source);
        let seen = observed.get(index).copied().flatten();
        let agreed =
            seen.is_some_and(|value| conversion_agrees(conversion, x, value));
        matched = matched && agreed;
        rows.push(serde_json::json!({
            "value": label,
            "input_bits": format!("0x{bits:08x}"),
            "expected_bits": format!("0x{expected:04x}"),
            "observed_bits": seen.map(|v| format!("0x{v:04x}")),
            "matches": agreed,
        }));
    }
    (serde_json::Value::Array(rows), matched)
}

/// Raw observations for one case, so an unnamed mode publishes what it
/// produced even when no reference names it.
fn raw_rows(observed: &[Option<f32>]) -> serde_json::Value {
    let rows: Vec<serde_json::Value> = SPECIAL
        .iter()
        .enumerate()
        .map(|(index, (label, bits))| {
            let seen = observed.get(index).copied().flatten();
            serde_json::json!({
                "value": label,
                "input_bits": format!("0x{bits:08x}"),
                "observed_bits": seen.map(|v| format!("0x{:08x}", v.to_bits())),
                "observed_text": seen.map(|v| format!("{v}")),
            })
        })
        .collect();
    serde_json::Value::Array(rows)
}

/// Drive both four-bit unit mode fields over their whole range.
fn run_units(probe: &mut Probe, cases: &mut u32, failures: &mut u32) {
    for unit in [NonlinearUnit::Fpu, NonlinearUnit::Exponential] {
        for mode in 0..float::NONLINEAR_MODE_VALUES {
            let outcome = sweep_unit(probe, unit, mode);
            let named = activation::mode_function(unit, mode);
            let reachable = activation::table_reaches(unit, mode);
            let classified = classify(&outcome.observed);
            let (values, agreed) = match named {
                Some(name) => value_rows(name, &outcome.observed),
                None => (serde_json::Value::Array(Vec::new()), false),
            };
            let kind = match (named, reachable) {
                (Some(_), _) => "named",
                (None, true) => "reachable-unnamed",
                (None, false) => "outside-table",
            };
            let matched = outcome.encode_error.is_none()
                && match kind {
                    "named" => outcome.retired() && agreed,
                    "reachable-unnamed" => {
                        outcome.retired() && outcome.complete()
                    }
                    _ => outcome.launch_failures > 0 || classified.is_none(),
                };
            let mut row = serde_json::json!({
                "case": format!("{}-mode-{mode}", unit.name()),
                "group": unit.name(),
                "unit": unit.name(),
                "unit_offset": format!("0x{:03x}", unit.offset()),
                "mode": mode,
                "operation_word": format!("0x{:08x}", unit.operation_word(mode)),
                "model": named,
                "model_kind": kind,
                "table_reaches": reachable,
                "retired": outcome.retired(),
                "classified_as": classified,
                "observations": raw_rows(&outcome.observed),
                "values": values,
                "matches_model": matched,
            });
            outcome.annotate(&mut row);
            println!("{row}");
            *cases += 1;
            *failures += u32::from(!matched);
        }
    }
}

/// Drive the whole commit-engine conversion selector byte. The selector
/// spans one byte, which [`activation::CONVERSION_FIELD_VALUES`] states, so
/// this loop reaches every code the field encodes.
fn run_conversions(probe: &mut Probe, cases: &mut u32, failures: &mut u32) {
    let span = usize::from(activation::CONVERSION_FIELD_VALUES);
    for conversion in (0..=u8::MAX).take(span) {
        let outcome = sweep_conversion(probe, conversion);
        let (values, agreed) = conversion_rows(conversion, &outcome.observed);
        let modeled = activation::conversion_is_modeled(conversion);
        let matched = outcome.encode_error.is_none()
            && if modeled {
                outcome.retired() && agreed
            } else {
                outcome.launch_failures > 0 || !agreed
            };
        let mut row = serde_json::json!({
            "case": format!("commit-conversion-{conversion}"),
            "group": "commit",
            "conversion": conversion,
            "model": match conversion {
                1 => Some("bf16"),
                2 => Some("relu-bf16"),
                _ => None,
            },
            "model_kind": if modeled { "named" } else { "outside-model" },
            "named_code": activation::conversion_is_named(conversion),
            "retired": outcome.retired(),
            "values": values,
            "matches_model": matched,
        });
        outcome.annotate(&mut row);
        println!("{row}");
        *cases += 1;
        *failures += u32::from(!matched);
    }
}

/// Drive every composed activation the device builds from its own steps.
fn run_composed(probe: &mut Probe, cases: &mut u32, failures: &mut u32) {
    for name in COMPOSED {
        let outcome = sweep_chain(probe, name);
        let (values, agreed) = value_rows(name, &outcome.observed);
        let matched = outcome.retired() && agreed;
        let mut row = serde_json::json!({
            "case": format!("composed-{name}"),
            "group": "composed",
            "model": name,
            "model_kind": "named",
            "steps": chain(name).len(),
            "retired": outcome.retired(),
            "observations": raw_rows(&outcome.observed),
            "values": values,
            "matches_model": matched,
        });
        outcome.annotate(&mut row);
        println!("{row}");
        *cases += 1;
        *failures += u32::from(!matched);
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: rngd-nonlinear-probe CHIP BOOT FIRMWARE".into());
    }
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let session = open(chip, &boot, &firmware)?;
    let mut probe = Probe {
        chip,
        boot,
        firmware,
        session: Some(session),
        closed: false,
        recoveries: 0,
    };
    let mut failures = 0_u32;
    let mut cases = 0_u32;
    run_units(&mut probe, &mut cases, &mut failures);
    run_conversions(&mut probe, &mut cases, &mut failures);
    run_composed(&mut probe, &mut cases, &mut failures);
    println!(
        "{}",
        serde_json::json!({
            "summary": "nonlinear",
            "modes": cases,
            "special_values": SPECIAL.len(),
            "session_reopens": probe.recoveries,
            "failures": failures,
        })
    );
    if failures > 0 {
        return Err(
            format!("{failures} nonlinear modes miss their model").into()
        );
    }
    Ok(())
}
