//! Enumerate every nonlinear activation mode RNGD encodes and drive each one
//! with IEEE special values in a single session run.
//!
//! The FP cluster reaches a nonlinear function through two units: the
//! multi-function unit at arithmetic offset 0x130 and the exponential unit at
//! 0x148. The pinned `VectorUnitOpMode` layout places the operation word's
//! mode field at bits 0 through 3, so each unit encodes sixteen modes and the
//! two units together span the cluster's whole nonlinear space. The hardware
//! sweep names the function of every one of those thirty-two nibbles.
//!
//! The commit engine carries the second nonlinear surface. Its selector byte
//! holds 256 codes and the engine reads the low two bits of that byte, so the
//! byte lands on three result classes: an unconverted FP32 commit, a BF16
//! round-to-nearest-even commit, and a rectified BF16 commit. Seven composed
//! activations close the space: ReLU through the clip maximum unit, SiLU,
//! GELU, Mish, softplus, reciprocal and reciprocal square root.
//!
//! A mode the FP cluster evaluates flushes a subnormal source to zero of the
//! same sign, answers the canonical quiet NaN for a NaN source and for a
//! domain rejection, and commits a result below the smallest normal as zero
//! of the result's sign. The algebraic modes carry the exact IEEE word, and
//! the transcendental cores carry the correctly rounded word or the neighbour
//! one unit in the last place toward zero.
//!
//! Each case drives twenty-four special values. Every finite endpoint arrives
//! with its sign pair: both zeros, the smallest and largest FP32 subnormals,
//! the smallest normal, the BF16 subnormal and finite endpoints, the largest
//! finite FP32 magnitude, both infinities, quiet and signaling NaNs, the unit
//! anchor and the half-unit anchor. Each case publishes the FP32 word the
//! recovered model predicts, the rule that word rests on, and the word the
//! device writes.
use polytime_machine_npu::arch::furiosa::rngd::{
    activation::{self, Agreement, ConversionClass, NonlinearFunction},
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
/// Bytes the commit-engine conversion configuration writes per launch.
const COMMIT_OUTPUT_BYTES: usize = 16;
/// Immediate the multi-function unit carries in every unit-mode launch, which
/// makes its divide mode a quotient by one.
const UNIT_IMMEDIATE: f32 = 1.0;
/// Canonical quiet NaN every evaluating FP cluster mode answers.
const CANONICAL_NAN: u32 = activation::CANONICAL_QUIET_NAN;
/// Source magnitude beyond which the trigonometric modes answer that NaN.
const REDUCTION_LIMIT: f32 = activation::TRIGONOMETRIC_REDUCTION_LIMIT;

/// Rule a subnormal source exercises on every evaluating mode.
const SOURCE_FLUSH_RULE: &str =
    "an evaluating FP cluster mode flushes a subnormal source to zero of the same sign";
/// Rule a NaN source exercises on every evaluating mode.
const CANONICAL_NAN_RULE: &str =
    "an evaluating FP cluster mode answers the canonical quiet NaN 0x7fc00000 for a NaN source and for a domain rejection";
/// Rule a result below the smallest normal exercises.
const RESULT_FLUSH_RULE: &str =
    "an FP cluster result below the smallest normal commits as zero of the result's sign";
/// Rule a trigonometric source beyond the reduction limit exercises.
const REDUCTION_RULE: &str =
    "the sine and cosine modes answer the canonical quiet NaN for an infinite source and for a magnitude above the reduction limit 2^24";
/// Rule the commit engine's source flush exercises.
const COMMIT_FLUSH_RULE: &str =
    "the commit engine flushes a subnormal source to zero of the same sign ahead of conversion";
/// Rule a NaN source exercises on a converting commit.
const COMMIT_NAN_RULE: &str =
    "a converting commit answers the canonical BF16 quiet NaN 0x7fc0 for a NaN source of either sign and any payload";
/// Rule the rectifying commit class exercises on a negative source.
const COMMIT_RECTIFY_RULE: &str =
    "the commit rectifier maps every negative source and negative zero onto positive zero";
/// Rule a composed activation rests on.
const COMPOSED_RULE: &str =
    "a composed activation agrees when every device step agrees with its own model on the word the preceding step writes";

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

/// Composed activations the run builds from device steps alone.
const COMPOSED: [&str; 7] = [
    "relu", "silu", "gelu", "mish", "softplus", "reciprocal", "rsqrt",
];

/// Report whether an FP32 word encodes a NaN.
fn is_nan_bits(bits: u32) -> bool {
    bits & 0x7f80_0000 == 0x7f80_0000 && bits & 0x007f_ffff != 0
}

/// Report whether an FP32 word encodes a nonzero subnormal.
fn is_subnormal_bits(bits: u32) -> bool {
    bits & 0x7f80_0000 == 0 && bits & 0x007f_ffff != 0
}

/// FP32 word an evaluating mode reads for a source word. The cluster replaces
/// a subnormal source with zero of the same sign.
fn flush_source(bits: u32) -> u32 {
    if bits & 0x7f80_0000 == 0 {
        bits & 0x8000_0000
    } else {
        bits
    }
}

/// FP32 word the cluster commits for a value its internal format holds.
/// Round-to-nearest-even lands the value in FP32, an exponent above the FP32
/// range answers infinity, a magnitude below the smallest normal answers zero
/// of the value's sign, and a NaN answers the canonical quiet NaN.
fn commit_result(value: f64) -> u32 {
    let raw = value.to_bits();
    let sign = if raw >> 63 == 1 { 0x8000_0000_u32 } else { 0 };
    let exponent = (raw >> 52) & 0x7ff;
    let fraction = raw & 0x000f_ffff_ffff_ffff;
    if exponent == 0x7ff {
        return if fraction == 0 {
            sign | 0x7f80_0000
        } else {
            CANONICAL_NAN
        };
    }
    if exponent == 0 && fraction == 0 {
        return sign;
    }
    let (significand, scale) = if exponent == 0 {
        (fraction, -1074_i32)
    } else {
        (
            fraction | (1_u64 << 52),
            i32::try_from(exponent).unwrap_or(0) - 1075,
        )
    };
    let top = i32::try_from(63 - significand.leading_zeros()).unwrap_or(0);
    let mut power = scale + top;
    if power > 127 {
        return sign | 0x7f80_0000;
    }
    if power < -126 {
        return sign;
    }
    let shift = top - 23;
    let mut quotient = if shift > 0 {
        let width = u32::try_from(shift).unwrap_or(0);
        let dropped = significand & ((1_u64 << width) - 1);
        let half = 1_u64 << (width - 1);
        let rounded = significand >> width;
        if dropped > half || (dropped == half && rounded & 1 == 1) {
            rounded + 1
        } else {
            rounded
        }
    } else {
        significand << u32::try_from(-shift).unwrap_or(0)
    };
    if quotient >= 1_u64 << 24 {
        quotient >>= 1;
        power += 1;
        if power > 127 {
            return sign | 0x7f80_0000;
        }
    }
    let field = u32::try_from(power + 127).unwrap_or(0) << 23;
    let mantissa = u32::try_from(quotient & 0x007f_ffff).unwrap_or(0);
    sign | field | mantissa
}

/// Logistic sigmoid over the wide format, stable on both tails.
fn sigmoid(x: f64) -> f64 {
    if x >= 0.0 {
        1.0 / (1.0 + (-x).exp())
    } else {
        let scaled = x.exp();
        scaled / (1.0 + scaled)
    }
}

/// Error function over the wide format, from the series whose terms all carry
/// the sign of the argument, which holds its relative accuracy across the
/// whole range the sweep reaches.
fn erf(x: f64) -> f64 {
    let magnitude = x.abs();
    if magnitude > 6.0 {
        return 1.0_f64.copysign(x);
    }
    let square = x * x;
    let mut term = 1.0_f64;
    let mut total = 1.0_f64;
    let mut index = 1.0_f64;
    while term > 1e-20 * total && index < 400.0 {
        term *= 2.0 * square / (2.0 * index + 1.0);
        total += term;
        index += 1.0;
    }
    2.0 * x * (-square).exp() * total
        / core::f64::consts::PI.sqrt()
}

/// FP32 word one nonlinear unit mode writes for a source word.
fn evaluate(
    function: NonlinearFunction,
    source: u32,
    immediate: f32,
) -> u32 {
    if matches!(function, NonlinearFunction::PassThrough) {
        return source;
    }
    if matches!(function, NonlinearFunction::Zero) {
        return 0;
    }
    let flushed = flush_source(source);
    if is_nan_bits(flushed) {
        return CANONICAL_NAN;
    }
    let x = f64::from(f32::from_bits(flushed));
    match function {
        NonlinearFunction::Divide => commit_result(x / f64::from(immediate)),
        NonlinearFunction::Sqrt => {
            if x < 0.0 {
                CANONICAL_NAN
            } else {
                commit_result(x.sqrt())
            }
        }
        NonlinearFunction::Exp => commit_result(x.exp()),
        NonlinearFunction::NegExp => commit_result((-x).exp()),
        NonlinearFunction::Tanh => commit_result(x.tanh()),
        NonlinearFunction::Sigmoid => commit_result(sigmoid(x)),
        NonlinearFunction::Erf => commit_result(erf(x)),
        NonlinearFunction::Log => {
            if x < 0.0 {
                CANONICAL_NAN
            } else {
                commit_result(x.ln())
            }
        }
        NonlinearFunction::Sin | NonlinearFunction::Cos => {
            if x.is_finite() && x.abs() <= f64::from(REDUCTION_LIMIT) {
                commit_result(if matches!(function, NonlinearFunction::Sin) {
                    x.sin()
                } else {
                    x.cos()
                })
            } else {
                CANONICAL_NAN
            }
        }
        _ => CANONICAL_NAN,
    }
}

/// FP32 word one FP cluster arithmetic step writes for a source word and a
/// second operand word.
fn arithmetic(operation: Operation, source: u32, operand: u32) -> u32 {
    let left = flush_source(source);
    let right = flush_source(operand);
    if is_nan_bits(left) || is_nan_bits(right) {
        return CANONICAL_NAN;
    }
    let x = f64::from(f32::from_bits(left));
    let y = f64::from(f32::from_bits(right));
    match operation {
        Operation::Add(_) | Operation::ClipAdd(_) => commit_result(x + y),
        Operation::Subtract(_) => commit_result(x - y),
        Operation::Multiply(_)
        | Operation::MultiplySecond(_)
        | Operation::MultiplyOnFma(_) => commit_result(x * y),
        Operation::Divide(_) => commit_result(x / y),
        Operation::Maximum(_) => {
            if x > y {
                left
            } else {
                right
            }
        }
        Operation::Minimum(_) => {
            if x < y {
                left
            } else {
                right
            }
        }
        _ => CANONICAL_NAN,
    }
}

/// Rule one source value exercises on one nonlinear unit mode.
fn unit_rule(function: NonlinearFunction, source: u32) -> &'static str {
    if !function.evaluates() {
        return function.rule();
    }
    if is_subnormal_bits(source) {
        return SOURCE_FLUSH_RULE;
    }
    if is_nan_bits(source) {
        return CANONICAL_NAN_RULE;
    }
    let magnitude = f32::from_bits(source).abs();
    if function.reduces_argument()
        && (magnitude > REDUCTION_LIMIT || magnitude.is_infinite())
    {
        return REDUCTION_RULE;
    }
    if evaluate(function, source, UNIT_IMMEDIATE) & 0x7fff_ffff == 0
        && source & 0x7fff_ffff != 0
        && f32::from_bits(source).is_finite()
    {
        return RESULT_FLUSH_RULE;
    }
    function.rule()
}

/// Report whether an observed word meets an expected word under one
/// agreement. The catalog owns the window, so the probe and the pinned model
/// answer one question with one rule.
fn agrees(expected: u32, observed: u32, agreement: Agreement) -> bool {
    agreement.accepts(expected, observed)
}

fn text(bits: u32) -> String {
    format!("{}", f32::from_bits(bits))
}

/// Result of driving one case over the whole special-value set. Encode
/// rejections and launch failures stay apart, so a task the encoder refuses
/// never reads as a task the controller holds.
struct Outcome {
    observed: Vec<Option<u32>>,
    steps: Vec<serde_json::Value>,
    encode_error: Option<String>,
    first_launch_error: Option<String>,
    launch_failures: u32,
}

impl Outcome {
    fn new() -> Self {
        Self {
            observed: Vec::new(),
            steps: Vec::new(),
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

/// Pack source words into one 32-byte packet.
fn packet(words: &[u32]) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    for (lane, word) in words.iter().enumerate() {
        bytes[lane * 4..lane * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

/// Read FP32 words out of a returned packet.
fn decode_words(bytes: &[u8; 32], lanes: usize) -> Vec<Option<u32>> {
    (0..lanes)
        .map(|lane| {
            let mut word = [0_u8; 4];
            word.copy_from_slice(&bytes[lane * 4..lane * 4 + 4]);
            Some(u32::from_le_bytes(word))
        })
        .collect()
}

/// Read BF16 half words out of a returned packet, widened to hold one value
/// per lane alongside the FP32 path.
fn decode_halves(bytes: &[u8; 32], lanes: usize) -> Vec<Option<u32>> {
    (0..lanes)
        .map(|lane| {
            let mut half = [0_u8; 2];
            half.copy_from_slice(&bytes[lane * 2..lane * 2 + 2]);
            Some(u32::from(u16::from_le_bytes(half)))
        })
        .collect()
}

fn sources() -> Vec<u32> {
    SPECIAL.iter().map(|(_, bits)| *bits).collect()
}

/// Drive one unit mode over every special value, four lanes per launch. A
/// launch failure costs its own chunk alone: the session reopens and the
/// remaining special values of the same mode reach the device in their turn.
fn sweep_unit(probe: &mut Probe, unit: NonlinearUnit, mode: u8) -> Outcome {
    let mut outcome = Outcome::new();
    for group in sources().chunks(LANES) {
        let code = match float::nonlinear_task_4(
            input_window(),
            output_window(),
            unit,
            mode,
            UNIT_IMMEDIATE,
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
            Ok(bytes) => {
                outcome.observed.extend(decode_words(&bytes, group.len()));
            }
            Err(error) => {
                outcome.note_launch(error);
                outcome.observed.extend(group.iter().map(|_| None));
            }
        }
    }
    outcome
}

/// Drive one commit-engine conversion over every special value, reopening the
/// session between failed chunks. The class fixes the lane count: the
/// unconverted class commits four FP32 words into the 16-byte window and both
/// converting classes commit eight half words into it.
fn sweep_conversion(probe: &mut Probe, conversion: u8) -> Outcome {
    let class = activation::conversion_class(conversion);
    let lanes = COMMIT_OUTPUT_BYTES / class.element_bytes();
    let mut outcome = Outcome::new();
    for group in sources().chunks(lanes) {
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
                let read = match class {
                    ConversionClass::Raw => decode_words(&bytes, group.len()),
                    _ => decode_halves(&bytes, group.len()),
                };
                outcome.observed.extend(read);
            }
            Err(error) => {
                outcome.note_launch(error);
                outcome.observed.extend(group.iter().map(|_| None));
            }
        }
    }
    outcome
}

/// Window one chain step reads.
#[derive(Clone, Copy)]
enum Source {
    /// The uploaded special value.
    Input,
    /// The window holding one in every lane.
    Ones,
    /// The window an earlier step of this chain wrote.
    Step(usize),
}

/// Device operation one chain step performs.
#[derive(Clone, Copy)]
enum Kind {
    /// A nonlinear unit mode.
    Nonlinear(NonlinearUnit, u8),
    /// An FP cluster operation with an immediate second operand.
    Unary(Operation),
    /// An FP cluster operation whose second operand rides a window.
    ScalarRhs(Operation),
}

/// One device operation inside a composed activation chain.
#[derive(Clone, Copy)]
struct Step {
    label: &'static str,
    kind: Kind,
    source: Source,
    rhs: Source,
    destination: u64,
}

fn window(source: Source) -> u64 {
    match source {
        Source::Input => input_window(),
        Source::Ones => ones_window(),
        Source::Step(index) => {
            scratch(u64::try_from(index).unwrap_or(0))
        }
    }
}

impl Step {
    fn encode(&self) -> polytime_machine_npu::Result<[u8; float::TASK_BYTES]> {
        let source = window(self.source);
        match self.kind {
            Kind::Unary(operation) => {
                float::task_4(source, self.destination, operation)
            }
            Kind::Nonlinear(unit, mode) => float::nonlinear_task_4(
                source,
                self.destination,
                unit,
                mode,
                UNIT_IMMEDIATE,
            ),
            Kind::ScalarRhs(operation) => float::scalar_rhs_task(
                source,
                window(self.rhs),
                self.destination,
                operation,
            ),
        }
    }

    /// FP32 word this step writes for the words its inputs carry.
    fn expect(&self, source: u32, rhs: u32) -> u32 {
        match self.kind {
            Kind::Nonlinear(unit, mode) => evaluate(
                activation::unit_mode(unit, mode),
                source,
                UNIT_IMMEDIATE,
            ),
            Kind::Unary(operation) => {
                arithmetic(operation, source, immediate_bits(operation))
            }
            Kind::ScalarRhs(operation) => arithmetic(operation, source, rhs),
        }
    }

    /// Agreement this step's model demands.
    fn agreement(&self) -> Agreement {
        match self.kind {
            Kind::Nonlinear(unit, mode) => {
                activation::unit_mode(unit, mode).agreement()
            }
            _ => Agreement::Exact,
        }
    }

    /// Rule this step applies for one source word.
    fn rule(&self, source: u32) -> &'static str {
        match self.kind {
            Kind::Nonlinear(unit, mode) => {
                unit_rule(activation::unit_mode(unit, mode), source)
            }
            _ => COMPOSED_RULE,
        }
    }
}

/// Immediate an FP cluster operation carries in its operand slot.
fn immediate_bits(operation: Operation) -> u32 {
    match operation {
        Operation::Add(value)
        | Operation::ClipAdd(value)
        | Operation::Subtract(value)
        | Operation::Multiply(value)
        | Operation::MultiplySecond(value)
        | Operation::MultiplyOnFma(value)
        | Operation::Divide(value)
        | Operation::Minimum(value)
        | Operation::Maximum(value)
        | Operation::MultiplyAdd {
            multiplier: value, ..
        } => value.to_bits(),
        _ => 0,
    }
}

fn chain(name: &str) -> Vec<Step> {
    let step = |label, kind, source, rhs, index: u64| Step {
        label,
        kind,
        source,
        rhs,
        destination: if index == u64::MAX {
            output_window()
        } else {
            scratch(index)
        },
    };
    let out = u64::MAX;
    match name {
        "relu" => vec![step(
            "clip-maximum",
            Kind::Unary(Operation::Maximum(0.0)),
            Source::Input,
            Source::Input,
            out,
        )],
        "silu" => vec![
            step(
                "sigmoid",
                Kind::Nonlinear(NonlinearUnit::Fpu, 6),
                Source::Input,
                Source::Input,
                0,
            ),
            step(
                "multiply",
                Kind::ScalarRhs(Operation::Multiply(0.0)),
                Source::Input,
                Source::Step(0),
                out,
            ),
        ],
        "gelu" => vec![
            step(
                "scale",
                Kind::Unary(Operation::Multiply(
                    core::f32::consts::FRAC_1_SQRT_2,
                )),
                Source::Input,
                Source::Input,
                0,
            ),
            step(
                "erf",
                Kind::Nonlinear(NonlinearUnit::Fpu, 7),
                Source::Step(0),
                Source::Input,
                1,
            ),
            step(
                "add-one",
                Kind::Unary(Operation::Add(1.0)),
                Source::Step(1),
                Source::Input,
                2,
            ),
            step(
                "multiply",
                Kind::ScalarRhs(Operation::Multiply(0.0)),
                Source::Input,
                Source::Step(2),
                3,
            ),
            step(
                "halve",
                Kind::Unary(Operation::Multiply(0.5)),
                Source::Step(3),
                Source::Input,
                out,
            ),
        ],
        "mish" => vec![
            step(
                "exp",
                Kind::Nonlinear(NonlinearUnit::Exponential, 1),
                Source::Input,
                Source::Input,
                0,
            ),
            step(
                "add-one",
                Kind::Unary(Operation::Add(1.0)),
                Source::Step(0),
                Source::Input,
                1,
            ),
            step(
                "log",
                Kind::Nonlinear(NonlinearUnit::Fpu, 8),
                Source::Step(1),
                Source::Input,
                2,
            ),
            step(
                "tanh",
                Kind::Nonlinear(NonlinearUnit::Fpu, 5),
                Source::Step(2),
                Source::Input,
                3,
            ),
            step(
                "multiply",
                Kind::ScalarRhs(Operation::Multiply(0.0)),
                Source::Input,
                Source::Step(3),
                out,
            ),
        ],
        "softplus" => vec![
            step(
                "exp",
                Kind::Nonlinear(NonlinearUnit::Exponential, 1),
                Source::Input,
                Source::Input,
                0,
            ),
            step(
                "add-one",
                Kind::Unary(Operation::Add(1.0)),
                Source::Step(0),
                Source::Input,
                1,
            ),
            step(
                "log",
                Kind::Nonlinear(NonlinearUnit::Fpu, 8),
                Source::Step(1),
                Source::Input,
                out,
            ),
        ],
        "reciprocal" => vec![step(
            "divide",
            Kind::ScalarRhs(Operation::Divide(1.0)),
            Source::Ones,
            Source::Input,
            out,
        )],
        "rsqrt" => vec![
            step(
                "sqrt",
                Kind::Nonlinear(NonlinearUnit::Fpu, 2),
                Source::Input,
                Source::Input,
                0,
            ),
            step(
                "divide",
                Kind::ScalarRhs(Operation::Divide(1.0)),
                Source::Ones,
                Source::Step(0),
                out,
            ),
        ],
    _ => Vec::new(),
    }
}

/// Drive one composed activation over every special value. Each value fills
/// all four lanes, so a scalar right-hand operand carries the intermediate
/// that belongs to that value. Every step publishes the word its inputs
/// carry, the word the model predicts from those inputs and the word the
/// device writes, so each step stands on its own model.
fn sweep_chain(probe: &mut Probe, name: &str) -> Outcome {
    let ones = packet(&[0x3f80_0000; LANES]);
    let mut outcome = Outcome::new();
    for (index, (label, bits)) in SPECIAL.iter().enumerate() {
        let upload = packet(&[*bits; LANES]);
        let uploads: [(u64, &[u8]); 2] =
            [(input_window(), &upload), (ones_window(), &ones)];
        let mut written: Vec<u32> = Vec::new();
        let mut rows = Vec::new();
        let mut last = None;
        let mut agreed = true;
        for step in chain(name) {
            let source = match step.source {
                Source::Input => Some(*bits),
                Source::Ones => Some(0x3f80_0000),
                Source::Step(slot) => written.get(slot).copied(),
            };
            let rhs = match step.rhs {
                Source::Input => Some(*bits),
                Source::Ones => Some(0x3f80_0000),
                Source::Step(slot) => written.get(slot).copied(),
            };
            let (Some(source), Some(rhs)) = (source, rhs) else {
                agreed = false;
                break;
            };
            let code = match step.encode() {
                Ok(code) => code,
                Err(error) => {
                    outcome.encode_error = Some(error.to_string());
                    agreed = false;
                    break;
                }
            };
            let observed =
                match probe.launch(&code, &uploads, step.destination) {
                    Ok(bytes) => decode_words(&bytes, LANES)
                        .first()
                        .copied()
                        .flatten(),
                    Err(error) => {
                        outcome.note_launch(error);
                        None
                    }
                };
            let expected = step.expect(source, rhs);
            let agreement = step.agreement();
            let matched = observed
                .is_some_and(|value| agrees(expected, value, agreement));
            agreed = agreed && matched;
            rows.push(serde_json::json!({
                "value": label,
                "step": step.label,
                "source_bits": format!("0x{source:08x}"),
                "rhs_bits": format!("0x{rhs:08x}"),
                "expected_bits": format!("0x{expected:08x}"),
                "expected_text": text(expected),
                "observed_bits": observed.map(|v| format!("0x{v:08x}")),
                "observed_text": observed.map(text),
                "agreement": agreement.name(),
                "rule": step.rule(source),
                "matches": matched,
            }));
            match observed {
                Some(value) => {
                    written.push(value);
                    last = Some(value);
                }
                None => {
                    agreed = false;
                    break;
                }
            }
        }
        outcome.steps.push(serde_json::json!({
            "value": label,
            "index": index,
            "steps": rows,
            "matches": agreed,
        }));
        outcome.observed.push(last);
    }
    outcome
}

/// Rows one nonlinear unit mode publishes, and whether every row agrees.
fn unit_rows(
    function: NonlinearFunction,
    observed: &[Option<u32>],
) -> (serde_json::Value, bool) {
    let mut rows = Vec::new();
    let mut matched = observed.len() == SPECIAL.len();
    for (index, (label, bits)) in SPECIAL.iter().enumerate() {
        let expected = evaluate(function, *bits, UNIT_IMMEDIATE);
        let agreement = function.agreement();
        let seen = observed.get(index).copied().flatten();
        let agreed =
            seen.is_some_and(|value| agrees(expected, value, agreement));
        matched = matched && agreed;
        rows.push(serde_json::json!({
            "value": label,
            "input_bits": format!("0x{bits:08x}"),
            "expected_bits": format!("0x{expected:08x}"),
            "expected_text": text(expected),
            "observed_bits": seen.map(|v| format!("0x{v:08x}")),
            "observed_text": seen.map(text),
            "agreement": agreement.name(),
            "rule": unit_rule(function, *bits),
            "matches": agreed,
        }));
    }
    (serde_json::Value::Array(rows), matched)
}

/// BF16 half word a converting commit class writes for a source word.
fn commit_half(class: ConversionClass, source: u32) -> u16 {
    let flushed = flush_source(source);
    if is_nan_bits(flushed) {
        return activation::CANONICAL_QUIET_NAN_BF16;
    }
    let rectified =
        if matches!(class, ConversionClass::RectifiedBf16) && flushed >> 31 == 1
        {
            0
        } else {
            flushed
        };
    let lsb = (rectified >> 16) & 1;
    let rounded = rectified.wrapping_add(0x7fff).wrapping_add(lsb) >> 16;
    u16::try_from(rounded & 0xffff).unwrap_or(0)
}

/// Word one commit class writes for a source word, widened so both classes
/// share one lane type.
fn commit_expectation(class: ConversionClass, source: u32) -> u32 {
    match class {
        ConversionClass::Raw => source,
        _ => u32::from(commit_half(class, source)),
    }
}

/// Rule one source value exercises on one commit class.
fn commit_rule(class: ConversionClass, source: u32) -> &'static str {
    if matches!(class, ConversionClass::Raw) {
        return class.rule();
    }
    if is_subnormal_bits(source) {
        return COMMIT_FLUSH_RULE;
    }
    if is_nan_bits(source) {
        return COMMIT_NAN_RULE;
    }
    if matches!(class, ConversionClass::RectifiedBf16) && source >> 31 == 1 {
        return COMMIT_RECTIFY_RULE;
    }
    class.rule()
}

/// Rows one commit conversion publishes, and whether every row agrees.
fn conversion_rows(
    class: ConversionClass,
    observed: &[Option<u32>],
) -> (serde_json::Value, bool) {
    let mut rows = Vec::new();
    let mut matched = observed.len() == SPECIAL.len();
    let width = class.element_bytes() * 2;
    for (index, (label, bits)) in SPECIAL.iter().enumerate() {
        let expected = commit_expectation(class, *bits);
        let seen = observed.get(index).copied().flatten();
        let agreed = seen == Some(expected);
        matched = matched && agreed;
        rows.push(serde_json::json!({
            "value": label,
            "input_bits": format!("0x{bits:08x}"),
            "expected_bits": format!("0x{expected:0width$x}"),
            "observed_bits": seen.map(|v| format!("0x{v:0width$x}")),
            "agreement": Agreement::Exact.name(),
            "rule": commit_rule(class, *bits),
            "matches": agreed,
        }));
    }
    (serde_json::Value::Array(rows), matched)
}

/// Raw observations for one case, so every case publishes what it produced
/// beside the word its model predicts.
fn raw_rows(observed: &[Option<u32>]) -> serde_json::Value {
    let rows: Vec<serde_json::Value> = SPECIAL
        .iter()
        .enumerate()
        .map(|(index, (label, bits))| {
            let seen = observed.get(index).copied().flatten();
            serde_json::json!({
                "value": label,
                "input_bits": format!("0x{bits:08x}"),
                "observed_bits": seen.map(|v| format!("0x{v:08x}")),
                "observed_text": seen.map(text),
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
            let function = activation::unit_mode(unit, mode);
            let (values, agreed) = unit_rows(function, &outcome.observed);
            let matched = outcome.retired() && agreed;
            let mut row = serde_json::json!({
                "case": format!("{}-mode-{mode}", unit.name()),
                "group": unit.name(),
                "unit": unit.name(),
                "unit_offset": format!("0x{:03x}", unit.offset()),
                "mode": mode,
                "operation_word": format!("0x{:08x}", unit.operation_word(mode)),
                "model": function.name(),
                "model_kind": "named",
                "rule": function.rule(),
                "agreement": function.agreement().name(),
                "table_reaches": activation::table_reaches(unit, mode),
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
}

/// Drive the whole commit-engine conversion selector byte. The selector spans
/// one byte, which [`activation::CONVERSION_FIELD_VALUES`] states, and the
/// engine reads its low two bits, which
/// [`activation::CONVERSION_SELECT_BITS`] states, so this loop reaches every
/// code of the byte and each code carries the model of its class.
fn run_conversions(probe: &mut Probe, cases: &mut u32, failures: &mut u32) {
    let span = usize::from(activation::CONVERSION_FIELD_VALUES);
    for conversion in (0..=u8::MAX).take(span) {
        let class = activation::conversion_class(conversion);
        let outcome = sweep_conversion(probe, conversion);
        let (values, agreed) = conversion_rows(class, &outcome.observed);
        let matched = outcome.retired() && agreed;
        let mut row = serde_json::json!({
            "case": format!("commit-conversion-{conversion}"),
            "group": "commit",
            "conversion": conversion,
            "selector_bits": conversion & activation::CONVERSION_SELECT_MASK,
            "model": class.name(),
            "model_kind": "named",
            "rule": activation::conversion_rule(conversion),
            "agreement": Agreement::Exact.name(),
            "named_code": activation::conversion_is_named(conversion),
            "converts": activation::conversion_is_modeled(conversion),
            "element_bytes": class.element_bytes(),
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
        let agreed = outcome
            .steps
            .iter()
            .all(|row| row["matches"] == serde_json::json!(true));
        let matched = outcome.retired() && agreed;
        let values = serde_json::Value::Array(outcome.steps.clone());
        let mut row = serde_json::json!({
            "case": format!("composed-{name}"),
            "group": "composed",
            "model": name,
            "model_kind": "named",
            "rule": COMPOSED_RULE,
            "agreement": Agreement::UlpTowardZero.name(),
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
