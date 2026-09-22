//! Enumerate the whole vector-unit mode space on hardware in one session.
//!
//! The pinned arithmetic object exposes four clusters: five logic units, four
//! fixed-point units, five floating-point units and three clipping units. Each
//! unit word packs `op_mode` at bit 0, `arg_mode` at bit 4 and five operand
//! predicates, and the reduce-mode word at arithmetic offset `0x180` carries
//! the accumulator indexer. This run walks the complete four-bit operation
//! nibble on every one of the seventeen units, the forty-four unit and mode
//! pairs the pinned tables name, every fixed-point add, multiply and shift
//! mode through its named encoder, every predicate field triple on all five
//! operand ports, every argument-mode nibble under two operations that
//! separate all four binary operand selections, and every accumulator indexer
//! configuration. It prints one JSON line per case with the model the example
//! computes for itself and the `rule` field naming the recovered rule that
//! model applies.
//!
//! The hardware sweep establishes five rules the models follow. A predicate
//! comparison reads the whole four-bit execution identifier, so the mask
//! field leaves the outcome alone. The floating-point cluster commits four
//! f32 lanes and writes zero into the four remaining destination words, while
//! the clipping cluster commits eight. An `arg_mode` nibble carrying bit 2
//! drives both operand ports to zero, so the unit writes zero lanes. The
//! `RhsOrRegisterFile` port carries the two sources its name lists and its
//! own condition selects between them: a condition that fails reads the
//! immediate slot the argument mode stages, so the unit commits the register
//! stream plus the immediate, and a condition that holds reads the vector
//! register file. A unit task publishes the immediate slot alone, so a
//! program whose `rhs_or_rf` condition holds names an unpublished register
//! file and the firmware answers its image with a launch rejection.
use polytime_machine_npu::arch::furiosa::rngd::{
    arithmetic::{unit_task, UnitProgram},
    operand::ReduceLayerMode,
    runtime::Session,
    vector::{
        fxp_q31_product, fxp_right_shift_rounded, AccumulatorIndexer,
        Comparison, FxpAddMode, FxpLeftShiftMode, FxpMulMode,
        FxpRightShiftMode, IndexerProceed, OperandSelection, OperationWord,
        Predicate, PredicateTarget, RhsSource, VectorUnit,
    },
};
use std::{
    collections::BTreeMap, error::Error, thread::sleep, time::Duration,
};

/// Source window inside the 64-KiB range reserved for this requirement.
const SOURCE: u64 = 0xc010_9a00_00;
/// Destination window inside the same reserved range.
const DESTINATION: u64 = 0xc010_9a01_00;
/// Execution identifier the pinned single-context EXEC command publishes.
const EXECUTION_ID: u8 = 0;
/// Signed boundary lanes that separate wrapping from saturating results.
const INTEGER_INPUT: [i32; 8] =
    [i32::MIN, -1073741825, -7, -1, 0, 1, 1073741824, i32::MAX];
/// Finite float lanes covering both signs, a fraction, and two magnitudes
/// above the pinned sine and cosine domain bound.
const FLOAT_INPUT: [f32; 8] = [-3.5, -1.0, 0.25, 1.0, 2.0, 3.0, 8.0, 16.0];
/// Destination fill distinguishing a retained lane from a written lane.
const POISON: u32 = 0xdead_beef;
/// Relative distance the transcendental and reciprocal modes accept.
const RELATIVE_TOLERANCE: f32 = 1.0 / 512.0;
/// Largest absolute input bit pattern the pinned sine and cosine contract
/// accepts. Greater magnitudes produce the canonical quiet NaN.
const SINE_DOMAIN_BITS: u32 = 0x40c9_0fda;
/// Bounded reopen attempts after a launch error.
const REOPEN_ATTEMPTS: u32 = 40;
/// Pause between reopen attempts.
const REOPEN_PAUSE: Duration = Duration::from_millis(1500);
/// Immediate the operation-nibble universe publishes on every unit.
const UNIVERSE_IMMEDIATE: i32 = 2;
/// Immediate the predicate sweep publishes on the fixed-point add unit.
const PREDICATE_IMMEDIATE: i32 = 2;

/// Integer lane rule: the logic, fixed-point and clipping clusters commit all
/// eight i32 lanes of a 32-byte packet.
const RULE_INTEGER_LANES: &str = "eight-lane integer commit";
/// Float lane rule: the floating-point cluster commits four f32 lanes in the
/// low sixteen destination bytes and writes zero into the four remaining
/// words, and the clipping cluster commits all eight f32 lanes.
const RULE_CLUSTER_LANE_WIDTH: &str = "cluster lane width";
/// Commit rule for an operation nibble the pinned tables leave unnamed: the
/// committed lanes move together and the uncommitted words read zero.
const RULE_UNIFORM_COMMIT: &str = "uniform commit over the committed lanes";
/// Predicate rule: a comparison reads the whole four-bit execution
/// identifier, and the `execution_id_mask` field leaves the outcome alone.
const RULE_PREDICATE_COMPARISON: &str = "unmasked execution identifier compare";
/// Operand-port rule: the `RhsOrRegisterFile` condition selects the source
/// the port reads, so the sweep publishes the pair staging the immediate slot
/// on that port and a condition that fails reads that slot.
const RULE_RHS_PORT_SOURCE: &str = "rhs condition selects the port source";
/// Register-file rule: an `RhsOrRegisterFile` condition that holds reads the
/// vector register file, which arrives through its own load command, so a
/// unit task publishing the immediate slot alone meets a launch rejection.
const RULE_UNPUBLISHED_REGISTER_FILE: &str =
    "open rhs condition reads the unpublished register file";
/// Rejection the RNGD launch answers with when the firmware refuses the task
/// image. A model holding this outcome names this text, and a case matches on
/// the text itself, so the rejection the model names is the rejection the
/// hardware answers.
const REFUSED: &str = "RNGD task launch failed";
/// Argument rule: bits 0 and 1 name the operand pair, bit 2 drives both
/// operand ports to zero, and bit 3 leaves the selection alone.
const RULE_ARGUMENT_NIBBLE: &str = "argument nibble operand selection";
/// Encoder rule: a named fixed-point encoder writes its mode nibble and keeps
/// every other field of the mode word.
const RULE_FIXED_POINT_ENCODER: &str = "named fixed-point mode encoder";
/// Indexer rule: the reduce channel stays unselected, so every accumulator
/// indexer configuration keeps the arithmetic lane result.
const RULE_UNSELECTED_REDUCE_CHANNEL: &str = "unselected reduce channel";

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

/// Result the example models for one case.
enum Model {
    /// Eight i32 lanes reproduced exactly.
    Integer(Vec<i32>),
    /// The cluster's committed f32 lanes within a relative tolerance,
    /// beside the zero bit pattern every uncommitted destination word
    /// carries.
    Float { values: Vec<f32>, tolerance: f32 },
    /// One exact lane vector, named by the operand selection the recovered
    /// nibble table gives the case, beside the lane outcomes the operation
    /// separates. The destination carries the named selection's vector, and
    /// the class the observed lanes reach feeds the nibble join.
    Selection {
        /// Operand selection the recovered nibble table names.
        expected: OperandSelection,
        /// Exact lane vector the named selection writes.
        lanes: Vec<i32>,
        /// Lane outcomes this operation separates, each labelled by the
        /// selections that outcome holds together.
        outcomes: Vec<(&'static str, Vec<i32>)>,
    },
    /// Uniform commit behavior for an operation nibble the pinned tables
    /// leave unnamed: the destination holds eight written lanes or the
    /// untouched poison fill.
    UniformCommit,
    /// Launch rejection the firmware answers a program with, beside the gate
    /// the program meets.
    Rejected {
        /// State the program names and the task image leaves unpublished.
        gate: &'static str,
    },
}

/// One probe case: its group, its name, the program it publishes, the model
/// the example computes for it and the fields its JSON line carries.
struct Case {
    /// Group the verification script and the integration test filter on.
    group: &'static str,
    /// Name identifying this case inside its group.
    name: String,
    /// Vector program the task image publishes.
    program: UnitProgram,
    /// Expected result the example computes from its own model.
    model: Model,
    /// Recovered rule this case's model applies.
    rule: &'static str,
    /// Extra fields this case contributes to its JSON line.
    detail: serde_json::Value,
}

/// Read eight i32 lanes from the destination window.
fn lanes_i32(bytes: &[u8]) -> Vec<i32> {
    bytes
        .chunks_exact(4)
        .map(|word| {
            i32::from_le_bytes(word.try_into().expect("four byte lane"))
        })
        .collect()
}

/// Read eight f32 lanes from the destination window.
fn lanes_f32(bytes: &[u8]) -> Vec<f32> {
    bytes
        .chunks_exact(4)
        .map(|word| {
            f32::from_le_bytes(word.try_into().expect("four byte lane"))
        })
        .collect()
}

/// Read eight raw words from the destination window.
fn lanes_u32(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks_exact(4)
        .map(|word| {
            u32::from_le_bytes(word.try_into().expect("four byte lane"))
        })
        .collect()
}

/// Render float lanes as JSON numbers, keeping NaN and infinity as names.
fn float_json(values: &[f32]) -> serde_json::Value {
    serde_json::json!(values
        .iter()
        .map(|value| {
            if value.is_finite() {
                serde_json::json!(f64::from(*value))
            } else {
                serde_json::json!(format!("{value}"))
            }
        })
        .collect::<Vec<_>>())
}

/// Agreement rule for one float lane. NaN matches NaN, an infinity matches the
/// same infinity, and a finite lane matches inside a relative distance.
fn close_enough(expected: f32, observed: f32, tolerance: f32) -> bool {
    if expected.is_nan() {
        return observed.is_nan();
    }
    if expected.is_infinite() {
        return expected == observed;
    }
    if !observed.is_finite() {
        return false;
    }
    let scale = expected.abs().max(1.0);
    (expected - observed).abs() <= tolerance * scale
}

/// Shift count inside the five-bit domain the shift units accept. The probe
/// sweeps counts 0 through 31, so the mask keeps every swept value.
fn shift_count(value: u32) -> u32 {
    value & 31
}

/// Magnitude of one lane, widened so that `i32::MIN` keeps its magnitude.
fn magnitude(value: i32) -> i64 {
    i64::from(value).abs()
}

/// Integer magnitude maximum the pinned clip receipts establish: a lane whose
/// magnitude reaches the operand keeps its value, a smaller lane takes the
/// operand magnitude under its own sign, and a zero lane stays zero.
fn magnitude_maximum_i32(lane: i32, operand: i32) -> i32 {
    if lane == 0 || magnitude(lane) >= magnitude(operand) {
        return lane;
    }
    let reach = magnitude(operand);
    let signed = if lane < 0 { -reach } else { reach };
    i32::try_from(signed.clamp(i64::from(i32::MIN), i64::from(i32::MAX)))
        .expect("clamped magnitude fits")
}

/// Integer magnitude minimum the pinned clip receipts establish: a lane inside
/// the operand magnitude keeps its value, a larger lane takes the operand
/// magnitude under its own sign, and a zero lane stays zero.
fn magnitude_minimum_i32(lane: i32, operand: i32) -> i32 {
    if lane == 0 || magnitude(lane) <= magnitude(operand) {
        return lane;
    }
    let reach = magnitude(operand);
    let signed = if lane < 0 { -reach } else { reach };
    i32::try_from(signed.clamp(i64::from(i32::MIN), i64::from(i32::MAX)))
        .expect("clamped magnitude fits")
}

/// Float magnitude maximum, following the same rule on f32 lanes.
fn magnitude_maximum_f32(lane: f32, operand: f32) -> f32 {
    let reach = operand.abs();
    if lane == 0.0 || lane.abs() >= reach {
        lane
    } else if lane < 0.0 {
        -reach
    } else {
        reach
    }
}

/// Float magnitude minimum, following the same rule on f32 lanes.
fn magnitude_minimum_f32(lane: f32, operand: f32) -> f32 {
    let reach = operand.abs();
    if lane == 0.0 || lane.abs() <= reach {
        lane
    } else if lane < 0.0 {
        -reach
    } else {
        reach
    }
}

/// Bit pattern of one f32 value.
fn bits(value: f32) -> u32 {
    u32::from_le_bytes(value.to_le_bytes())
}

/// Sine and cosine accept absolute input bits up to the pinned bound.
fn within_sine_domain(value: f32) -> bool {
    bits(value.abs()) <= SINE_DOMAIN_BITS
}

/// Abramowitz and Stegun error-function series, accurate to 1.5e-7.
fn error_function(x: f32) -> f32 {
    let sign = if x.is_sign_negative() { -1.0 } else { 1.0 };
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * z);
    let poly = t
        * (0.254_829_592
            + t * (-0.284_496_736
                + t * (1.421_413_741
                    + t * (-1.453_152_027 + t * 1.061_405_429))));
    sign * (1.0 - poly * (-z * z).exp())
}

/// Lane model for one integer unit and operation mode.
fn integer_model(unit: VectorUnit, mode: u8, immediate: u32) -> Vec<i32> {
    let rhs = immediate.cast_signed();
    INTEGER_INPUT
        .iter()
        .map(|x| {
            let x = *x;
            match (unit, mode) {
                (VectorUnit::LogicAnd, _) => (x.cast_unsigned() & immediate).cast_signed(),
                (VectorUnit::LogicOr, _) => (x.cast_unsigned() | immediate).cast_signed(),
                (VectorUnit::LogicXor, _) => (x.cast_unsigned() ^ immediate).cast_signed(),
                (VectorUnit::LogicLeftShift, _) | (VectorUnit::FxpLeftShift, 2) => {
                    x.wrapping_shl(shift_count(immediate))
                }
                (VectorUnit::LogicRightShift, 1) | (VectorUnit::FxpRightShift, 3) => {
                    (x.cast_unsigned() >> shift_count(immediate)).cast_signed()
                }
                (VectorUnit::LogicRightShift, _) | (VectorUnit::FxpRightShift, 2) => {
                    x >> shift_count(immediate)
                }
                (VectorUnit::FxpRightShift, _) => {
                    fxp_right_shift_rounded(x, shift_count(immediate))
                }
                (VectorUnit::FxpLeftShift, _) => i32::try_from(
                    (i64::from(x) << shift_count(immediate))
                        .clamp(i64::from(i32::MIN), i64::from(i32::MAX)),
                )
                .expect("clamped product fits"),
                (VectorUnit::FxpAdd, 1) | (VectorUnit::ClipAdd, 1) => x.wrapping_add(rhs),
                (VectorUnit::FxpAdd, 2) | (VectorUnit::ClipAdd, _) => x.saturating_add(rhs),
                (VectorUnit::FxpAdd, 3) => x.wrapping_sub(rhs),
                (VectorUnit::FxpAdd, _) => x.saturating_sub(rhs),
                (VectorUnit::FxpMultiply, 1) => fxp_q31_product(x, rhs),
                (VectorUnit::FxpMultiply, _) => x.wrapping_mul(rhs),
                (VectorUnit::ClipMaximum, 2) => magnitude_maximum_i32(x, rhs),
                (VectorUnit::ClipMaximum, _) => x.max(rhs),
                (VectorUnit::ClipMinimum, 2) => magnitude_minimum_i32(x, rhs),
                (VectorUnit::ClipMinimum, _) => x.min(rhs),
                _ => x,
            }
        })
        .collect()
}

/// Destination words one unit's cluster commits, followed by the zero fill
/// the uncommitted words carry. The floating-point cluster runs a four-lane
/// data path, so its low four source lanes reach the low sixteen destination
/// bytes and the four remaining destination words read zero. The clipping
/// cluster commits all eight f32 lanes.
fn float_lanes(unit: VectorUnit, values: Vec<f32>) -> Vec<f32> {
    let committed = unit.committed_lanes();
    values
        .into_iter()
        .enumerate()
        .map(|(lane, value)| if lane < committed { value } else { 0.0 })
        .collect()
}

/// Lane model for one floating-point unit and operation mode, over the lane
/// width the unit's cluster commits.
fn float_model(unit: VectorUnit, mode: u8, immediate: f32, bias: f32) -> Vec<f32> {
    float_lanes(unit, float_values(unit, mode, immediate, bias))
}

/// Arithmetic one floating-point unit and operation mode applies to every
/// input lane, before the cluster lane width reaches the destination.
fn float_values(unit: VectorUnit, mode: u8, immediate: f32, bias: f32) -> Vec<f32> {
    FLOAT_INPUT
        .iter()
        .map(|x| {
            let x = *x;
            match (unit, mode) {
                (VectorUnit::FloatAdd, 1) | (VectorUnit::ClipAdd, _) => x + immediate,
                (VectorUnit::FloatAdd, 2) => x - immediate,
                (VectorUnit::FloatAdd, 3) => x * immediate,
                (VectorUnit::FloatAdd, _) => x.mul_add(immediate, bias),
                (VectorUnit::FloatDivide, 1) => x / immediate,
                (VectorUnit::FloatDivide, 2) => x.sqrt(),
                (VectorUnit::FloatDivide, 5) => x.tanh(),
                (VectorUnit::FloatDivide, 6) => 1.0 / (1.0 + (-x).exp()),
                (VectorUnit::FloatDivide, 7) => error_function(x),
                (VectorUnit::FloatDivide, 8) => x.ln(),
                (VectorUnit::FloatDivide, 9) => {
                    if within_sine_domain(x) {
                        x.sin()
                    } else {
                        f32::NAN
                    }
                }
                (VectorUnit::FloatDivide, _) => {
                    if within_sine_domain(x) {
                        x.cos()
                    } else {
                        f32::NAN
                    }
                }
                (VectorUnit::FloatExp, 1) => x.exp(),
                (VectorUnit::FloatExp, _) => (-x).exp(),
                (VectorUnit::FloatMultiply, _) | (VectorUnit::FloatMultiplySecond, _) => {
                    x * immediate
                }
                (VectorUnit::ClipMaximum, 4) => magnitude_maximum_f32(x, immediate),
                (VectorUnit::ClipMaximum, _) => x.max(immediate),
                (VectorUnit::ClipMinimum, 4) => magnitude_minimum_f32(x, immediate),
                (VectorUnit::ClipMinimum, _) => x.min(immediate),
                _ => x,
            }
        })
        .collect()
}

/// Kind of immediate sweep one unit and mode accepts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sweep {
    /// Four signed immediates, including both signed boundaries.
    IntegerOperand,
    /// Four signed immediates whose magnitudes stay inside i32.
    IntegerMagnitude,
    /// Every five-bit shift count.
    ShiftCount,
    /// Three float immediates.
    FloatOperand,
    /// One case with an unread immediate.
    FloatUnary,
    /// Two multiplier and bias pairs.
    FloatFused,
}

/// The forty-four unit and operation-mode pairs the pinned encoder table and
/// the pinned native clip receipts name.
fn unit_modes() -> Vec<(VectorUnit, u8, &'static str, Sweep)> {
    use Sweep::*;
    use VectorUnit::*;
    vec![
        (LogicAnd, 1, "bit-and", IntegerOperand),
        (LogicOr, 1, "bit-or", IntegerOperand),
        (LogicXor, 1, "bit-xor", IntegerOperand),
        (LogicLeftShift, 1, "logic-left-shift", ShiftCount),
        (LogicRightShift, 1, "logic-right-shift", ShiftCount),
        (LogicRightShift, 2, "logic-arithmetic-right-shift", ShiftCount),
        (FxpAdd, 1, "fxp-add", IntegerOperand),
        (FxpAdd, 2, "fxp-add-saturating", IntegerOperand),
        (FxpAdd, 3, "fxp-subtract", IntegerOperand),
        (FxpAdd, 4, "fxp-subtract-saturating", IntegerOperand),
        (FxpLeftShift, 1, "fxp-left-shift-saturating", ShiftCount),
        (FxpLeftShift, 2, "fxp-left-shift", ShiftCount),
        (FxpMultiply, 1, "fxp-multiply-fixedpoint", IntegerOperand),
        (FxpMultiply, 2, "fxp-multiply-integer", IntegerOperand),
        (FxpRightShift, 1, "fxp-right-shift-rounded", ShiftCount),
        (FxpRightShift, 2, "fxp-right-shift-arithmetic", ShiftCount),
        (FxpRightShift, 3, "fxp-right-shift-logical", ShiftCount),
        (ClipAdd, 1, "clip-add", IntegerOperand),
        (ClipAdd, 2, "clip-add-saturating", IntegerOperand),
        (ClipMaximum, 1, "clip-maximum", IntegerOperand),
        (ClipMaximum, 2, "clip-magnitude-maximum", IntegerMagnitude),
        (ClipMinimum, 1, "clip-minimum", IntegerOperand),
        (ClipMinimum, 2, "clip-magnitude-minimum", IntegerMagnitude),
        (FloatAdd, 1, "float-add", FloatOperand),
        (FloatAdd, 2, "float-subtract", FloatOperand),
        (FloatAdd, 3, "float-multiply-on-fma", FloatOperand),
        (FloatAdd, 4, "float-fused-multiply-add", FloatFused),
        (FloatDivide, 1, "float-divide", FloatOperand),
        (FloatDivide, 2, "float-sqrt", FloatUnary),
        (FloatDivide, 5, "float-tanh", FloatUnary),
        (FloatDivide, 6, "float-sigmoid", FloatUnary),
        (FloatDivide, 7, "float-erf", FloatUnary),
        (FloatDivide, 8, "float-log", FloatUnary),
        (FloatDivide, 9, "float-sin", FloatUnary),
        (FloatDivide, 10, "float-cos", FloatUnary),
        (FloatExp, 1, "float-exp", FloatUnary),
        (FloatExp, 2, "float-negative-exp", FloatUnary),
        (FloatMultiply, 1, "float-multiply", FloatOperand),
        (FloatMultiplySecond, 1, "float-multiply-second", FloatOperand),
        (ClipAdd, 3, "float-clip-add", FloatOperand),
        (ClipMaximum, 3, "float-clip-maximum", FloatOperand),
        (ClipMaximum, 4, "float-clip-magnitude-maximum", FloatOperand),
        (ClipMinimum, 3, "float-clip-minimum", FloatOperand),
        (ClipMinimum, 4, "float-clip-magnitude-minimum", FloatOperand),
    ]
}

/// Exact lanes for the algebraic floating-point modes, and a bounded relative
/// distance for the transcendental and reciprocal modes.
fn float_tolerance(unit: VectorUnit, mode: u8) -> f32 {
    match (unit, mode) {
        (VectorUnit::FloatDivide, _) | (VectorUnit::FloatExp, _) => {
            RELATIVE_TOLERANCE
        }
        _ => 0.0,
    }
}

/// Every named unit and mode, swept over its immediate domain.
fn arithmetic_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (unit, mode, name, sweep) in unit_modes() {
        match sweep {
            Sweep::IntegerOperand | Sweep::IntegerMagnitude => {
                let operands: [i32; 4] = if sweep == Sweep::IntegerMagnitude {
                    [2, -3, 1, i32::MAX]
                } else {
                    [2, -3, i32::MIN, i32::MAX]
                };
                for operand in operands {
                    let immediate = operand.cast_unsigned();
                    cases.push(Case {
                        group: "arithmetic",
                        name: format!("{name}/{operand}"),
                        program: UnitProgram::immediate(unit, mode, immediate),
                        model: Model::Integer(integer_model(unit, mode, immediate)),
                        rule: RULE_INTEGER_LANES,
                        detail: serde_json::json!({
                            "immediate": operand,
                            "lanes": unit.committed_lanes(),
                        }),
                    });
                }
            }
            Sweep::ShiftCount => {
                for count in 0..32_u32 {
                    cases.push(Case {
                        group: "arithmetic",
                        name: format!("{name}/{count}"),
                        program: UnitProgram::immediate(unit, mode, count),
                        model: Model::Integer(integer_model(unit, mode, count)),
                        rule: RULE_INTEGER_LANES,
                        detail: serde_json::json!({
                            "immediate": count,
                            "lanes": unit.committed_lanes(),
                        }),
                    });
                }
            }
            Sweep::FloatOperand => {
                for operand in [2.0_f32, -0.5, 16.0] {
                    cases.push(Case {
                        group: "arithmetic",
                        name: format!("{name}/{operand}"),
                        program: UnitProgram::immediate(unit, mode, bits(operand)),
                        model: Model::Float {
                            values: float_model(unit, mode, operand, 0.0),
                            tolerance: float_tolerance(unit, mode),
                        },
                        rule: RULE_CLUSTER_LANE_WIDTH,
                        detail: serde_json::json!({
                            "immediate": f64::from(operand),
                            "lanes": unit.committed_lanes(),
                        }),
                    });
                }
            }
            Sweep::FloatUnary => {
                cases.push(Case {
                    group: "arithmetic",
                    name: name.to_owned(),
                    program: UnitProgram::immediate(unit, mode, 0),
                    model: Model::Float {
                        values: float_model(unit, mode, 0.0, 0.0),
                        tolerance: float_tolerance(unit, mode),
                    },
                    rule: RULE_CLUSTER_LANE_WIDTH,
                    detail: serde_json::json!({
                        "immediate": 0.0,
                        "lanes": unit.committed_lanes(),
                    }),
                });
            }
            Sweep::FloatFused => {
                for (multiplier, bias) in [(2.0_f32, 1.0_f32), (-0.5, 16.0)] {
                    let mut program =
                        UnitProgram::immediate(unit, mode, bits(multiplier));
                    program.bias = Some(bits(bias));
                    cases.push(Case {
                        group: "arithmetic",
                        name: format!("{name}/{multiplier}/{bias}"),
                        program,
                        model: Model::Float {
                            values: float_model(unit, mode, multiplier, bias),
                            tolerance: 0.0,
                        },
                        rule: RULE_CLUSTER_LANE_WIDTH,
                        detail: serde_json::json!({
                            "immediate": f64::from(multiplier),
                            "bias": f64::from(bias),
                            "lanes": unit.committed_lanes(),
                        }),
                    });
                }
            }
        }
    }
    cases
}

/// Every encodable operation nibble on every unit: seventeen units by sixteen
/// four-bit values. A named pair carries its exact lane model, and a nibble
/// the pinned tables leave unnamed carries the uniform commit model.
fn operation_nibble_universe() -> Vec<Case> {
    let named = unit_modes();
    let mut cases = Vec::new();
    for unit in VectorUnit::ALL {
        for mode in 0..16_u8 {
            let entry = named
                .iter()
                .find(|(other, code, _, _)| *other == unit && *code == mode);
            let (immediate, model, name, floating, rule) = match entry {
                Some((_, _, name, sweep)) => match sweep {
                    Sweep::FloatUnary => (
                        0_u32,
                        Model::Float {
                            values: float_model(unit, mode, 0.0, 0.0),
                            tolerance: float_tolerance(unit, mode),
                        },
                        *name,
                        true,
                        RULE_CLUSTER_LANE_WIDTH,
                    ),
                    Sweep::FloatOperand | Sweep::FloatFused => (
                        bits(2.0),
                        Model::Float {
                            values: float_model(unit, mode, 2.0, 0.0),
                            tolerance: float_tolerance(unit, mode),
                        },
                        *name,
                        true,
                        RULE_CLUSTER_LANE_WIDTH,
                    ),
                    _ => {
                        let immediate = UNIVERSE_IMMEDIATE.cast_unsigned();
                        (
                            immediate,
                            Model::Integer(integer_model(unit, mode, immediate)),
                            *name,
                            false,
                            RULE_INTEGER_LANES,
                        )
                    }
                },
                None => (
                    UNIVERSE_IMMEDIATE.cast_unsigned(),
                    Model::UniformCommit,
                    "unnamed",
                    false,
                    RULE_UNIFORM_COMMIT,
                ),
            };
            cases.push(Case {
                group: "op-mode-universe",
                name: format!("{unit:?}/{mode}"),
                program: UnitProgram::immediate(unit, mode, immediate),
                model,
                rule,
                detail: serde_json::json!({
                    "encoder": name,
                    "named": entry.is_some(),
                    "floating": floating,
                    "lanes": unit.committed_lanes(),
                }),
            });
        }
    }
    cases
}

/// The eleven fixed-point modes, published through their named encoders.
fn fixed_point_mode_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let mut push = |name: &str, unit: VectorUnit, word: [u8; 8], immediate: u32| {
        let mode = word[0] & 0xf;
        let mut program = UnitProgram::immediate(unit, mode, immediate);
        program.word = OperationWord {
            op_mode: mode,
            arg_mode: (word[0] >> 4) & 0xf,
            predicates: program.word.predicates,
        };
        cases.push(Case {
            group: "fixed-point-mode",
            name: name.to_owned(),
            model: Model::Integer(integer_model(unit, mode, immediate)),
            rule: RULE_FIXED_POINT_ENCODER,
            detail: serde_json::json!({
                "encoder": name,
                "mode_word": u64::from_le_bytes(word),
                "immediate": immediate.cast_signed(),
                "lanes": unit.committed_lanes(),
            }),
            program,
        });
    };
    let seed = || {
        OperationWord::immediate(0)
            .encode()
            .expect("seed operation word")
    };
    for (name, mode) in [
        ("FxpAddMode::Add", FxpAddMode::Add),
        ("FxpAddMode::SaturatingAdd", FxpAddMode::SaturatingAdd),
        ("FxpAddMode::Subtract", FxpAddMode::Subtract),
        ("FxpAddMode::SaturatingSubtract", FxpAddMode::SaturatingSubtract),
    ] {
        let mut word = seed();
        mode.apply(&mut word);
        push(name, VectorUnit::FxpAdd, word, 2);
    }
    for (name, mode) in [
        ("FxpMulMode::FixedPoint", FxpMulMode::FixedPoint),
        ("FxpMulMode::Integer", FxpMulMode::Integer),
    ] {
        let mut word = seed();
        mode.apply(&mut word);
        push(name, VectorUnit::FxpMultiply, word, 2);
    }
    for (name, mode) in [
        ("FxpLeftShiftMode::Saturating", FxpLeftShiftMode::Saturating),
        ("FxpLeftShiftMode::Wrapping", FxpLeftShiftMode::Wrapping),
    ] {
        let mut word = seed();
        mode.apply(&mut word);
        push(name, VectorUnit::FxpLeftShift, word, 3);
    }
    for (name, mode) in [
        ("FxpRightShiftMode::ArithmeticRounded", FxpRightShiftMode::ArithmeticRounded),
        ("FxpRightShiftMode::Arithmetic", FxpRightShiftMode::Arithmetic),
        ("FxpRightShiftMode::Logical", FxpRightShiftMode::Logical),
    ] {
        let mut word = seed();
        mode.apply(&mut word);
        push(name, VectorUnit::FxpRightShift, word, 3);
    }
    cases
}

/// Lanes the fixed-point add unit writes under one operand selection, reading
/// the register stream and the predicate sweep's immediate.
fn predicate_lanes(selection: OperandSelection) -> Vec<i32> {
    INTEGER_INPUT
        .iter()
        .map(|x| {
            let (left, right) = selection.operands(*x, PREDICATE_IMMEDIATE);
            left.wrapping_add(right)
        })
        .collect()
}

/// Operand pair every port sweep publishes.
///
/// [`OperandSelection::LeftRight`] pairs the mainstream register stream with
/// the `RhsOrRegisterFile` port, so the unit's immediate slot stages that
/// port and every field triple names the source that port reads. The pair
/// keeps the lane model of the four gating ports together, and
/// [`OperandSelection::stages_the_rhs_port`] states the property the sweep
/// depends on.
const PORT_SELECTION: OperandSelection = OperandSelection::LeftRight;

/// Every predicate field triple on every operand port of the add unit.
///
/// The four ports carrying one source apply their condition to the operand
/// that source delivers. The `rhs_or_rf` port carries two sources, so its
/// condition selects between them: a condition that fails reads the staged
/// immediate slot and a condition that holds reads the vector register file
/// the unit task leaves unpublished, which the firmware answers with a
/// launch rejection.
fn predicate_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let retained: Vec<i32> = INTEGER_INPUT.to_vec();
    for target in PredicateTarget::ALL {
        let selection = PORT_SELECTION;
        let applied = predicate_lanes(selection);
        for comparison in Comparison::ALL {
            for execution_id in 0..16_u8 {
                for execution_id_mask in 0..16_u8 {
                    let predicate = Predicate {
                        comparison: comparison.code(),
                        execution_id,
                        execution_id_mask,
                    };
                    let mut program =
                        UnitProgram::immediate(VectorUnit::FxpAdd, 1, 2);
                    program.word = OperationWord {
                        op_mode: program.word.op_mode,
                        arg_mode: selection.argument_mode(),
                        predicates: program.word.predicates,
                    };
                    program.word = program.word.with(target, predicate);
                    let holds = comparison.holds(EXECUTION_ID, execution_id);
                    let source = program
                        .rhs_source(EXECUTION_ID)
                        .expect("the rhs port names its source");
                    let retires = program
                        .retires(EXECUTION_ID)
                        .expect("the program names its launch outcome");
                    // The selected pair reads its left operand through reg0,
                    // so that port gates the result and the three remaining
                    // gating ports keep it.
                    let gates = matches!(target, PredicateTarget::Register0);
                    let lanes = if gates && !holds {
                        retained.clone()
                    } else {
                        applied.clone()
                    };
                    let (model, rule) = if retires {
                        let rule = if target.selects_the_port_source() {
                            RULE_RHS_PORT_SOURCE
                        } else {
                            RULE_PREDICATE_COMPARISON
                        };
                        (Model::Integer(lanes), rule)
                    } else {
                        (
                            Model::Rejected {
                                gate: "vector register file",
                            },
                            RULE_UNPUBLISHED_REGISTER_FILE,
                        )
                    };
                    cases.push(Case {
                        group: "predicate",
                        name: format!(
                            "{}/{}/{execution_id}/{execution_id_mask}",
                            target.name(),
                            comparison.code()
                        ),
                        program,
                        model,
                        rule,
                        detail: serde_json::json!({
                            "target": target.name(),
                            "rhs_source": RhsSource::ScalarRegisterSram.name(),
                            "port_source": source.name(),
                            "port_source_published": source
                                .published_by_a_unit_task(),
                            "selects_the_port_source": target
                                .selects_the_port_source(),
                            "stages_the_rhs_port": selection
                                .stages_the_rhs_port(),
                            "comparison": comparison.code(),
                            "execution_id": execution_id,
                            "execution_id_mask": execution_id_mask,
                            "predicate_holds": holds,
                            "gates_the_operand": gates,
                            "running_execution_id": EXECUTION_ID,
                            "operand_selection": selection.name(),
                            "lanes": VectorUnit::FxpAdd.committed_lanes(),
                        }),
                    });
                }
            }
        }
    }
    cases
}

/// Operation the argument-mode sweep runs each nibble under.
#[derive(Clone, Copy)]
struct ArgumentProbe {
    /// Name the JSON line carries.
    name: &'static str,
    /// Unit the nibble runs on.
    unit: VectorUnit,
    /// Operation mode the unit runs.
    mode: u8,
    /// Immediate the unit reads as `operand0`.
    operand: i32,
}

/// Lanes one argument probe writes under one operand selection. A
/// subtraction separates `01` from `10`, a multiplication separates `00`
/// from `11`, and both reach zero lanes under
/// [`OperandSelection::Zero`].
fn argument_lanes(
    probe: ArgumentProbe,
    selection: OperandSelection,
) -> Vec<i32> {
    INTEGER_INPUT
        .iter()
        .map(|x| {
            let (left, right) = selection.operands(*x, probe.operand);
            match probe.unit {
                VectorUnit::FxpMultiply => left.wrapping_mul(right),
                _ => left.wrapping_sub(right),
            }
        })
        .collect()
}

/// Lane outcomes one argument probe separates, each labelled by the operand
/// selections that outcome holds together. A subtraction reaches zero lanes
/// under `00`, `11` and the zero pair alike, and a multiplication separates
/// the zero pair from `00` and from `11`, so the two classes resolve every
/// nibble to one selection.
fn argument_outcomes(probe: ArgumentProbe) -> Vec<(&'static str, Vec<i32>)> {
    let lanes = |selection| argument_lanes(probe, selection);
    match probe.unit {
        VectorUnit::FxpMultiply => vec![
            ("00", lanes(OperandSelection::LeftLeft)),
            ("01|10", lanes(OperandSelection::LeftRight)),
            ("11", lanes(OperandSelection::RightRight)),
            ("zero", lanes(OperandSelection::Zero)),
        ],
        _ => vec![
            ("01", lanes(OperandSelection::LeftRight)),
            ("10", lanes(OperandSelection::RightLeft)),
            ("00|11|zero", lanes(OperandSelection::LeftLeft)),
        ],
    }
}

/// Every argument-mode nibble under both separating operations.
fn argument_mode_cases() -> Vec<Case> {
    let probes = [
        ArgumentProbe {
            name: "fxp-subtract",
            unit: VectorUnit::FxpAdd,
            mode: 3,
            operand: 2,
        },
        ArgumentProbe {
            name: "fxp-multiply-integer",
            unit: VectorUnit::FxpMultiply,
            mode: 2,
            operand: 2,
        },
    ];
    let mut cases = Vec::new();
    for probe in probes {
        for arg_mode in 0..16_u8 {
            let mut program = UnitProgram::immediate(
                probe.unit,
                probe.mode,
                probe.operand.cast_unsigned(),
            );
            program.word = OperationWord {
                op_mode: probe.mode,
                arg_mode,
                predicates: program.word.predicates,
            };
            // The recovered nibble table names one selection for every
            // nibble, so each case carries one exact lane vector beside the
            // classes this operation separates.
            let selection = OperandSelection::from_argument_mode(arg_mode);
            let model = Model::Selection {
                expected: selection,
                lanes: argument_lanes(probe, selection),
                outcomes: argument_outcomes(probe),
            };
            cases.push(Case {
                group: "argument-mode",
                name: format!("{}/{arg_mode}", probe.name),
                program,
                model,
                rule: RULE_ARGUMENT_NIBBLE,
                detail: serde_json::json!({
                    "arg_mode": arg_mode,
                    "operand": probe.operand,
                    "operation": probe.name,
                    "operand_selection": selection.name(),
                    "lanes": probe.unit.committed_lanes(),
                }),
            });
        }
    }
    cases
}

/// Operand selections one reported class covers, read from the class name.
fn class_members(class: &str) -> Vec<OperandSelection> {
    class
        .split('|')
        .filter_map(|code| {
            OperandSelection::ALL
                .into_iter()
                .find(|selection| selection.name() == code)
        })
        .collect()
}

/// Operand selection the two argument probes agree on for one nibble. Each
/// probe reports the class its own lane vector reaches, and the join keeps
/// the one selection both classes carry.
fn joined_selection(subtract: &str, multiply: &str) -> Option<&'static str> {
    let shared = class_members(multiply);
    let mut agreed = class_members(subtract)
        .into_iter()
        .filter(|selection| shared.contains(selection));
    let first = agreed.next()?;
    agreed.next().is_none().then(|| first.name())
}

/// Every reduce-mode field, including both indexer proceed rules and all 256
/// accumulator indexer bases.
fn indexer_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let lanes = integer_model(VectorUnit::FxpAdd, 1, 2);
    let mut limits = vec![0_u64, 65535];
    for bit in 0..16_u32 {
        limits.push(1_u64 << bit);
    }
    let mut sweeps: Vec<(&'static str, Vec<u64>)> = vec![
        ("data_path", (0..2).collect()),
        ("num_rows", (0..4).collect()),
        ("depth", (0..4).collect()),
        ("accumulation_mode", (0..8).collect()),
        ("acc_indexer_proceed", (0..2).collect()),
        ("fxp_shift_rounding_mode", (0..4).collect()),
        ("row0_op_mode", (0..8).collect()),
        ("row1_op_mode", (0..8).collect()),
        ("accumulation_limit", limits),
        ("acc_indexer_base", (0..256).collect()),
    ];
    sweeps.sort_by_key(|(field, _)| *field);
    for (field, values) in sweeps {
        for value in values {
            let mut record = ReduceLayerMode::default();
            match field {
                "data_path" => record.data_path = value,
                "num_rows" => record.num_rows = value,
                "depth" => record.depth = value,
                "accumulation_mode" => record.accumulation_mode = value,
                "acc_indexer_proceed" => record.acc_indexer_proceed = value,
                "fxp_shift_rounding_mode" => record.fxp_shift_rounding_mode = value,
                "row0_op_mode" => record.row0_op_mode = value,
                "row1_op_mode" => record.row1_op_mode = value,
                "accumulation_limit" => record.accumulation_limit = value,
                _ => record.acc_indexer_base = value,
            }
            let reduce = record.encode().expect("reduce mode word");
            let mut program = UnitProgram::immediate(VectorUnit::FxpAdd, 1, 2);
            program.reduce = Some(reduce);
            cases.push(Case {
                group: "indexer",
                name: format!("{field}/{value}"),
                program,
                model: Model::Integer(lanes.clone()),
                rule: RULE_UNSELECTED_REDUCE_CHANNEL,
                detail: serde_json::json!({
                    "field": field,
                    "value": value,
                    "lanes": VectorUnit::FxpAdd.committed_lanes(),
                    "reduce_word": u64::from_le_bytes(reduce),
                    "data_path": record.data_path,
                    "num_rows": record.num_rows,
                    "depth": record.depth,
                    "accumulation_mode": record.accumulation_mode,
                    "acc_indexer_proceed": record.acc_indexer_proceed,
                    "fxp_shift_rounding_mode": record.fxp_shift_rounding_mode,
                    "row0_op_mode": record.row0_op_mode,
                    "row1_op_mode": record.row1_op_mode,
                    "accumulation_limit": record.accumulation_limit,
                    "acc_indexer_base": record.acc_indexer_base,
                }),
            });
        }
    }
    cases
}

/// Independent check that the indexer encoder reaches the same reduce word.
fn indexer_encoder_agrees() -> bool {
    for proceed in IndexerProceed::ALL {
        for base in 0..=u8::MAX {
            let record = ReduceLayerMode {
                acc_indexer_proceed: u64::from(proceed.code()),
                acc_indexer_base: u64::from(base),
                ..ReduceLayerMode::default()
            };
            let mut patched = [0_u8; 8];
            AccumulatorIndexer { proceed, base }.apply(&mut patched);
            if record.encode().expect("reduce mode word") != patched {
                return false;
            }
        }
    }
    true
}

/// Encoded words one case publishes: its mode word, its cluster route word and
/// the complete task image.
struct Encoded {
    /// Packed `VectorUnitOpMode` word.
    mode_word: u64,
    /// Cluster route word selecting this unit alone.
    route_word: u64,
    /// Complete task image the session launches.
    code: Vec<u8>,
}

/// Encode one case, keeping an encoder rejection inside the case.
fn encode(case: &Case) -> Result<Encoded, Box<dyn Error>> {
    let mode_word = u64::from_le_bytes(case.program.word.encode()?);
    let route_word = case.program.unit.solo_route()?;
    let code = unit_task(SOURCE, DESTINATION, case.program)?.to_vec();
    Ok(Encoded {
        mode_word,
        route_word,
        code,
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: rngd-vector-units-probe CHIP BOOT FIRMWARE".into());
    }
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    if !indexer_encoder_agrees() {
        return Err("the indexer encoder disagrees with the packed record".into());
    }
    let mut session = open(chip, &boot, &firmware)?;
    let integer_upload: Vec<u8> =
        INTEGER_INPUT.iter().flat_map(|v| v.to_le_bytes()).collect();
    let float_upload: Vec<u8> =
        FLOAT_INPUT.iter().flat_map(|v| v.to_le_bytes()).collect();
    let poison: Vec<u8> = (0..8).flat_map(|_| POISON.to_le_bytes()).collect();
    let mut cases = arithmetic_cases();
    cases.extend(operation_nibble_universe());
    cases.extend(fixed_point_mode_cases());
    cases.extend(predicate_cases());
    cases.extend(argument_mode_cases());
    cases.extend(indexer_cases());
    let mut failures = 0_u32;
    let mut selections: BTreeMap<(String, u8), String> = BTreeMap::new();
    for case in &cases {
        let floating = match &case.model {
            Model::Float { .. } => true,
            _ => case.detail["floating"].as_bool() == Some(true),
        };
        let upload: &[u8] = if floating { &float_upload } else { &integer_upload };
        let encoded = match encode(case) {
            Ok(encoded) => encoded,
            Err(error) => {
                failures += 1;
                println!(
                    "{}",
                    serde_json::json!({
                        "group": case.group,
                        "case": case.name,
                        "unit": format!("{:?}", case.program.unit),
                        "rule": case.rule,
                        "error": error.to_string(),
                        "matches_model": false,
                    })
                );
                continue;
            }
        };
        let mut row = serde_json::json!({
            "group": case.group,
            "case": case.name,
            "rule": case.rule,
            "unit": format!("{:?}", case.program.unit),
            "cluster": format!("{:?}", case.program.unit.cluster()),
            "committed_lanes": case.program.unit.committed_lanes(),
            "op_mode": case.program.word.op_mode,
            "arg_mode": case.program.word.arg_mode,
            "mode_word": encoded.mode_word,
            "route_word": encoded.route_word,
            "word_offset": case.program.unit.word_offset(),
            "immediate": case.program.immediate,
            "poison": POISON,
            "floating": floating,
        });
        if let Some(object) = case.detail.as_object() {
            for (key, value) in object {
                row[key] = value.clone();
            }
        }
        row["expected_outcome"] = serde_json::json!(match &case.model {
            Model::Rejected { .. } => "launch-rejected",
            _ => "committed-lanes",
        });
        row["expected_error"] = serde_json::json!(match &case.model {
            Model::Rejected { .. } => Some(REFUSED),
            _ => None,
        });
        match &case.model {
            Model::Float { values, tolerance } => {
                row["expected"] = float_json(values);
                row["tolerance"] = serde_json::json!(f64::from(*tolerance));
            }
            Model::Integer(values) => {
                row["expected"] = serde_json::json!(values);
            }
            Model::Rejected { gate } => {
                row["expected"] = serde_json::Value::Null;
                row["gate"] = serde_json::json!(gate);
            }
            Model::Selection { expected, lanes, outcomes } => {
                row["expected"] = serde_json::json!(vec![serde_json::json!({
                    "selection": expected.name(),
                    "lanes": lanes,
                })]);
                row["outcomes"] = serde_json::json!(outcomes
                    .iter()
                    .map(|(code, lanes)| serde_json::json!({
                        "selection": code,
                        "lanes": lanes,
                    }))
                    .collect::<Vec<_>>());
            }
            Model::UniformCommit => {
                row["expected"] = serde_json::json!(format!(
                    "{} written lanes or the untouched poison fill, \
                     and zero in every uncommitted word",
                    case.program.unit.committed_lanes()
                ));
            }
        }
        let mut output = [0_u8; 32];
        let launched = unsafe {
            session.execute_task(
                &encoded.code,
                &[(SOURCE, upload), (DESTINATION, &poison)],
                DESTINATION,
                &mut output,
            )
        };
        match launched {
            Ok(()) => {
                let matched = match &case.model {
                    Model::Integer(values) => {
                        let observed = lanes_i32(&output);
                        row["observed"] = serde_json::json!(observed);
                        &observed == values
                    }
                    Model::Float { values, tolerance } => {
                        let observed = lanes_f32(&output);
                        row["observed"] = float_json(&observed);
                        // The committed lanes carry the arithmetic inside
                        // the relative distance, and every uncommitted word
                        // reads the zero bit pattern exactly.
                        let committed = case.program.unit.committed_lanes();
                        let raw = lanes_u32(&output);
                        let (_, filled) = raw.split_at(committed);
                        let zeroed = filled.iter().all(|word| *word == 0);
                        row["uncommitted_words_read_zero"] =
                            serde_json::json!(zeroed);
                        zeroed
                            && observed.len() == values.len()
                            && observed
                                .iter()
                                .zip(values)
                                .take(committed)
                                .all(|(o, e)| close_enough(*e, *o, *tolerance))
                    }
                    Model::Selection { lanes, outcomes, .. } => {
                        let observed = lanes_i32(&output);
                        row["observed"] = serde_json::json!(observed);
                        // The class names the selections this operation
                        // holds together, and the nibble join resolves the
                        // two classes to one selection.
                        let hit = outcomes
                            .iter()
                            .find(|(_, lanes)| lanes == &observed);
                        let selection =
                            hit.map_or("none", |(code, _)| *code);
                        row["selection"] = serde_json::json!(selection);
                        if let Some(operation) = case.detail["operation"].as_str()
                        {
                            selections.insert(
                                (
                                    operation.to_owned(),
                                    case.program.word.arg_mode,
                                ),
                                selection.to_owned(),
                            );
                        }
                        &observed == lanes
                    }
                    Model::UniformCommit => {
                        let observed = lanes_u32(&output);
                        row["observed"] = serde_json::json!(observed);
                        let committed = case.program.unit.committed_lanes();
                        let (lanes, filled) = observed.split_at(committed);
                        let written =
                            lanes.iter().all(|lane| *lane != POISON);
                        let retained =
                            lanes.iter().all(|lane| *lane == POISON);
                        let zeroed = filled.iter().all(|word| *word == 0);
                        row["written"] = serde_json::json!(written);
                        row["uncommitted_words_read_zero"] =
                            serde_json::json!(zeroed);
                        zeroed && (written || retained)
                    }
                    // A program naming state the task image leaves
                    // unpublished meets the firmware rejection, so a launch
                    // that retires misses this model.
                    Model::Rejected { .. } => {
                        let observed = lanes_u32(&output);
                        row["observed"] = serde_json::json!(observed);
                        false
                    }
                };
                row["matches_model"] = serde_json::json!(matched);
                failures += u32::from(!matched);
            }
            Err(error) => {
                let reported = error.to_string();
                // The model names the rejection text, so the case matches on
                // that text alone.
                let matched = matches!(case.model, Model::Rejected { .. })
                    && reported == REFUSED;
                row["error"] = serde_json::json!(reported);
                row["matches_model"] = serde_json::json!(matched);
                failures += u32::from(!matched);
            }
        }
        let clean = row.get("error").is_none();
        println!("{row}");
        if !clean {
            // A task the controller holds occupies the queue, so the chip
            // reboots before the next case publishes.
            drop(session);
            session = open(chip, &boot, &firmware)?;
        }
    }
    // The two separating operations resolve each nibble to the selection the
    // recovered table names: bits 0 and 1 carry the operand pair, bit 2
    // drives both operand ports to zero, and bit 3 leaves the selection
    // alone.
    for arg_mode in 0..16_u8 {
        let subtract = selections
            .get(&("fxp-subtract".to_owned(), arg_mode))
            .cloned()
            .unwrap_or_else(|| "none".to_owned());
        let multiply = selections
            .get(&("fxp-multiply-integer".to_owned(), arg_mode))
            .cloned()
            .unwrap_or_else(|| "none".to_owned());
        let joined = joined_selection(&subtract, &multiply);
        let expected = OperandSelection::from_argument_mode(arg_mode).name();
        let matched = joined == Some(expected);
        failures += u32::from(!matched);
        println!(
            "{}",
            serde_json::json!({
                "group": "argument-mode-join",
                "case": format!("argument-mode-join/{arg_mode}"),
                "arg_mode": arg_mode,
                "rule": RULE_ARGUMENT_NIBBLE,
                "subtract_selection": subtract,
                "multiply_selection": multiply,
                "expected": expected,
                "observed": joined,
                "selection": joined.unwrap_or("none"),
                "matches_model": matched,
            })
        );
    }
    if failures > 0 {
        return Err(format!("{failures} vector unit cases miss their model").into());
    }
    Ok(())
}
