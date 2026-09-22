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
//! computes for itself.
use polytime_machine_npu::arch::furiosa::rngd::{
    arithmetic::{unit_task, UnitProgram},
    operand::ReduceLayerMode,
    runtime::Session,
    vector::{
        AccumulatorIndexer, Comparison, FxpAddMode, FxpLeftShiftMode,
        FxpMulMode, FxpRightShiftMode, IndexerProceed, OperationWord,
        Predicate, PredicateTarget, VectorUnit,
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
    /// Eight f32 lanes within a relative tolerance.
    Float { values: Vec<f32>, tolerance: f32 },
    /// One of the named lane outcomes, each identified by its code. A single
    /// candidate states an exact expectation and names the selection it
    /// establishes.
    Candidates(Vec<(&'static str, Vec<i32>)>),
    /// Uniform commit behavior for an operation nibble the pinned tables
    /// leave unnamed: the destination holds eight written lanes or the
    /// untouched poison fill.
    UniformCommit,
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
                    let count = shift_count(immediate);
                    let mask = 1_i32.wrapping_shl(count).wrapping_sub(1);
                    let threshold = (mask >> 1) + i32::from(x < 0);
                    (x >> count) + i32::from((x & mask) > threshold)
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
                (VectorUnit::FxpMultiply, 1) => {
                    if x == i32::MIN && rhs == i32::MIN {
                        i32::MAX
                    } else {
                        i32::try_from(
                            (((i64::from(x) * i64::from(rhs)) >> 30) + 1) >> 1,
                        )
                        .expect("rounded Q31 product fits after the sole saturating case")
                    }
                }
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

/// Lane model for one floating-point unit and operation mode.
fn float_model(unit: VectorUnit, mode: u8, immediate: f32, bias: f32) -> Vec<f32> {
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
                        detail: serde_json::json!({"immediate": operand, "lanes": 8}),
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
                        detail: serde_json::json!({"immediate": count, "lanes": 8}),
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
                        detail: serde_json::json!({"immediate": f64::from(operand), "lanes": 8}),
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
                    detail: serde_json::json!({"immediate": 0.0, "lanes": 8}),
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
                        detail: serde_json::json!({
                            "immediate": f64::from(multiplier),
                            "bias": f64::from(bias),
                            "lanes": 8,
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
            let (immediate, model, name, floating) = match entry {
                Some((_, _, name, sweep)) => match sweep {
                    Sweep::FloatUnary => (
                        0_u32,
                        Model::Float {
                            values: float_model(unit, mode, 0.0, 0.0),
                            tolerance: float_tolerance(unit, mode),
                        },
                        *name,
                        true,
                    ),
                    Sweep::FloatOperand | Sweep::FloatFused => (
                        bits(2.0),
                        Model::Float {
                            values: float_model(unit, mode, 2.0, 0.0),
                            tolerance: float_tolerance(unit, mode),
                        },
                        *name,
                        true,
                    ),
                    _ => {
                        let immediate = UNIVERSE_IMMEDIATE.cast_unsigned();
                        (
                            immediate,
                            Model::Integer(integer_model(unit, mode, immediate)),
                            *name,
                            false,
                        )
                    }
                },
                None => (
                    UNIVERSE_IMMEDIATE.cast_unsigned(),
                    Model::UniformCommit,
                    "unnamed",
                    false,
                ),
            };
            cases.push(Case {
                group: "op-mode-universe",
                name: format!("{unit:?}/{mode}"),
                program: UnitProgram::immediate(unit, mode, immediate),
                model,
                detail: serde_json::json!({
                    "encoder": name,
                    "named": entry.is_some(),
                    "floating": floating,
                    "lanes": 8,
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
            detail: serde_json::json!({
                "encoder": name,
                "mode_word": u64::from_le_bytes(word),
                "immediate": immediate.cast_signed(),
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

/// Every predicate field triple on every operand port of the add unit.
fn predicate_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let applied = integer_model(VectorUnit::FxpAdd, 1, 2);
    let retained: Vec<i32> = INTEGER_INPUT.to_vec();
    for target in PredicateTarget::ALL {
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
                    program.word = program.word.with(target, predicate);
                    let holds = comparison.holds(
                        EXECUTION_ID,
                        execution_id,
                        execution_id_mask,
                    );
                    // The pinned configuration reads its operand through
                    // reg0, so the four remaining ports keep the result.
                    let gates = matches!(target, PredicateTarget::Register0);
                    let lanes = if gates && !holds {
                        retained.clone()
                    } else {
                        applied.clone()
                    };
                    cases.push(Case {
                        group: "predicate",
                        name: format!(
                            "{}/{}/{execution_id}/{execution_id_mask}",
                            target.name(),
                            comparison.code()
                        ),
                        program,
                        model: Model::Integer(lanes),
                        detail: serde_json::json!({
                            "target": target.name(),
                            "comparison": comparison.code(),
                            "execution_id": execution_id,
                            "execution_id_mask": execution_id_mask,
                            "predicate_holds": holds,
                            "gates_the_operand": gates,
                            "running_execution_id": EXECUTION_ID,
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

/// Lane outcomes one argument probe separates, each under the binary operand
/// selections it distinguishes. A subtraction separates `01` from `10` and a
/// multiplication separates `00` from `11`, so the pair resolves all four.
fn argument_outcomes(probe: ArgumentProbe) -> Vec<(&'static str, Vec<i32>)> {
    let operand = probe.operand;
    match probe.unit {
        VectorUnit::FxpMultiply => vec![
            (
                "00",
                INTEGER_INPUT.iter().map(|x| x.wrapping_mul(*x)).collect(),
            ),
            (
                "01|10",
                INTEGER_INPUT.iter().map(|x| x.wrapping_mul(operand)).collect(),
            ),
            (
                "11",
                INTEGER_INPUT.iter().map(|_| operand.wrapping_mul(operand)).collect(),
            ),
        ],
        _ => vec![
            (
                "01",
                INTEGER_INPUT.iter().map(|x| x.wrapping_sub(operand)).collect(),
            ),
            (
                "10",
                INTEGER_INPUT.iter().map(|x| operand.wrapping_sub(*x)).collect(),
            ),
            ("00|11", INTEGER_INPUT.iter().map(|_| 0).collect()),
        ],
    }
}

/// Selection the pinned single-immediate fixtures establish for nibble zero.
fn established_selection(probe: ArgumentProbe) -> &'static str {
    match probe.unit {
        VectorUnit::FxpMultiply => "01|10",
        _ => "01",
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
            let outcomes = argument_outcomes(probe);
            // Nibble zero carries the selection every pinned native fixture
            // establishes, so its model names one lane vector exactly.
            let model = if arg_mode == 0 {
                let established = established_selection(probe);
                Model::Candidates(
                    outcomes
                        .into_iter()
                        .filter(|(code, _)| *code == established)
                        .collect(),
                )
            } else {
                Model::Candidates(outcomes)
            };
            cases.push(Case {
                group: "argument-mode",
                name: format!("{}/{arg_mode}", probe.name),
                program,
                model,
                detail: serde_json::json!({
                    "arg_mode": arg_mode,
                    "operand": probe.operand,
                    "operation": probe.name,
                }),
            });
        }
    }
    cases
}

/// Binary operand selection the two argument probes agree on for one nibble.
fn joined_selection(subtract: &str, multiply: &str) -> Option<&'static str> {
    match (subtract, multiply) {
        ("01", "01|10") => Some("01"),
        ("10", "01|10") => Some("10"),
        ("00|11", "00") => Some("00"),
        ("00|11", "11") => Some("11"),
        _ => None,
    }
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
                detail: serde_json::json!({
                    "field": field,
                    "value": value,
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
            "unit": format!("{:?}", case.program.unit),
            "cluster": format!("{:?}", case.program.unit.cluster()),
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
        match &case.model {
            Model::Float { values, tolerance } => {
                row["expected"] = float_json(values);
                row["tolerance"] = serde_json::json!(f64::from(*tolerance));
            }
            Model::Integer(values) => {
                row["expected"] = serde_json::json!(values);
            }
            Model::Candidates(values) => {
                row["expected"] = serde_json::json!(values
                    .iter()
                    .map(|(code, lanes)| serde_json::json!({
                        "selection": code,
                        "lanes": lanes,
                    }))
                    .collect::<Vec<_>>());
            }
            Model::UniformCommit => {
                row["expected"] = serde_json::json!(
                    "eight written lanes or the untouched poison fill"
                );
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
                        observed.len() == values.len()
                            && observed
                                .iter()
                                .zip(values)
                                .all(|(o, e)| close_enough(*e, *o, *tolerance))
                    }
                    Model::Candidates(values) => {
                        let observed = lanes_i32(&output);
                        row["observed"] = serde_json::json!(observed);
                        let hit =
                            values.iter().find(|(_, lanes)| lanes == &observed);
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
                        hit.is_some()
                    }
                    Model::UniformCommit => {
                        let observed = lanes_u32(&output);
                        row["observed"] = serde_json::json!(observed);
                        let written =
                            observed.iter().all(|lane| *lane != POISON);
                        let retained =
                            observed.iter().all(|lane| *lane == POISON);
                        row["written"] = serde_json::json!(written);
                        written || retained
                    }
                };
                row["matches_model"] = serde_json::json!(matched);
                failures += u32::from(!matched);
            }
            Err(error) => {
                row["error"] = serde_json::json!(error.to_string());
                row["matches_model"] = serde_json::json!(false);
                failures += 1;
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
    // The two separating operations resolve each nibble to one binary operand
    // selection, nibble zero reaches the selection the pinned fixtures
    // establish, and the high two bits of the nibble leave that selection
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
        let low = selections
            .get(&("fxp-subtract".to_owned(), arg_mode & 3))
            .cloned()
            .unwrap_or_else(|| "none".to_owned());
        let low_multiply = selections
            .get(&("fxp-multiply-integer".to_owned(), arg_mode & 3))
            .cloned()
            .unwrap_or_else(|| "none".to_owned());
        let low_joined = joined_selection(&low, &low_multiply);
        let expected = if arg_mode == 0 { Some("01") } else { low_joined };
        let matched = joined.is_some() && joined == expected;
        failures += u32::from(!matched);
        println!(
            "{}",
            serde_json::json!({
                "group": "argument-mode-join",
                "case": format!("argument-mode-join/{arg_mode}"),
                "arg_mode": arg_mode,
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
