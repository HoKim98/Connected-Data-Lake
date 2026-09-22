//! The pinned nonlinear sweep must cover every mode the RNGD FP cluster and
//! commit engine encode, and every named mode must agree with a reference
//! recomputed here from formulas the probe does not share.
use polytime_machine_npu::arch::furiosa::rngd::{
    activation,
    float::{self, NonlinearUnit},
};

const FIELD_VALUES: u8 = 16;
const CONVERSION_VALUES: u16 = 256;
const SPECIAL_VALUES: usize = 24;
const TOLERANCE: f32 = 3e-6;
const REDUCTION_LIMIT: f32 = 16_777_216.0;
/// Predicate bits the pinned operation word carries: comparison code 1 at
/// bit 8 and register 0 execution mask 15 at bits 28 through 31.
const PREDICATE_BITS: u32 = 0xf000_0100;
/// Bits the argument mode field occupies in the operation word.
const ARGUMENT_MODE_MASK: u32 = 0x0000_00f0;
const FPU_NAMED: [(u8, &str); 8] = [
    (1, "divide"),
    (2, "sqrt"),
    (5, "tanh"),
    (6, "sigmoid"),
    (7, "erf"),
    (8, "log"),
    (9, "sin"),
    (10, "cos"),
];
const EXP_NAMED: [(u8, &str); 2] = [(1, "exp"), (2, "negexp")];
const COMPOSED: [&str; 7] = [
    "relu", "silu", "gelu", "mish", "softplus", "reciprocal", "rsqrt",
];
const SOURCE_WINDOW: u64 = 0xc010_9c00_00;
const DESTINATION_WINDOW: u64 = 0xc010_9c00_20;

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-nonlinear.json"))
        .expect("pinned nonlinear evidence")
}

fn verified() -> bool {
    evidence()["nonlinear_verified"].as_bool().unwrap_or(false)
}

fn recorded(case: &str) -> serde_json::Value {
    evidence()["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|row| row["case"] == serde_json::json!(case))
        .unwrap_or_else(|| panic!("the run records {case}"))
        .clone()
}

fn bits(row: &serde_json::Value, key: &str) -> Option<u32> {
    let text = row[key].as_str()?;
    u32::from_str_radix(text.trim_start_matches("0x"), 16).ok()
}

fn half(row: &serde_json::Value, key: &str) -> Option<u16> {
    let text = row[key].as_str()?;
    u16::from_str_radix(text.trim_start_matches("0x"), 16).ok()
}

/// Error function from its Maclaurin series, summed until the terms fall
/// below the working precision. The probe uses a rational approximation, so
/// this path shares no coefficients with it.
fn erf(x: f32) -> f32 {
    if x.abs() > 4.0 {
        return 1.0_f32.copysign(x);
    }
    let mut term = x;
    let mut total = x;
    let mut index = 1.0_f32;
    while term.abs() > 1e-12 && index < 80.0 {
        term = -term * x * x / index;
        total += term / (2.0 * index + 1.0);
        index += 1.0;
    }
    total * 2.0 / core::f32::consts::PI.sqrt()
}

/// Hyperbolic tangent from the exponential identity, independent of the
/// probe's library call.
fn tanh(x: f32) -> f32 {
    if x.is_nan() {
        return x;
    }
    if x.is_infinite() {
        return 1.0_f32.copysign(x);
    }
    if x == 0.0 {
        return x;
    }
    if x.abs() < 1e-4 {
        return x - x * x * x / 3.0;
    }
    let scaled = (2.0 * x).exp();
    if scaled.is_infinite() {
        return 1.0;
    }
    1.0 - 2.0 / (scaled + 1.0)
}

fn sigmoid(x: f32) -> f32 {
    0.5 * (tanh(0.5 * x) + 1.0)
}

fn softplus(x: f32) -> f32 {
    (x.exp() + 1.0).ln()
}

/// Reference value for one named mode, composed in the order the device
/// applies its steps.
fn reference(name: &str, x: f32) -> f32 {
    match name {
        "divide" => x / 1.0,
        "sqrt" => x.sqrt(),
        "tanh" => tanh(x),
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
        "silu" => x * sigmoid(x),
        "gelu" => (x * (erf(x * core::f32::consts::FRAC_1_SQRT_2) + 1.0)) * 0.5,
        "mish" => x * tanh(softplus(x)),
        "softplus" => softplus(x),
        _ => f32::NAN,
    }
}

fn relu(x: f32) -> f32 {
    if x.is_nan() || x > 0.0 { x } else { 0.0 }
}

fn flush(v: f32) -> f32 {
    if v != 0.0 && v.is_finite() && v.abs() < f32::MIN_POSITIVE {
        0.0_f32.copysign(v)
    } else {
        v
    }
}

/// Round FP32 to BF16 with round-to-nearest-even, written over the integer
/// encoding so no floating-point library call takes part.
fn to_bf16(x: f32) -> u16 {
    let raw = x.to_bits();
    let high = u16::try_from((raw >> 16) & 0xffff).unwrap_or(0);
    if x.is_nan() {
        return high | 0x0040;
    }
    let carry = u32::from((raw & 0xffff) > 0x8000 || (raw & 0x1ffff) == 0x18000);
    u16::try_from((u32::from(high) + carry) & 0xffff).unwrap_or(0)
}

fn bf16_is_nan(value: u16) -> bool {
    value & 0x7f80 == 0x7f80 && value & 0x007f != 0
}

fn agrees(name: &str, x: f32, observed: f32) -> bool {
    let primary = reference(name, x);
    let bounded = matches!(name, "sin" | "cos")
        && x.is_finite()
        && x.abs() > REDUCTION_LIMIT;
    if bounded {
        return observed.is_nan() || observed.abs() <= 1.0;
    }
    let mut admitted = vec![primary, flush(primary)];
    let flushed = reference(name, flush(x));
    admitted.push(flushed);
    admitted.push(flush(flushed));
    if name == "relu" && (x <= 0.0 || x.is_nan()) {
        admitted.push(0.0);
        admitted.push(-0.0);
    }
    admitted.into_iter().any(|expected| {
        if expected.is_nan() || expected.is_infinite() || expected == 0.0 {
            expected.to_bits() == observed.to_bits()
                || expected.is_nan() && observed.is_nan()
        } else {
            (observed - expected).abs() <= TOLERANCE * (1.0 + expected.abs())
        }
    })
}

/// Half words the commit-engine model admits for one source value.
fn commit_agrees(conversion: u8, x: f32, observed: u16) -> bool {
    let rectifies = conversion == 2;
    let source = if rectifies { relu(x) } else { x };
    if source.is_nan() {
        if bf16_is_nan(observed) {
            return true;
        }
        if rectifies && observed & 0x7fff == 0 {
            return true;
        }
    }
    if source == 0.0 && observed & 0x7fff == 0 {
        return true;
    }
    observed == to_bf16(source) || observed == to_bf16(flush(source))
}

fn named_cases() -> Vec<(String, String)> {
    let mut cases: Vec<(String, String)> = FPU_NAMED
        .iter()
        .map(|(mode, name)| (format!("fpu-mode-{mode}"), (*name).to_string()))
        .collect();
    cases.extend(
        EXP_NAMED
            .iter()
            .map(|(mode, name)| {
                (format!("exp-mode-{mode}"), (*name).to_string())
            }),
    );
    cases.extend(
        COMPOSED
            .iter()
            .map(|name| (format!("composed-{name}"), (*name).to_string())),
    );
    cases
}

#[test]
fn the_mode_field_spans_sixteen_values_and_leaves_the_argument_mode_clear() {
    assert_eq!(float::NONLINEAR_MODE_BITS, 4);
    assert_eq!(
        float::NONLINEAR_MODE_VALUES,
        FIELD_VALUES,
        "four mode bits encode sixteen functions per unit"
    );
    assert_eq!(float::NONLINEAR_PREDICATE_WORD, PREDICATE_BITS);
    assert_eq!(float::ARGUMENT_MODE_SHIFT, 4);
    for unit in [NonlinearUnit::Fpu, NonlinearUnit::Exponential] {
        for mode in 0..FIELD_VALUES {
            let word = unit.operation_word(mode);
            assert_eq!(
                word & ARGUMENT_MODE_MASK,
                0,
                "{} mode {mode} holds the argument mode at zero",
                unit.name()
            );
            assert_eq!(
                word,
                PREDICATE_BITS | u32::from(mode),
                "{} mode {mode} carries the pinned predicate and its nibble",
                unit.name()
            );
        }
    }
}

#[test]
fn the_encoder_publishes_the_operation_word_each_mode_carries() {
    for unit in [NonlinearUnit::Fpu, NonlinearUnit::Exponential] {
        for mode in 0..FIELD_VALUES {
            let code = float::nonlinear_task_4(
                SOURCE_WINDOW,
                DESTINATION_WINDOW,
                unit,
                mode,
                1.0,
            )
            .expect("the whole mode field encodes");
            let start = 1024 + 0x230 + unit.offset();
            let word = u32::from_le_bytes(
                code[start..start + 4].try_into().expect("operation word"),
            );
            assert_eq!(
                word,
                PREDICATE_BITS | u32::from(mode),
                "{} mode {mode} carries its operation word",
                unit.name()
            );
            let sources = u64::from_le_bytes(
                code[1024 + 0x230 + 0x108..1024 + 0x230 + 0x110]
                    .try_into()
                    .expect("cluster word"),
            );
            assert_eq!(
                sources,
                (unit.route() << 20) | (6 << unit.source_shift()),
                "{} publishes itself as the cluster output",
                unit.name()
            );
        }
    }
    assert!(
        float::nonlinear_task_4(
            SOURCE_WINDOW,
            DESTINATION_WINDOW,
            NonlinearUnit::Fpu,
            FIELD_VALUES,
            1.0,
        )
        .is_err(),
        "a mode outside four bits has no encoding"
    );
}

#[test]
fn the_vendor_table_bounds_the_reachable_multi_function_modes() {
    for mode in 0..FIELD_VALUES {
        assert_eq!(
            activation::table_reaches(NonlinearUnit::Fpu, mode),
            activation::FPU_TABLE_MODES.contains(&mode),
            "the table decides mode {mode}"
        );
    }
    assert!(!activation::FPU_TABLE_MODES.contains(&3));
    for (mode, _) in FPU_NAMED {
        assert!(
            activation::FPU_TABLE_MODES.contains(&mode),
            "named mode {mode} is reachable"
        );
    }
    for mode in 0..FIELD_VALUES {
        assert_eq!(
            activation::table_reaches(NonlinearUnit::Exponential, mode),
            EXP_NAMED.iter().any(|(named, _)| *named == mode),
            "the pinned pair bounds exponential mode {mode}"
        );
    }
}

#[test]
fn the_commit_conversion_selector_spans_one_byte() {
    assert_eq!(activation::CONVERSION_FIELD_VALUES, CONVERSION_VALUES);
    for conversion in [0_u8, 1, 2] {
        assert!(activation::conversion_is_named(conversion));
    }
    assert!(!activation::conversion_is_named(3));
    assert!(activation::conversion_is_modeled(1));
    assert!(activation::conversion_is_modeled(2));
    assert!(!activation::conversion_is_modeled(0));
    for conversion in 0..=u8::MAX {
        let config =
            activation::conversion_bf16_8_configuration(0, 0x1000, conversion)
                .expect("the whole selector byte encodes");
        assert_eq!(
            config[0x100], conversion,
            "conversion {conversion} reaches the selector byte"
        );
    }
}

#[test]
fn the_rectifier_reaches_the_fp_cluster_through_the_clip_maximum_unit() {
    let code = float::task_4(
        SOURCE_WINDOW,
        DESTINATION_WINDOW,
        float::Operation::Maximum(0.0),
    )
    .expect("the clip maximum unit encodes");
    let clip = 1024 + 0x230 + 0x1e8;
    let word = u32::from_le_bytes(
        code[clip..clip + 4].try_into().expect("clip mode word"),
    );
    assert_eq!(
        word & 0xf,
        3,
        "the clip maximum unit carries mode 3"
    );
    let immediate = f32::from_le_bytes(
        code[clip + 8..clip + 12].try_into().expect("clip immediate"),
    );
    assert_eq!(immediate, 0.0, "a zero bound turns the maximum into ReLU");
}

#[test]
fn the_run_covers_every_value_of_both_mode_fields() {
    if !verified() {
        return;
    }
    for unit in ["fpu", "exp"] {
        for mode in 0..FIELD_VALUES {
            let row = recorded(&format!("{unit}-mode-{mode}"));
            assert_eq!(row["mode"].as_u64(), Some(u64::from(mode)));
            assert_eq!(row["matches_model"].as_bool(), Some(true));
        }
    }
    for code in 0..CONVERSION_VALUES {
        let row = recorded(&format!("commit-conversion-{code}"));
        assert_eq!(row["matches_model"].as_bool(), Some(true));
    }
    for name in COMPOSED {
        let row = recorded(&format!("composed-{name}"));
        assert_eq!(row["matches_model"].as_bool(), Some(true));
    }
}

#[test]
fn every_named_mode_meets_the_full_special_value_set() {
    if !verified() {
        return;
    }
    let labels: Vec<String> = recorded("fpu-mode-2")["values"]
        .as_array()
        .expect("values")
        .iter()
        .map(|row| row["value"].as_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(labels.len(), SPECIAL_VALUES);
    for expected in [
        "positive-zero",
        "negative-zero",
        "smallest-subnormal",
        "negative-smallest-subnormal",
        "largest-subnormal",
        "negative-largest-subnormal",
        "smallest-normal",
        "negative-smallest-normal",
        "bf16-smallest-subnormal",
        "bf16-largest-finite",
        "largest-finite",
        "negative-largest-finite",
        "positive-infinity",
        "negative-infinity",
        "quiet-nan",
        "negative-quiet-nan",
        "signaling-nan",
        "negative-signaling-nan",
    ] {
        assert!(
            labels.iter().any(|label| label == expected),
            "the sweep drives {expected}"
        );
    }
    for (case, _) in named_cases() {
        let row = recorded(&case);
        assert_eq!(
            row["values"].as_array().map(Vec::len),
            Some(SPECIAL_VALUES),
            "{case} drives every special value"
        );
    }
}

#[test]
fn an_independent_reference_agrees_with_every_recorded_output() {
    if !verified() {
        return;
    }
    for (case, model) in named_cases() {
        let row = recorded(&case);
        for value in row["values"].as_array().expect("values") {
            let input = bits(value, "input_bits").expect("input bits");
            let observed = bits(value, "observed_bits")
                .map(f32::from_bits)
                .unwrap_or_else(|| {
                    panic!("{case} records an output for every value")
                });
            let x = f32::from_bits(input);
            assert!(
                agrees(&model, x, observed),
                "{case} at {} reaches {observed} where {model} gives {}",
                value["value"],
                reference(&model, x)
            );
        }
    }
}

#[test]
fn every_unnamed_mode_stays_held_or_evaluates_no_candidate() {
    if !verified() {
        return;
    }
    for unit in ["fpu", "exp"] {
        for mode in 0..FIELD_VALUES {
            let row = recorded(&format!("{unit}-mode-{mode}"));
            if row["model_kind"] != serde_json::json!("outside-table") {
                continue;
            }
            let retired = row["retired"].as_bool().unwrap_or(false);
            let classified = row["classified_as"].as_str();
            assert!(
                !retired || classified.is_none(),
                "{unit} mode {mode} retires and evaluates {classified:?}"
            );
        }
    }
}

#[test]
fn the_commit_engine_rounds_to_nearest_even_after_rectifying() {
    if !verified() {
        return;
    }
    for conversion in [1_u8, 2] {
        let row = recorded(&format!("commit-conversion-{conversion}"));
        for value in row["values"].as_array().expect("values") {
            let input = bits(value, "input_bits").expect("input bits");
            let x = f32::from_bits(input);
            let observed = half(value, "observed_bits")
                .expect("the run records a half word");
            assert!(
                commit_agrees(conversion, x, observed),
                "conversion {conversion} at {} reaches 0x{observed:04x}",
                value["value"]
            );
        }
    }
}

#[test]
fn the_rectifier_clears_every_negative_special_value() {
    if !verified() {
        return;
    }
    let row = recorded("commit-conversion-2");
    for value in row["values"].as_array().expect("values") {
        let input = bits(value, "input_bits").expect("input bits");
        let x = f32::from_bits(input);
        if x < 0.0 {
            let observed = half(value, "observed_bits")
                .expect("the run records a half word");
            assert_eq!(
                observed & 0x7fff,
                0,
                "the rectifier clears {}",
                value["value"]
            );
        }
    }
}
