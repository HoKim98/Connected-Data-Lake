//! The pinned nonlinear sweep must cover every mode the RNGD FP cluster and
//! commit engine encode, and every mode must agree with a reference
//! recomputed here from formulas the probe does not share.
use polytime_machine_npu::arch::furiosa::rngd::{
    activation::{self, Agreement, ConversionClass, NonlinearFunction},
    float::{self, NonlinearUnit},
};

const FIELD_VALUES: u8 = 16;
const CONVERSION_VALUES: u16 = 256;
const SPECIAL_VALUES: usize = 24;
const REDUCTION_LIMIT: f32 = 16_777_216.0;
const CANONICAL_NAN: u32 = 0x7fc0_0000;
/// Predicate bits the pinned operation word carries: comparison code 1 at
/// bit 8 and register 0 execution mask 15 at bits 28 through 31.
const PREDICATE_BITS: u32 = 0xf000_0100;
/// Bits the argument mode field occupies in the operation word.
const ARGUMENT_MODE_MASK: u32 = 0x0000_00f0;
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

/// FP32 word for a wide value, by round-to-nearest-even with the cluster's
/// overflow, underflow and NaN endpoints. This walks the significand from
/// the exponent down, so it shares no code path with the probe.
fn narrow(value: f64) -> u32 {
    if value.is_nan() {
        return CANONICAL_NAN;
    }
    let sign = if value.is_sign_negative() {
        0x8000_0000_u32
    } else {
        0
    };
    if value.is_infinite() {
        return sign | 0x7f80_0000;
    }
    let magnitude = value.abs();
    if magnitude == 0.0 {
        return sign;
    }
    let mut power = 0_i32;
    let mut scaled = magnitude;
    while scaled >= 2.0 && power < 200 {
        scaled /= 2.0;
        power += 1;
    }
    while scaled < 1.0 && power > -200 {
        scaled *= 2.0;
        power -= 1;
    }
    if power > 127 {
        return sign | 0x7f80_0000;
    }
    if power < -126 {
        return sign;
    }
    let exact = scaled * 8_388_608.0;
    let floor = exact.floor();
    let fraction = exact - floor;
    let mut significand = if fraction > 0.5 {
        floor + 1.0
    } else if fraction < 0.5 {
        floor
    } else if (floor / 2.0).floor() * 2.0 == floor {
        floor
    } else {
        floor + 1.0
    };
    if significand >= 16_777_216.0 {
        significand /= 2.0;
        power += 1;
        if power > 127 {
            return sign | 0x7f80_0000;
        }
    }
    let mut remainder = significand - 8_388_608.0;
    let mut mantissa = 0_u32;
    let mut place = 1_u32 << 22;
    let mut weight = 4_194_304.0_f64;
    while place > 0 {
        if remainder >= weight {
            remainder -= weight;
            mantissa |= place;
        }
        weight /= 2.0;
        place >>= 1;
    }
    let field = u32::try_from(power + 127).unwrap_or(0) << 23;
    sign | field | mantissa
}

/// Source word an evaluating mode reads: a subnormal reaches the unit as
/// zero of the same sign.
fn flushed(source: u32) -> u32 {
    if source & 0x7f80_0000 == 0 {
        source & 0x8000_0000
    } else {
        source
    }
}

fn is_nan_bits(value: u32) -> bool {
    value & 0x7f80_0000 == 0x7f80_0000 && value & 0x007f_ffff != 0
}

/// Hyperbolic tangent from the exponential identity, with the leading
/// Maclaurin terms near the origin where that identity loses its digits.
fn tanh(x: f64) -> f64 {
    if x == 0.0 {
        return x;
    }
    if x.abs() < 1e-5 {
        return x - x * x * x / 3.0;
    }
    let scaled = (2.0 * x.abs()).exp();
    let magnitude = if scaled.is_infinite() {
        1.0
    } else {
        (scaled - 1.0) / (scaled + 1.0)
    };
    magnitude.copysign(x)
}

/// Logistic sigmoid from the hyperbolic tangent.
fn sigmoid(x: f64) -> f64 {
    0.5 * (tanh(0.5 * x) + 1.0)
}

/// Error function from its alternating Maclaurin series for small arguments
/// and from the complementary continued fraction beyond them.
fn erf(x: f64) -> f64 {
    let magnitude = x.abs();
    if magnitude > 6.0 {
        return 1.0_f64.copysign(x);
    }
    if magnitude < 2.0 {
        let mut term = x;
        let mut total = x;
        let mut index = 1.0_f64;
        while term.abs() > 1e-22 && index < 200.0 {
            term = -term * x * x / index;
            total += term / (2.0 * index + 1.0);
            index += 1.0;
        }
        return total * 2.0 / core::f64::consts::PI.sqrt();
    }
    let square = magnitude * magnitude;
    let mut fraction = 0.0_f64;
    let mut index = 60.0_f64;
    while index > 0.0 {
        fraction = index / 2.0 / (magnitude + fraction);
        index -= 1.0;
    }
    let complement = (-square).exp()
        / (core::f64::consts::PI.sqrt() * (magnitude + fraction));
    (1.0 - complement).copysign(x)
}

/// Reference word one nonlinear mode writes for one source word.
fn reference(function: NonlinearFunction, source: u32) -> u32 {
    match function {
        NonlinearFunction::PassThrough => return source,
        NonlinearFunction::Zero => return 0,
        _ => {}
    }
    let word = flushed(source);
    if is_nan_bits(word) {
        return CANONICAL_NAN;
    }
    let x = f64::from(f32::from_bits(word));
    match function {
        NonlinearFunction::Divide => narrow(x),
        NonlinearFunction::Sqrt => {
            if x < 0.0 {
                CANONICAL_NAN
            } else {
                narrow(x.sqrt())
            }
        }
        NonlinearFunction::Exp => narrow(x.exp()),
        NonlinearFunction::NegExp => narrow((-x).exp()),
        NonlinearFunction::Tanh => narrow(tanh(x)),
        NonlinearFunction::Sigmoid => narrow(sigmoid(x)),
        NonlinearFunction::Erf => narrow(erf(x)),
        NonlinearFunction::Log => {
            if x < 0.0 {
                CANONICAL_NAN
            } else {
                narrow(x.ln())
            }
        }
        NonlinearFunction::Sin | NonlinearFunction::Cos => {
            if x.is_finite() && x.abs() <= f64::from(REDUCTION_LIMIT) {
                narrow(if matches!(function, NonlinearFunction::Sin) {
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

/// Report whether an observed word meets a reference word. A reference that
/// names a zero, an infinity or a NaN holds the device to that exact word,
/// and a transcendental reference opens the neighbour one unit in the last
/// place toward zero beside it. This walks the magnitude field directly, so
/// it shares no code path with the catalog.
fn agrees(expected: u32, observed: u32, agreement: Agreement) -> bool {
    if expected == observed {
        return true;
    }
    if matches!(agreement, Agreement::Exact) {
        return false;
    }
    let value = f32::from_bits(expected);
    if !value.is_finite() || value == 0.0 {
        return false;
    }
    let sign = expected & 0x8000_0000;
    let level = expected & 0x7fff_ffff;
    observed == sign | (level - 1)
}

#[test]
fn the_transcendental_window_opens_toward_zero_alone() {
    let expected = 0x3f80_0010_u32;
    assert!(Agreement::UlpTowardZero.accepts(expected, expected));
    assert!(Agreement::UlpTowardZero.accepts(expected, expected - 1));
    assert!(!Agreement::UlpTowardZero.accepts(expected, expected + 1));
    assert!(!Agreement::Exact.accepts(expected, expected - 1));
    let negative = 0xbf80_0010_u32;
    assert!(Agreement::UlpTowardZero.accepts(negative, negative - 1));
    assert!(!Agreement::UlpTowardZero.accepts(negative, negative + 1));
    for word in [0_u32, 0x8000_0000, 0x7f80_0000, CANONICAL_NAN] {
        assert!(
            !Agreement::UlpTowardZero.accepts(word, word.wrapping_sub(1)),
            "a zero, an infinity and a NaN hold the device to their own word"
        );
    }
    assert_eq!(Agreement::Exact.name(), "exact");
    assert_eq!(Agreement::UlpTowardZero.name(), "ulp-toward-zero");
    assert!(agrees(expected, expected - 1, Agreement::UlpTowardZero));
    assert!(!agrees(expected, expected + 1, Agreement::UlpTowardZero));
}

/// Reference half word a converting commit class writes, built over the
/// integer encoding with an explicit tie test.
fn reference_half(class: ConversionClass, source: u32) -> u16 {
    let word = flushed(source);
    if is_nan_bits(word) {
        return activation::CANONICAL_QUIET_NAN_BF16;
    }
    let rectified = if matches!(class, ConversionClass::RectifiedBf16)
        && word >> 31 == 1
    {
        0
    } else {
        word
    };
    let high = u16::try_from((rectified >> 16) & 0xffff).unwrap_or(0);
    let low = rectified & 0xffff;
    let carry = u32::from(low > 0x8000 || (low == 0x8000 && high & 1 == 1));
    u16::try_from((u32::from(high) + carry) & 0xffff).unwrap_or(0)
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
fn the_catalog_names_the_function_of_every_mode_nibble() {
    let fpu = [
        (0, NonlinearFunction::PassThrough),
        (1, NonlinearFunction::Divide),
        (2, NonlinearFunction::Sqrt),
        (3, NonlinearFunction::Zero),
        (4, NonlinearFunction::Exp),
        (5, NonlinearFunction::Tanh),
        (6, NonlinearFunction::Sigmoid),
        (7, NonlinearFunction::Erf),
        (8, NonlinearFunction::Log),
        (9, NonlinearFunction::Sin),
        (10, NonlinearFunction::Cos),
    ];
    for (mode, function) in fpu {
        assert_eq!(
            activation::unit_mode(NonlinearUnit::Fpu, mode),
            function,
            "multi-function mode {mode} evaluates {}",
            function.name()
        );
    }
    for mode in 11..FIELD_VALUES {
        assert_eq!(
            activation::unit_mode(NonlinearUnit::Fpu, mode),
            NonlinearFunction::Zero,
            "multi-function mode {mode} writes positive zero"
        );
    }
    assert_eq!(
        activation::unit_mode(NonlinearUnit::Exponential, 0),
        NonlinearFunction::PassThrough
    );
    assert_eq!(
        activation::unit_mode(NonlinearUnit::Exponential, 2),
        NonlinearFunction::NegExp
    );
    for mode in [1, 3, 4, 7, 11, 15] {
        assert_eq!(
            activation::unit_mode(NonlinearUnit::Exponential, mode),
            NonlinearFunction::Exp,
            "exponential mode {mode} folds onto the exponential"
        );
    }
    for mode in 0..FIELD_VALUES {
        for unit in [NonlinearUnit::Fpu, NonlinearUnit::Exponential] {
            let function = activation::unit_mode(unit, mode);
            assert_eq!(activation::mode_function(unit, mode), function.name());
            assert!(
                !function.rule().is_empty(),
                "{} mode {mode} names its rule",
                unit.name()
            );
        }
    }
}

#[test]
fn the_vendor_table_bounds_the_reachable_multi_function_modes() {
    for mode in 0..FIELD_VALUES {
        assert_eq!(
            activation::table_reaches(NonlinearUnit::Fpu, mode),
            activation::FPU_TABLE_MODES.contains(&mode),
            "the table decides mode {mode}"
        );
        assert_eq!(
            activation::table_reaches(NonlinearUnit::Exponential, mode),
            activation::EXPONENTIAL_TABLE_MODES.contains(&mode),
            "the pinned pair bounds exponential mode {mode}"
        );
    }
    assert!(!activation::FPU_TABLE_MODES.contains(&3));
    for mode in [1, 2, 5, 6, 7, 8, 9, 10] {
        assert!(
            activation::FPU_TABLE_MODES.contains(&mode),
            "table mode {mode} stays reachable"
        );
    }
}

#[test]
fn the_commit_selector_reads_two_bits_of_its_byte() {
    assert_eq!(activation::CONVERSION_FIELD_VALUES, CONVERSION_VALUES);
    assert_eq!(activation::CONVERSION_SELECT_BITS, 2);
    assert_eq!(activation::CONVERSION_SELECT_MASK, 0b11);
    for conversion in 0..=u8::MAX {
        let class = activation::conversion_class(conversion);
        let expected = match conversion % 4 {
            0 => ConversionClass::Raw,
            2 => ConversionClass::RectifiedBf16,
            _ => ConversionClass::Bf16,
        };
        assert_eq!(
            class, expected,
            "conversion {conversion} lands on {}",
            expected.name()
        );
        assert_eq!(activation::conversion_rule(conversion), class.rule());
        let config =
            activation::conversion_bf16_8_configuration(0, 0x1000, conversion)
                .expect("the whole selector byte encodes");
        assert_eq!(
            config[0x100], conversion,
            "conversion {conversion} reaches the selector byte"
        );
    }
    assert_eq!(ConversionClass::Raw.element_bytes(), 4);
    assert_eq!(ConversionClass::Bf16.element_bytes(), 2);
    assert_eq!(ConversionClass::RectifiedBf16.element_bytes(), 2);
    for conversion in [0_u8, 1, 2] {
        assert!(activation::conversion_is_named(conversion));
    }
    assert!(!activation::conversion_is_named(3));
}

#[test]
fn the_algebraic_modes_carry_an_exact_model_and_the_cores_carry_one_ulp_toward_zero() {
    for function in [
        NonlinearFunction::PassThrough,
        NonlinearFunction::Zero,
        NonlinearFunction::Divide,
        NonlinearFunction::Sqrt,
    ] {
        assert_eq!(function.agreement(), Agreement::Exact);
    }
    for function in [
        NonlinearFunction::Exp,
        NonlinearFunction::NegExp,
        NonlinearFunction::Tanh,
        NonlinearFunction::Sigmoid,
        NonlinearFunction::Erf,
        NonlinearFunction::Log,
        NonlinearFunction::Sin,
        NonlinearFunction::Cos,
    ] {
        assert_eq!(function.agreement(), Agreement::UlpTowardZero);
    }
    assert!(NonlinearFunction::Sin.reduces_argument());
    assert!(NonlinearFunction::Cos.reduces_argument());
    assert!(!NonlinearFunction::Exp.reduces_argument());
    assert!(!NonlinearFunction::PassThrough.evaluates());
    assert!(!NonlinearFunction::Zero.evaluates());
    assert!(NonlinearFunction::Log.evaluates());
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
    assert_eq!(word & 0xf, 3, "the clip maximum unit carries mode 3");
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
            assert!(row["rule"].as_str().is_some_and(|text| !text.is_empty()));
        }
    }
    for code in 0..CONVERSION_VALUES {
        let row = recorded(&format!("commit-conversion-{code}"));
        assert_eq!(row["matches_model"].as_bool(), Some(true));
        assert!(row["rule"].as_str().is_some_and(|text| !text.is_empty()));
    }
    for name in COMPOSED {
        let row = recorded(&format!("composed-{name}"));
        assert_eq!(row["matches_model"].as_bool(), Some(true));
    }
}

#[test]
fn every_mode_meets_the_full_special_value_set() {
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
    for unit in ["fpu", "exp"] {
        for mode in 0..FIELD_VALUES {
            let row = recorded(&format!("{unit}-mode-{mode}"));
            assert_eq!(
                row["values"].as_array().map(Vec::len),
                Some(SPECIAL_VALUES),
                "{unit} mode {mode} drives every special value"
            );
        }
    }
    for name in COMPOSED {
        let row = recorded(&format!("composed-{name}"));
        assert_eq!(
            row["values"].as_array().map(Vec::len),
            Some(SPECIAL_VALUES),
            "composed {name} drives every special value"
        );
    }
}

#[test]
fn an_independent_reference_agrees_with_every_recorded_unit_mode() {
    if !verified() {
        return;
    }
    for (unit, name) in
        [(NonlinearUnit::Fpu, "fpu"), (NonlinearUnit::Exponential, "exp")]
    {
        for mode in 0..FIELD_VALUES {
            let row = recorded(&format!("{name}-mode-{mode}"));
            let function = activation::unit_mode(unit, mode);
            for value in row["values"].as_array().expect("values") {
                let input = bits(value, "input_bits").expect("input bits");
                let observed = bits(value, "observed_bits")
                    .unwrap_or_else(|| {
                        panic!("{name} mode {mode} records every output")
                    });
                let expected = reference(function, input);
                assert!(
                    agrees(expected, observed, function.agreement()),
                    "{name} mode {mode} at {} reaches 0x{observed:08x} where {} gives 0x{expected:08x}",
                    value["value"],
                    function.name()
                );
            }
        }
    }
}

#[test]
fn an_independent_reference_agrees_with_every_recorded_commit() {
    if !verified() {
        return;
    }
    for conversion in 0..=u8::MAX {
        let row = recorded(&format!("commit-conversion-{conversion}"));
        let class = activation::conversion_class(conversion);
        for value in row["values"].as_array().expect("values") {
            let input = bits(value, "input_bits").expect("input bits");
            let observed = bits(value, "observed_bits")
                .unwrap_or_else(|| panic!("conversion {conversion} records every output"));
            let expected = match class {
                ConversionClass::Raw => input,
                _ => u32::from(reference_half(class, input)),
            };
            assert_eq!(
                observed, expected,
                "conversion {conversion} at {} reaches 0x{observed:04x}",
                value["value"]
            );
        }
    }
}

#[test]
fn every_composed_step_agrees_with_the_word_its_source_carries() {
    if !verified() {
        return;
    }
    for name in COMPOSED {
        let row = recorded(&format!("composed-{name}"));
        for value in row["values"].as_array().expect("values") {
            for step in value["steps"].as_array().expect("steps") {
                assert_eq!(
                    step["matches"].as_bool(),
                    Some(true),
                    "composed {name} step {} at {} agrees",
                    step["step"],
                    value["value"]
                );
                assert!(
                    step["rule"]
                        .as_str()
                        .is_some_and(|text| !text.is_empty()),
                    "composed {name} step {} names its rule",
                    step["step"]
                );
            }
        }
    }
}

#[test]
fn the_rectifier_clears_every_negative_special_value() {
    if !verified() {
        return;
    }
    for conversion in [2_u8, 6, 254] {
        let row = recorded(&format!("commit-conversion-{conversion}"));
        for value in row["values"].as_array().expect("values") {
            let input = bits(value, "input_bits").expect("input bits");
            let x = f32::from_bits(input);
            if x < 0.0 {
                let observed =
                    bits(value, "observed_bits").expect("a half word");
                assert_eq!(
                    observed & 0x7fff,
                    0,
                    "conversion {conversion} clears {}",
                    value["value"]
                );
            }
        }
    }
}
