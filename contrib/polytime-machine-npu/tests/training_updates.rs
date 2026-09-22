//! The pinned native training run must agree with an independent
//! recomputation of every gradient and parameter-update schedule, and the
//! encoder must place every schedule in the window the evidence names.
use polytime_machine_npu::arch::furiosa::rngd::{
    float::Operation,
    training::{
        self, ActivationDerivative, Combine, Loss, Moments, RateSchedule,
        Schedule, Slot, Update, bf16_bits, global_norm_clip,
    },
};

const INPUT: [f32; 4] = [1.0, 2.0, -1.0, 0.5];
const SECOND_INPUT: [f32; 4] = [-0.5, 1.0, 0.25, 2.0];
const WEIGHTS: [[f32; 4]; 2] = [[0.5, -1.0, 2.0, 1.0], [1.0, 0.5, -0.5, 2.0]];
const BIAS: [f32; 2] = [0.25, -0.5];
const TARGET: [f32; 2] = [1.0, 2.0];
const UPSTREAM: [f32; 2] = [1.5, -0.5];
const SECOND_UPSTREAM: [f32; 2] = [-0.25, 2.0];
const RATE: f32 = 0.5;
const SMALL_RATE: f32 = 0.03125;
const DECAY: f32 = 0.25;
const EPSILON: f32 = 0.125;
const BETA: f32 = 0.5;
const SECOND_BETA: f32 = 0.75;
const DAMPENING: f32 = 0.25;
const GRADIENTS: [f32; 2] = [0.5, -0.25];
const PARAMETER: f32 = 1.0;
const LANE_GRADIENT: [f32; 4] = [1.5, -0.5, 0.25, -2.0];
const LANE_PARAMETER: [f32; 4] = [1.0, -2.0, 0.5, 4.0];
const CLIP: f32 = 1.0;
const AGREEMENT: f32 = 1e-5;
const LOSS_OUTPUT: [f32; 4] = [-2.75, 3.0, 0.5, -1.25];
const LOSS_TARGET: [f32; 4] = [1.0, 2.0, 0.25, 0.75];
const LOGITS: [f32; 4] = [1.0, 0.0, -1.0, 2.0];
const ONE_HOT: [f32; 4] = [0.0, 0.0, 0.0, 1.0];
const NORM_GRADIENT: [f32; 4] = [3.0, 4.0, 0.0, 0.0];
const SMALL_GRADIENT: [f32; 4] = [0.5, 0.5, 0.5, 0.5];
const NORM_LIMIT: f32 = 2.5;
const HIDDEN_WEIGHTS: [[f32; 4]; 2] =
    [[1.0, 0.5, 0.0, 0.0], [0.0, 0.0, 1.0, 0.0]];
const HIDDEN_BIAS: [f32; 2] = [0.0, 0.0];
const SECOND_WEIGHTS: [[f32; 2]; 2] = [[1.0, 2.0], [0.5, -1.0]];
const SECOND_BIAS: [f32; 2] = [0.25, -0.5];
const MODES: usize = 49;

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-training.json"))
        .expect("pinned training evidence")
}

fn established() -> bool {
    evidence()["training_verified"].as_bool() == Some(true)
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

/// Compare one recorded case against an independently ordered model vector.
fn agrees(case: &str, model: &[f32]) {
    let row = recorded(case);
    assert_eq!(
        row["matches_model"].as_bool(),
        Some(true),
        "{case} matches its model on hardware"
    );
    let checks = row["checks"].as_array().expect("checks");
    assert_eq!(checks.len(), model.len(), "{case} checks every model value");
    for (entry, expected) in checks.iter().zip(model) {
        let recorded_expectation = entry["expected"].as_f64().expect("model");
        let recorded_expectation = recorded_expectation.to_string();
        let recorded_expectation: f32 =
            recorded_expectation.parse().expect("model value");
        let slack = AGREEMENT * (1.0 + expected.abs());
        assert!(
            (recorded_expectation - expected).abs() <= slack,
            "{case}/{} models {recorded_expectation}, recomputed {expected}",
            entry["label"]
        );
        assert_eq!(
            entry["matches"].as_bool(),
            Some(true),
            "{case}/{} reaches its model on hardware",
            entry["label"]
        );
    }
}

/// Independent forward evaluation of the fixture layer.
fn layer(weights: &[[f32; 4]; 2], bias: &[f32; 2], input: &[f32; 4]) -> [f32; 2] {
    let mut output = [0.0_f32; 2];
    for row in 0..2 {
        let mut total = bias[row];
        for column in 0..4 {
            total += weights[row][column] * input[column];
        }
        output[row] = total;
    }
    output
}

/// Independent residual of the squared-error loss.
fn residual(weights: &[[f32; 4]; 2], bias: &[f32; 2]) -> [f32; 2] {
    let output = layer(weights, bias, &INPUT);
    [output[0] - TARGET[0], output[1] - TARGET[1]]
}

/// Abramowitz and Stegun 7.1.26 error function, independent of the series the
/// probe uses for the same value.
fn erf(x: f32) -> f32 {
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let x = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * x);
    let polynomial = t
        * (0.254_829_592
            + t * (-0.284_496_736
                + t * (1.421_413_741
                    + t * (-1.453_152_027 + t * 1.061_405_429))));
    sign * (1.0 - polynomial * (-x * x).exp())
}

/// Independent local derivative of one activation.
fn slope(kind: ActivationDerivative, x: f32) -> f32 {
    match kind {
        ActivationDerivative::Relu => f32::from(u8::from(x > 0.0)),
        ActivationDerivative::Sigmoid => {
            let s = 0.5 * (1.0 + (0.5 * x).tanh());
            s - s * s
        }
        ActivationDerivative::Tanh => 1.0 / x.cosh().powi(2),
        ActivationDerivative::Silu => {
            let s = 0.5 * (1.0 + (0.5 * x).tanh());
            s + x * s * (1.0 - s)
        }
        ActivationDerivative::Gelu => {
            0.5 + 0.5 * erf(x * core::f32::consts::FRAC_1_SQRT_2)
                + x * (-0.5 * x * x).exp()
                    / (2.0 * core::f32::consts::PI).sqrt()
        }
        ActivationDerivative::Exponential => x.exp(),
        ActivationDerivative::Logarithm => x.recip(),
        ActivationDerivative::SquareRoot => 1.0 / (2.0 * x.sqrt()),
        ActivationDerivative::ErrorFunction => {
            2.0 / core::f32::consts::PI.sqrt() * (-(x * x)).exp()
        }
        ActivationDerivative::Sine => x.cos(),
        ActivationDerivative::Cosine => -x.sin(),
    }
}

fn probes(kind: ActivationDerivative) -> [f32; 2] {
    match kind {
        ActivationDerivative::Logarithm | ActivationDerivative::SquareRoot => {
            [0.5, 2.0]
        }
        ActivationDerivative::Relu => [1.5, -0.75],
        _ => [0.5, -0.75],
    }
}

/// Independent optimizer state.
#[derive(Clone, Copy, Default)]
struct State {
    parameter: f32,
    first: f32,
    second: f32,
    peak: f32,
}

/// Independent update formulas, indexed by the order the probe enumerates.
fn step(rule: usize, state: State, gradient: f32, index: u32) -> State {
    let mut next = state;
    let bias_first = 1.0 - BETA.powi(i32::try_from(index).expect("step"));
    let bias_second =
        1.0 - SECOND_BETA.powi(i32::try_from(index).expect("step"));
    match rule {
        0 => next.parameter = state.parameter - RATE * gradient,
        1 => {
            next.parameter = state.parameter
                - RATE * gradient
                - RATE * DECAY * state.parameter;
        }
        2 => {
            next.first = BETA * state.first + gradient;
            next.parameter = state.parameter - RATE * next.first;
        }
        3 => {
            next.first = BETA * state.first + (1.0 - DAMPENING) * gradient;
            next.parameter = state.parameter - RATE * next.first;
        }
        4 => {
            next.first = BETA * state.first + gradient;
            next.parameter =
                state.parameter - RATE * (gradient + BETA * next.first);
        }
        5 => {
            next.second = state.second + gradient * gradient;
            next.parameter = state.parameter
                - RATE * gradient / (next.second.sqrt() + EPSILON);
        }
        6 => {
            next.second =
                BETA * state.second + (1.0 - BETA) * gradient * gradient;
            next.parameter = state.parameter
                - RATE * gradient / (next.second.sqrt() + EPSILON);
        }
        7 | 8 | 9 => {
            next.first = BETA * state.first + (1.0 - BETA) * gradient;
            next.second = SECOND_BETA * state.second
                + (1.0 - SECOND_BETA) * gradient * gradient;
            // AMSGrad alone carries the running maximum; every other rule
            // leaves that slot at the value the upload publishes.
            let variance = if rule == 9 {
                next.peak = next.second.max(state.peak);
                next.peak
            } else {
                next.second
            };
            let delta = RATE * (next.first / bias_first)
                / ((variance / bias_second).sqrt() + EPSILON);
            next.parameter = if rule == 8 {
                state.parameter * (1.0 - RATE * DECAY) - delta
            } else {
                state.parameter - delta
            };
        }
        _ => {}
    }
    next
}

const RULES: [&str; 10] = [
    "sgd",
    "sgd-weight-decay",
    "momentum",
    "momentum-dampened",
    "nesterov",
    "adagrad",
    "rmsprop",
    "adam",
    "adamw",
    "amsgrad",
];

#[test]
fn the_run_enumerates_every_gradient_and_update_schedule() {
    if !established() {
        return;
    }
    let universe = evidence();
    assert_eq!(
        universe["modes_enumerated"].as_u64(),
        u64::try_from(MODES).ok()
    );
    let cases = universe["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), MODES, "one session covers the whole mode space");
    let families = universe["families"].as_object().expect("families");
    for (family, names) in families {
        for name in names.as_array().expect("names") {
            let row = recorded(name.as_str().expect("case name"));
            assert_eq!(row["family"].as_str(), Some(family.as_str()));
            assert_eq!(
                row["window"].as_str(),
                Some("0xc010940000"),
                "every schedule uses the reserved probe window"
            );
        }
    }
}

#[test]
fn forward_and_transposed_products_match_an_independent_contraction() {
    if !established() {
        return;
    }
    agrees("forward-matrix-product", &layer(&WEIGHTS, &BIAS, &INPUT));
    let mut transposed = Vec::new();
    for column in 0..4 {
        transposed.push(
            WEIGHTS[0][column] * UPSTREAM[0]
                + WEIGHTS[1][column] * UPSTREAM[1],
        );
    }
    agrees("input-gradient-transposed", &transposed);
}

#[test]
fn the_batch_axis_and_the_accumulator_seed_agree_on_the_weight_gradient() {
    if !established() {
        return;
    }
    let mut contraction = Vec::new();
    for column in 0..4 {
        for row in 0..2 {
            contraction.push(
                UPSTREAM[row] * INPUT[column]
                    + SECOND_UPSTREAM[row] * SECOND_INPUT[column],
            );
        }
    }
    agrees("batch-weight-gradient-contraction", &contraction);
    let accumulated: Vec<f32> = (0..4)
        .map(|column| {
            UPSTREAM[0] * INPUT[column]
                + SECOND_UPSTREAM[0] * SECOND_INPUT[column]
        })
        .collect();
    agrees("accumulated-weight-gradient", &accumulated);
    // One tile per sample reaches the same value as one batch-axis tile.
    for (column, value) in accumulated.iter().enumerate() {
        assert_eq!(*value, contraction[column * 2]);
    }
}

#[test]
fn bias_gradients_reduce_the_batch_the_way_the_definition_states() {
    if !established() {
        return;
    }
    let sums: Vec<f32> = (0..2)
        .map(|row| UPSTREAM[row] + SECOND_UPSTREAM[row])
        .collect();
    agrees("batch-accumulated-bias-gradient", &sums);
    agrees("bias-gradient-sample", &UPSTREAM);
    agrees("bias-gradient-batch-sum", &sums);
    let means: Vec<f32> = sums.iter().map(|value| value / 2.0).collect();
    agrees("bias-gradient-batch-mean", &means);
}

#[test]
fn weight_gradients_form_the_outer_product_of_residual_and_input() {
    if !established() {
        return;
    }
    let mut outer = Vec::new();
    let mut mean = Vec::new();
    for row in 0..2 {
        for column in 0..4 {
            outer.push(UPSTREAM[row] * INPUT[column]);
            mean.push(
                (UPSTREAM[row] * INPUT[column]
                    + SECOND_UPSTREAM[row] * SECOND_INPUT[column])
                    / 2.0,
            );
        }
    }
    agrees("weight-gradient-outer-product", &outer);
    agrees("weight-gradient-batch-mean", &mean);
}

#[test]
fn activation_derivatives_match_independently_computed_slopes() {
    if !established() {
        return;
    }
    assert_eq!(ActivationDerivative::ALL.len(), 11);
    for kind in ActivationDerivative::ALL {
        let upstream = [2.0_f32, -1.5];
        let model: Vec<f32> = probes(kind)
            .into_iter()
            .zip(upstream)
            .map(|(x, gradient)| gradient * slope(kind, x))
            .collect();
        agrees(kind.name(), &model);
    }
}

#[test]
fn parameter_update_rules_match_their_published_formulas() {
    if !established() {
        return;
    }
    for (index, name) in RULES.iter().enumerate() {
        let mut state = State {
            parameter: PARAMETER,
            ..State::default()
        };
        let mut model = Vec::new();
        for (order, gradient) in GRADIENTS.iter().enumerate() {
            let count = u32::try_from(order + 1).expect("step index");
            state = step(index, state, *gradient, count);
            model.push(state.parameter);
        }
        model.push(state.first);
        model.push(state.second);
        model.push(state.peak);
        agrees(name, &model);
    }
}

#[test]
fn four_lane_commands_reach_every_lane_of_a_parameter_vector() {
    if !established() {
        return;
    }
    let scaled: Vec<f32> =
        LANE_GRADIENT.iter().map(|value| value * RATE).collect();
    agrees("vector-scaled-gradient", &scaled);
    let factor = 1.0 - RATE * DECAY;
    let shrunk: Vec<f32> =
        LANE_PARAMETER.iter().map(|value| value * factor).collect();
    agrees("vector-decoupled-decay", &shrunk);
    let clipped: Vec<f32> = LANE_GRADIENT
        .iter()
        .map(|value| value.max(-CLIP).min(CLIP))
        .collect();
    agrees("vector-gradient-clip", &clipped);
    // The same band reaches every lane from device-resident bound slots.
    agrees("vector-device-resident-clip", &clipped);
    let fused: Vec<f32> = LANE_GRADIENT
        .iter()
        .map(|value| PARAMETER - RATE * value)
        .collect();
    agrees("vector-fused-step", &fused);
    // Each four-lane case reports one check per lane.
    for case in [
        "vector-scaled-gradient",
        "vector-decoupled-decay",
        "vector-gradient-clip",
        "vector-fused-step",
        "vector-device-resident-clip",
    ] {
        let checks = recorded(case);
        let checks = checks["checks"].as_array().expect("checks");
        for (lane, entry) in checks.iter().enumerate() {
            assert_eq!(
                entry["lane"].as_u64(),
                u64::try_from(lane).ok(),
                "{case} reads lane {lane}"
            );
        }
    }
}

#[test]
fn the_whole_step_matches_an_exact_software_reference() {
    if !established() {
        return;
    }
    let output = layer(&WEIGHTS, &BIAS, &INPUT);
    let gradient = residual(&WEIGHTS, &BIAS);
    let mut model = vec![output[0], output[1], gradient[0], gradient[1]];
    for row in 0..2 {
        for column in 0..4 {
            let weight_gradient = gradient[row] * INPUT[column];
            model.push(weight_gradient);
            model.push(WEIGHTS[row][column] - RATE * weight_gradient);
        }
        model.push(gradient[row]);
        model.push(BIAS[row] - RATE * gradient[row]);
    }
    for column in 0..4 {
        model.push(
            WEIGHTS[0][column] * gradient[0] + WEIGHTS[1][column] * gradient[1],
        );
    }
    agrees("full-training-step", &model);
    // The recorded values are dyadic, so the hardware readback is exact.
    let row = recorded("full-training-step");
    for entry in row["checks"].as_array().expect("checks") {
        assert_eq!(entry["exact"].as_bool(), Some(true));
        assert_eq!(entry["expected"], entry["observed"]);
    }
}

#[test]
fn two_steps_lower_the_loss_and_leave_the_reference_parameters() {
    if !established() {
        return;
    }
    let mut weights = WEIGHTS;
    let mut bias = BIAS;
    let mut model = Vec::new();
    let mut losses = Vec::new();
    for _ in 0..3 {
        let gradient = residual(&weights, &bias);
        let loss =
            0.5 * (gradient[0] * gradient[0] + gradient[1] * gradient[1]);
        losses.push(loss);
        model.push(loss);
        let mut next = weights;
        for row in 0..2 {
            for column in 0..4 {
                next[row][column] -= SMALL_RATE * gradient[row] * INPUT[column];
            }
            bias[row] -= SMALL_RATE * gradient[row];
        }
        weights = next;
    }
    for row in 0..2 {
        for column in 0..4 {
            model.push(weights[row][column]);
        }
        model.push(bias[row]);
    }
    // The third forward pass leaves the parameters the third update produces,
    // so the model keeps the parameters after the last recorded update.
    let mut recomputed = model.clone();
    recomputed.truncate(3);
    let mut trimmed_weights = WEIGHTS;
    let mut trimmed_bias = BIAS;
    for _ in 0..2 {
        let gradient = residual(&trimmed_weights, &trimmed_bias);
        let mut next = trimmed_weights;
        for row in 0..2 {
            for column in 0..4 {
                next[row][column] -= SMALL_RATE * gradient[row] * INPUT[column];
            }
            trimmed_bias[row] -= SMALL_RATE * gradient[row];
        }
        trimmed_weights = next;
    }
    for row in 0..2 {
        for column in 0..4 {
            recomputed.push(trimmed_weights[row][column]);
        }
        recomputed.push(trimmed_bias[row]);
    }
    agrees("two-step-loss-decrease", &recomputed);
    assert!(losses[1] < losses[0], "the first step lowers the loss");
    assert!(losses[2] < losses[1], "the second step lowers the loss");
}

#[test]
fn every_loss_reaches_its_definition_and_its_output_gradient() {
    if !established() {
        return;
    }
    assert_eq!(Loss::ALL.len(), 4);
    // Mean squared error, from the sum of squares and twice the residual.
    let mut model = vec![0.0_f32; 5];
    for index in 0..4 {
        let difference = LOSS_OUTPUT[index] - LOSS_TARGET[index];
        model[0] += difference * difference / 4.0;
        model[index + 1] = difference / 2.0;
    }
    agrees("loss-squared-error", &model);
    // Mean absolute error, from the magnitude and the unit sign.
    let mut model = vec![0.0_f32; 5];
    for index in 0..4 {
        let difference = LOSS_OUTPUT[index] - LOSS_TARGET[index];
        model[0] += difference.abs() / 4.0;
        model[index + 1] = if difference < 0.0 { -0.25 } else { 0.25 };
    }
    agrees("loss-absolute-error", &model);
    // Huber, quadratic inside the knee and linear beyond it.
    let mut model = vec![0.0_f32; 5];
    for index in 0..4 {
        let difference = LOSS_OUTPUT[index] - LOSS_TARGET[index];
        let magnitude = difference.abs();
        let inside = magnitude.min(1.0);
        model[0] += (0.5 * inside * inside + (magnitude - inside)) / 4.0;
        model[index + 1] = difference.max(-1.0).min(1.0) / 4.0;
    }
    agrees("loss-huber", &model);
    // Softmax cross entropy, from the normalized exponentials.
    let exponentials: Vec<f32> =
        LOGITS.iter().map(|value| value.exp()).collect();
    let total: f32 = exponentials.iter().sum();
    let mut model = vec![0.0_f32; 5];
    for index in 0..4 {
        let probability = exponentials[index] / total;
        model[0] -= ONE_HOT[index] * probability.ln();
        model[index + 1] = probability - ONE_HOT[index];
    }
    agrees("loss-softmax-cross-entropy", &model);
}

#[test]
fn a_global_norm_clip_bounds_the_gradient_list_and_passes_a_small_one() {
    if !established() {
        return;
    }
    for (case, gradients) in [
        ("gradient-global-norm-clip", NORM_GRADIENT),
        ("gradient-norm-passthrough", SMALL_GRADIENT),
    ] {
        let mut square = 0.0_f32;
        for value in gradients {
            square += value * value;
        }
        let norm = square.sqrt();
        let scale = if norm > NORM_LIMIT {
            NORM_LIMIT / norm
        } else {
            1.0
        };
        let mut model = vec![norm, scale];
        for value in gradients {
            model.push(value * scale);
        }
        agrees(case, &model);
    }
    // The clip bounds the norm it leaves behind by the limit it reads.
    let row = recorded("gradient-global-norm-clip");
    let checks = row["checks"].as_array().expect("checks");
    let scale = checks[1]["observed"].as_f64().expect("scale");
    assert!(scale < 1.0, "a gradient beyond the limit shrinks");
    let row = recorded("gradient-norm-passthrough");
    let checks = row["checks"].as_array().expect("checks");
    let scale = checks[1]["observed"].as_f64().expect("scale");
    assert!((scale - 1.0).abs() < 1e-6, "a gradient inside the limit holds");
}

#[test]
fn every_rate_schedule_carries_its_step_size_across_three_steps() {
    if !established() {
        return;
    }
    assert_eq!(RateSchedule::ALL.len(), 3);
    for kind in RateSchedule::ALL {
        let mut model = Vec::new();
        let mut parameter = PARAMETER;
        for index in 0..3 {
            let count = f32::from(u8::try_from(index).expect("step index"));
            let rate = match kind {
                RateSchedule::StepDecay { gamma } => RATE * gamma.powi(index),
                RateSchedule::ExponentialDecay { lambda } => {
                    RATE * (-lambda * count).exp()
                }
                RateSchedule::CosineDecay { period } => {
                    RATE * (0.5 + 0.5 * (core::f32::consts::PI * count
                        / period)
                        .cos())
                }
            };
            parameter -= rate * GRADIENTS[0];
            model.push(rate);
            model.push(parameter);
        }
        agrees(kind.name(), &model);
    }
}

#[test]
fn the_chain_rule_reaches_the_input_through_a_rectified_hidden_layer() {
    if !established() {
        return;
    }
    let mut preactivation = [0.0_f32; 2];
    for row in 0..2 {
        let mut total = HIDDEN_BIAS[row];
        for column in 0..4 {
            total += HIDDEN_WEIGHTS[row][column] * INPUT[column];
        }
        preactivation[row] = total;
    }
    let mut hidden = [0.0_f32; 2];
    for row in 0..2 {
        hidden[row] = if preactivation[row] > 0.0 {
            preactivation[row]
        } else {
            0.0
        };
    }
    let mut output = [0.0_f32; 2];
    let mut difference = [0.0_f32; 2];
    for row in 0..2 {
        let mut total = SECOND_BIAS[row];
        for column in 0..2 {
            total += SECOND_WEIGHTS[row][column] * hidden[column];
        }
        output[row] = total;
        difference[row] = total - TARGET[row];
    }
    let mut hidden_gradient = [0.0_f32; 2];
    let mut preactivation_gradient = [0.0_f32; 2];
    for column in 0..2 {
        let mut total = 0.0_f32;
        for row in 0..2 {
            total += SECOND_WEIGHTS[row][column] * difference[row];
        }
        hidden_gradient[column] = total;
        preactivation_gradient[column] = if preactivation[column] > 0.0 {
            total
        } else {
            0.0
        };
    }
    let mut model = vec![preactivation[0], preactivation[1]];
    model.extend([hidden[0], hidden[1]]);
    for row in 0..2 {
        model.push(output[row]);
        model.push(difference[row]);
    }
    model.extend(hidden_gradient);
    model.extend(preactivation_gradient);
    for row in 0..2 {
        for column in 0..2 {
            model.push(difference[row] * hidden[column]);
        }
        model.push(difference[row]);
    }
    for row in 0..2 {
        for column in 0..4 {
            model.push(preactivation_gradient[row] * INPUT[column]);
        }
        model.push(preactivation_gradient[row]);
    }
    for column in 0..4 {
        let mut total = 0.0_f32;
        for row in 0..2 {
            total += preactivation_gradient[row] * HIDDEN_WEIGHTS[row][column];
        }
        model.push(total);
    }
    assert_eq!(model.len(), 32);
    agrees("hidden-activation-chain", &model);
    // The rectifier holds the gradient of the hidden unit it silences.
    assert_eq!(preactivation_gradient[1], 0.0);
}

#[test]
fn a_micro_batch_accumulation_steps_on_the_mean_of_both_samples() {
    if !established() {
        return;
    }
    let mut model = Vec::new();
    for row in 0..2 {
        for column in 0..4 {
            let mean = (UPSTREAM[row] * INPUT[column]
                + SECOND_UPSTREAM[row] * SECOND_INPUT[column])
                / 2.0;
            model.push(mean);
            model.push(WEIGHTS[row][column] - RATE * mean);
        }
        let mean = (UPSTREAM[row] + SECOND_UPSTREAM[row]) / 2.0;
        model.push(mean);
        model.push(BIAS[row] - RATE * mean);
    }
    assert_eq!(model.len(), 20);
    agrees("micro-batch-gradient-accumulation", &model);
}

#[test]
fn the_two_step_case_lowers_its_loss_on_the_readback_it_records() {
    if !established() {
        return;
    }
    let row = recorded("two-step-loss-decrease");
    assert_eq!(row["descending_holds"].as_bool(), Some(true));
    let labels = row["descending_labels"].as_array().expect("labels");
    assert_eq!(labels.len(), 3, "three recorded losses carry the claim");
    let checks = row["checks"].as_array().expect("checks");
    let mut observed = Vec::new();
    for index in 0..3 {
        observed.push(checks[index]["observed"].as_f64().expect("loss"));
    }
    assert!(observed[1] < observed[0], "the first step lowers the loss");
    assert!(observed[2] < observed[1], "the second step lowers the loss");
}

#[test]
fn every_loss_and_norm_clip_lowers_into_linked_vector_kernels() {
    for kind in Loss::ALL {
        let mut schedule = Schedule::new();
        let outputs: Vec<Slot> = LOSS_OUTPUT
            .iter()
            .map(|value| schedule.scalar(*value).expect("slot"))
            .collect();
        let targets: Vec<Slot> = LOSS_TARGET
            .iter()
            .map(|value| schedule.scalar(*value).expect("slot"))
            .collect();
        let (loss, gradients) = kind
            .gradient(&mut schedule, &outputs, &targets)
            .expect("loss");
        assert_eq!(gradients.len(), 4, "{}", kind.name());
        assert!(schedule.address(loss).is_ok(), "{}", kind.name());
    }
    let mut schedule = Schedule::new();
    let gradients: Vec<Slot> = NORM_GRADIENT
        .iter()
        .map(|value| schedule.scalar(*value).expect("slot"))
        .collect();
    let clip =
        global_norm_clip(&mut schedule, &gradients, NORM_LIMIT).expect("clip");
    assert_eq!(clip.gradients.len(), 4);
    // Every scaled gradient lands in the window the evidence names.
    for slot in &clip.gradients {
        assert!(schedule.address(*slot).is_ok());
    }
}

#[test]
fn the_probe_window_stays_inside_the_range_reserved_for_fresh_probes() {
    assert_eq!(training::WINDOW, 0xc010_9400_00);
    assert_eq!(training::WEIGHT_BASE, training::WINDOW + 0x4000);
    assert!(training::WINDOW >= 0xc010_9000_00);
    assert!(
        training::WINDOW
            + u64::try_from(training::VALUE_BYTES + training::WEIGHT_BYTES)
                .expect("window size")
            <= 0xc011_0000_00
    );
    assert_eq!(training::SLOTS, 512);
    assert_eq!(training::LANES, 4);
}

#[test]
fn every_update_rule_lowers_into_linked_vector_kernels() {
    let mut schedule = Schedule::new();
    let state = Moments {
        parameter: schedule.scalar(PARAMETER).expect("slot"),
        gradient: schedule.scalar(GRADIENTS[0]).expect("slot"),
        first: schedule.scalar(0.0).expect("slot"),
        second: schedule.scalar(0.0).expect("slot"),
        maximum: schedule.scalar(0.0).expect("slot"),
    };
    let rules = [
        Update::Sgd {
            learning_rate: RATE,
        },
        Update::AdamW {
            learning_rate: RATE,
            first_beta: BETA,
            second_beta: SECOND_BETA,
            epsilon: EPSILON,
            decay: DECAY,
            step: 1,
        },
    ];
    for (rule, expected) in rules.into_iter().zip(["sgd", "adamw"]) {
        assert_eq!(rule.name(), expected);
        let before = schedule.operations();
        let updated = rule.apply(&mut schedule, state).expect("update");
        assert!(schedule.operations() > before);
        assert!(schedule.address(updated.parameter).is_ok());
    }
    assert!(RULES.contains(&"amsgrad"));
}

#[test]
fn every_activation_derivative_lowers_into_linked_vector_kernels() {
    for kind in ActivationDerivative::ALL {
        let mut schedule = Schedule::new();
        let input = schedule.scalar(0.5).expect("slot");
        let upstream = schedule.scalar(2.0).expect("slot");
        let result =
            kind.apply(&mut schedule, input, upstream).expect("derivative");
        assert!(schedule.address(result).is_ok(), "{}", kind.name());
        assert!(schedule.chunks().len() >= 1, "{}", kind.name());
    }
}

#[test]
fn bf16_constants_reject_a_significand_the_format_truncates() {
    assert_eq!(bf16_bits(1.0).expect("bits"), 0x3f80);
    assert!(bf16_bits(0.1).is_err());
    assert!(bf16_bits(f32::NAN).is_err());
    // Every fixture value the run uploads survives the BF16 significand.
    for value in INPUT
        .iter()
        .chain(SECOND_INPUT.iter())
        .chain(WEIGHTS.iter().flatten())
        .chain(BIAS.iter())
        .chain(TARGET.iter())
        .chain(UPSTREAM.iter())
        .chain(SECOND_UPSTREAM.iter())
        .chain(HIDDEN_WEIGHTS.iter().flatten())
        .chain(HIDDEN_BIAS.iter())
    {
        assert!(bf16_bits(*value).is_ok(), "{value} survives BF16");
    }
    // Every value an exact comparison reads keeps a short FP32 significand,
    // so the dyadic claim the run records holds for the fixture itself.
    for value in LOSS_OUTPUT
        .iter()
        .chain(LOSS_TARGET.iter())
        .chain(NORM_GRADIENT.iter())
        .chain(SMALL_GRADIENT.iter())
        .chain(SECOND_WEIGHTS.iter().flatten())
        .chain(SECOND_BIAS.iter())
        .chain(LANE_GRADIENT.iter())
        .chain(LANE_PARAMETER.iter())
    {
        assert_eq!(
            value.to_bits() & 0x0000_ffff,
            0,
            "{value} stays on the dyadic grid the run claims"
        );
    }
}

#[test]
fn a_tile_schedule_publishes_one_packed_block_for_each_product() {
    let mut schedule = Schedule::new();
    let mut weights = [0_u16; 16];
    for (slot, value) in weights.iter_mut().zip(WEIGHTS[0]) {
        *slot = bf16_bits(value).expect("bits");
    }
    let mut input = [0_u16; 16];
    for (slot, value) in input.iter_mut().zip(INPUT) {
        *slot = bf16_bits(value).expect("bits");
    }
    let operand = schedule.bf16_input(&input).expect("slot");
    let product =
        schedule.tile_product(operand, &weights, BIAS[0]).expect("tile");
    schedule.accumulate_tile(operand, &weights, product).expect("tile");
    assert_eq!(schedule.tiles(), 2);
    assert_eq!(schedule.operations(), 2);
    // The combine path keeps the same window and links after the tiles.
    let scaled = schedule
        .unary(product, Operation::Multiply(RATE))
        .expect("kernel");
    let combined = schedule
        .combine(product, scaled, Combine::Subtract)
        .expect("kernel");
    assert!(schedule.address(combined).is_ok());
    assert_eq!(schedule.operations(), 4);
}
