//! Enumerate every gradient and parameter-update schedule RNGD carries, in a
//! single session run.
//!
//! The probe walks eleven families in one pass: five DPE tile schedules, three
//! bias-gradient reductions, two weight-gradient outer products, four loss
//! values with their output gradients, two global-norm clips, eleven
//! activation derivatives, ten parameter-update rules stepped twice each,
//! three device-evaluated learning-rate schedules, five four-lane
//! vector-cluster steps, a two-layer chain-rule pass with a micro-batch
//! accumulation, and two whole forward, backward and update steps. Every case
//! carries an independent reference computed here from the fixture values with
//! ordinary Rust arithmetic, and every case prints one JSON line with the
//! encoded identity, the expected value, the observed value and a match flag.
//!
//! The families together reach every nonlinear mode the FP32 cluster encodes,
//! the exponential unit included, and every device-resident binary combination
//! the encoder accepts, so the sweep covers the operation space a training
//! step composes from.
//!
//! A task the controller holds occupies the queue, so any launch error drops
//! the session, reopens with bounded retries and continues with the next case.
use polytime_machine_npu::arch::furiosa::rngd::{
    float::Operation,
    runtime::Session,
    training::{
        self, ActivationDerivative, Combine, Loss, Moments, RateSchedule,
        Schedule, Slot, Update, bf16_bits, global_norm_clip,
    },
};
use std::{error::Error, thread::sleep, time::Duration};

const REOPEN_ATTEMPTS: u32 = 40;
const REOPEN_PAUSE: Duration = Duration::from_millis(1500);
const INPUT: [f32; 4] = [1.0, 2.0, -1.0, 0.5];
const SECOND_INPUT: [f32; 4] = [-0.5, 1.0, 0.25, 2.0];
const WEIGHTS: [[f32; 4]; 2] = [[0.5, -1.0, 2.0, 1.0], [1.0, 0.5, -0.5, 2.0]];
const BIAS: [f32; 2] = [0.25, -0.5];
const TARGET: [f32; 2] = [1.0, 2.0];
const UPSTREAM: [f32; 2] = [1.5, -0.5];
const SECOND_UPSTREAM: [f32; 2] = [-0.25, 2.0];
const RATE: f32 = 0.5;
const SMALL_RATE: f32 = 0.03125;
const GRADIENTS: [f32; 2] = [0.5, -0.25];
const PARAMETER: f32 = 1.0;
const PROBES: [f32; 2] = [0.5, -0.75];
const POSITIVE_PROBES: [f32; 2] = [0.5, 2.0];
const UPSTREAM_PROBES: [f32; 2] = [2.0, -1.5];
const LANE_GRADIENT: [f32; 4] = [1.5, -0.5, 0.25, -2.0];
const LANE_PARAMETER: [f32; 4] = [1.0, -2.0, 0.5, 4.0];
const CLIP: f32 = 1.0;
const DECAY: f32 = 0.25;
const TOLERANCE: f32 = 3e-6;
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
const RATE_STEPS: u32 = 3;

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

/// One value the run compares against the reference this example computes.
struct Check {
    label: String,
    slot: Slot,
    lane: usize,
    expected: f32,
    exact: bool,
}

/// One enumerated hardware mode with the schedule that establishes it.
struct Case {
    name: String,
    family: &'static str,
    schedule: Schedule,
    checks: Vec<Check>,
    /// Check positions whose observed values fall strictly, in order.
    descending: Vec<usize>,
}

/// One case whose observed values carry no ordering claim.
fn case(
    name: &str,
    family: &'static str,
    schedule: Schedule,
    checks: Vec<Check>,
) -> Case {
    Case {
        name: name.to_owned(),
        family,
        schedule,
        checks,
        descending: Vec::new(),
    }
}

fn lane_check(
    label: &str,
    slot: Slot,
    lane: usize,
    expected: f32,
    exact: bool,
) -> Check {
    Check {
        label: label.to_owned(),
        slot,
        lane,
        expected,
        exact,
    }
}

fn check(label: &str, slot: Slot, expected: f32, exact: bool) -> Check {
    lane_check(label, slot, 0, expected, exact)
}

/// Sixteen BF16 bit patterns, zero padded, for one DPE tile operand.
fn row(values: &[f32]) -> Result<[u16; 16], Box<dyn Error>> {
    let mut bits = [0_u16; 16];
    for (slot, value) in bits.iter_mut().zip(values) {
        *slot = bf16_bits(*value)?;
    }
    Ok(bits)
}

/// Reference forward pass of the fixture layer: `y = W x + b`.
fn forward(weights: &[[f32; 4]; 2], bias: &[f32; 2], input: &[f32; 4]) -> [f32; 2] {
    let mut output = *bias;
    for (value, weight_row) in output.iter_mut().zip(weights) {
        for (weight, element) in weight_row.iter().zip(input) {
            *value += weight * element;
        }
    }
    output
}

/// Error function from its Maclaurin series, summed over sixty-four terms.
/// This reference stays independent of the accelerator's special-function unit.
fn erf(x: f32) -> f32 {
    let mut term = x;
    let mut total = x;
    for index in 1..64_u16 {
        let n = f32::from(index);
        term *= -x * x / n;
        total += term / (2.0 * n + 1.0);
    }
    total * core::f32::consts::FRAC_2_SQRT_PI
}

/// Reference local derivative of one activation at `x`.
fn derivative(kind: ActivationDerivative, x: f32) -> f32 {
    let sigmoid = 1.0 / (1.0 + (-x).exp());
    match kind {
        ActivationDerivative::Relu => {
            if x > 0.0 {
                1.0
            } else {
                0.0
            }
        }
        ActivationDerivative::Sigmoid => sigmoid * (1.0 - sigmoid),
        ActivationDerivative::Tanh => {
            let value = x.tanh();
            1.0 - value * value
        }
        ActivationDerivative::Silu => sigmoid * (1.0 + x * (1.0 - sigmoid)),
        ActivationDerivative::Gelu => {
            let scaled = x * core::f32::consts::FRAC_1_SQRT_2;
            let density = (-scaled * scaled).exp()
                * core::f32::consts::FRAC_1_SQRT_2
                * core::f32::consts::FRAC_2_SQRT_PI
                * 0.5;
            0.5 * (1.0 + erf(scaled)) + x * density
        }
        ActivationDerivative::Exponential => x.exp(),
        ActivationDerivative::Logarithm => 1.0 / x,
        ActivationDerivative::SquareRoot => 0.5 / x.sqrt(),
        ActivationDerivative::ErrorFunction => {
            core::f32::consts::FRAC_2_SQRT_PI * (-x * x).exp()
        }
        ActivationDerivative::Sine => x.cos(),
        ActivationDerivative::Cosine => -x.sin(),
    }
}

/// Probe inputs one activation derivative accepts.
fn probes(kind: ActivationDerivative) -> [f32; 2] {
    match kind {
        ActivationDerivative::Logarithm | ActivationDerivative::SquareRoot => {
            POSITIVE_PROBES
        }
        ActivationDerivative::Relu => [1.5, -0.75],
        _ => PROBES,
    }
}

/// Reference optimizer state carried across the probed steps.
#[derive(Clone, Copy, Default)]
struct Reference {
    parameter: f32,
    first: f32,
    second: f32,
    maximum: f32,
}

/// Reference update for one rule and one gradient, written directly from the
/// published formula for that rule.
fn advance(rule: Update, state: Reference, gradient: f32) -> Reference {
    let mut next = state;
    match rule {
        Update::Sgd { learning_rate } => {
            next.parameter = state.parameter - learning_rate * gradient;
        }
        Update::WeightDecay {
            learning_rate,
            decay,
        } => {
            next.parameter = state.parameter
                - learning_rate * (gradient + decay * state.parameter);
        }
        Update::Momentum {
            learning_rate,
            beta,
        } => {
            next.first = beta * state.first + gradient;
            next.parameter = state.parameter - learning_rate * next.first;
        }
        Update::Dampened {
            learning_rate,
            beta,
            dampening,
        } => {
            next.first = beta * state.first + (1.0 - dampening) * gradient;
            next.parameter = state.parameter - learning_rate * next.first;
        }
        Update::Nesterov {
            learning_rate,
            beta,
        } => {
            next.first = beta * state.first + gradient;
            next.parameter =
                state.parameter - learning_rate * (gradient + beta * next.first);
        }
        Update::Adagrad {
            learning_rate,
            epsilon,
        } => {
            next.second = state.second + gradient * gradient;
            next.parameter = state.parameter
                - learning_rate * gradient / (next.second.sqrt() + epsilon);
        }
        Update::RmsProp {
            learning_rate,
            beta,
            epsilon,
        } => {
            next.second =
                beta * state.second + (1.0 - beta) * gradient * gradient;
            next.parameter = state.parameter
                - learning_rate * gradient / (next.second.sqrt() + epsilon);
        }
        Update::Adam {
            learning_rate,
            first_beta,
            second_beta,
            epsilon,
            step,
        } => {
            next.first = first_beta * state.first + (1.0 - first_beta) * gradient;
            next.second = second_beta * state.second
                + (1.0 - second_beta) * gradient * gradient;
            let power = i32::try_from(step)
                .expect("the probed step index fits a signed word");
            let moment = next.first / (1.0 - first_beta.powi(power));
            let variance = next.second / (1.0 - second_beta.powi(power));
            next.parameter = state.parameter
                - learning_rate * moment / (variance.sqrt() + epsilon);
        }
        Update::AdamW {
            learning_rate,
            first_beta,
            second_beta,
            epsilon,
            decay,
            step,
        } => {
            next.first = first_beta * state.first + (1.0 - first_beta) * gradient;
            next.second = second_beta * state.second
                + (1.0 - second_beta) * gradient * gradient;
            let power = i32::try_from(step)
                .expect("the probed step index fits a signed word");
            let moment = next.first / (1.0 - first_beta.powi(power));
            let variance = next.second / (1.0 - second_beta.powi(power));
            next.parameter = state.parameter * (1.0 - learning_rate * decay)
                - learning_rate * moment / (variance.sqrt() + epsilon);
        }
        Update::AmsGrad {
            learning_rate,
            first_beta,
            second_beta,
            epsilon,
            step,
        } => {
            next.first = first_beta * state.first + (1.0 - first_beta) * gradient;
            next.second = second_beta * state.second
                + (1.0 - second_beta) * gradient * gradient;
            next.maximum = next.second.max(state.maximum);
            let power = i32::try_from(step)
                .expect("the probed step index fits a signed word");
            let moment = next.first / (1.0 - first_beta.powi(power));
            let variance = next.maximum / (1.0 - second_beta.powi(power));
            next.parameter = state.parameter
                - learning_rate * moment / (variance.sqrt() + epsilon);
        }
    }
    next
}

/// Every update rule this probe enumerates, at the probed step index.
fn rules(step: u32) -> [Update; 10] {
    [
        Update::Sgd {
            learning_rate: RATE,
        },
        Update::WeightDecay {
            learning_rate: RATE,
            decay: DECAY,
        },
        Update::Momentum {
            learning_rate: RATE,
            beta: 0.5,
        },
        Update::Dampened {
            learning_rate: RATE,
            beta: 0.5,
            dampening: DECAY,
        },
        Update::Nesterov {
            learning_rate: RATE,
            beta: 0.5,
        },
        Update::Adagrad {
            learning_rate: RATE,
            epsilon: 0.125,
        },
        Update::RmsProp {
            learning_rate: RATE,
            beta: 0.5,
            epsilon: 0.125,
        },
        Update::Adam {
            learning_rate: RATE,
            first_beta: 0.5,
            second_beta: 0.75,
            epsilon: 0.125,
            step,
        },
        Update::AdamW {
            learning_rate: RATE,
            first_beta: 0.5,
            second_beta: 0.75,
            epsilon: 0.125,
            decay: DECAY,
            step,
        },
        Update::AmsGrad {
            learning_rate: RATE,
            first_beta: 0.5,
            second_beta: 0.75,
            epsilon: 0.125,
            step,
        },
    ]
}

/// Rules whose probed arithmetic stays inside the dyadic FP32 grid.
fn dyadic(rule: Update) -> bool {
    matches!(
        rule,
        Update::Sgd { .. }
            | Update::WeightDecay { .. }
            | Update::Momentum { .. }
            | Update::Dampened { .. }
            | Update::Nesterov { .. }
    )
}

/// Dense-layer parameter slots for the whole-step schedules.
struct Dense {
    weights: Vec<Vec<Slot>>,
    bias: Vec<Slot>,
}

/// Append one forward, backward and SGD update step through the vector
/// cluster, and return the updated parameters with the loss before the update.
fn vector_step(
    schedule: &mut Schedule,
    dense: &Dense,
    inputs: &[Slot],
    targets: &[Slot],
    rate: f32,
) -> Result<(Dense, Slot), Box<dyn Error>> {
    let mut residuals = Vec::with_capacity(targets.len());
    for (row_index, weight_row) in dense.weights.iter().enumerate() {
        let mut total =
            schedule.combine(weight_row[0], inputs[0], Combine::Multiply)?;
        for (weight, input) in
            weight_row.iter().zip(inputs).skip(1)
        {
            let product = schedule.combine(*weight, *input, Combine::Multiply)?;
            total = schedule.combine(total, product, Combine::Add)?;
        }
        let output =
            schedule.combine(total, dense.bias[row_index], Combine::Add)?;
        residuals.push(schedule.combine(
            output,
            targets[row_index],
            Combine::Subtract,
        )?);
    }
    let mut loss =
        schedule.combine(residuals[0], residuals[0], Combine::Multiply)?;
    for gradient in residuals.iter().skip(1) {
        let square = schedule.combine(*gradient, *gradient, Combine::Multiply)?;
        loss = schedule.combine(loss, square, Combine::Add)?;
    }
    let loss = schedule.unary(loss, Operation::Multiply(0.5))?;
    let mut weights = Vec::with_capacity(dense.weights.len());
    let mut bias = Vec::with_capacity(dense.bias.len());
    for (row_index, weight_row) in dense.weights.iter().enumerate() {
        let mut updated = Vec::with_capacity(weight_row.len());
        for (weight, input) in weight_row.iter().zip(inputs) {
            let gradient = schedule.combine(
                residuals[row_index],
                *input,
                Combine::Multiply,
            )?;
            let step = schedule.unary(gradient, Operation::Multiply(rate))?;
            updated.push(schedule.combine(*weight, step, Combine::Subtract)?);
        }
        weights.push(updated);
        let step =
            schedule.unary(residuals[row_index], Operation::Multiply(rate))?;
        bias.push(schedule.combine(
            dense.bias[row_index],
            step,
            Combine::Subtract,
        )?);
    }
    Ok((Dense { weights, bias }, loss))
}

/// Reference forward, backward and SGD update step over the fixture layer.
fn reference_step(
    weights: &[[f32; 4]; 2],
    bias: &[f32; 2],
    rate: f32,
) -> ([[f32; 4]; 2], [f32; 2], f32) {
    let output = forward(weights, bias, &INPUT);
    let residual = [output[0] - TARGET[0], output[1] - TARGET[1]];
    let loss = 0.5 * (residual[0] * residual[0] + residual[1] * residual[1]);
    let mut next_weights = *weights;
    let mut next_bias = *bias;
    for (row_index, weight_row) in next_weights.iter_mut().enumerate() {
        for (weight, input) in weight_row.iter_mut().zip(INPUT) {
            *weight -= rate * residual[row_index] * input;
        }
        next_bias[row_index] -= rate * residual[row_index];
    }
    (next_weights, next_bias, loss)
}

fn matrix_cases() -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    // Forward dense layer: every product and the bias run on the DPE tile.
    let mut schedule = Schedule::new();
    let input = schedule.bf16_input(&row(&INPUT)?)?;
    let mut checks = Vec::new();
    let expected = forward(&WEIGHTS, &BIAS, &INPUT);
    for (index, weight_row) in WEIGHTS.iter().enumerate() {
        let slot =
            schedule.tile_product(input, &row(weight_row)?, BIAS[index])?;
        checks.push(check(&format!("output-{index}"), slot, expected[index], true));
    }
    cases.push(case("forward-matrix-product", "matrix", schedule, checks));

    // Transposed backward product: dx_j sums the j-th column of W against g.
    let mut schedule = Schedule::new();
    let gradient = schedule.bf16_input(&row(&UPSTREAM)?)?;
    let mut checks = Vec::new();
    for column in 0..INPUT.len() {
        let transposed = [WEIGHTS[0][column], WEIGHTS[1][column]];
        let expected =
            transposed[0] * UPSTREAM[0] + transposed[1] * UPSTREAM[1];
        let slot = schedule.tile_product(gradient, &row(&transposed)?, 0.0)?;
        checks.push(check(
            &format!("input-gradient-{column}"),
            slot,
            expected,
            true,
        ));
    }
    cases.push(case("input-gradient-transposed", "matrix", schedule, checks));

    // Batch contraction: one tile sums the outer product over the batch axis.
    let mut schedule = Schedule::new();
    let mut checks = Vec::new();
    for column in 0..INPUT.len() {
        let batch = [INPUT[column], SECOND_INPUT[column]];
        let input = schedule.bf16_input(&row(&batch)?)?;
        for index in 0..UPSTREAM.len() {
            let gradients = [UPSTREAM[index], SECOND_UPSTREAM[index]];
            let expected =
                gradients[0] * batch[0] + gradients[1] * batch[1];
            let slot =
                schedule.tile_product(input, &row(&gradients)?, 0.0)?;
            checks.push(check(
                &format!("weight-gradient-{index}-{column}"),
                slot,
                expected,
                true,
            ));
        }
    }
    cases.push(case("batch-weight-gradient-contraction", "matrix", schedule, checks));

    // Accumulator path: one tile per batch sample seeds the next.
    let mut schedule = Schedule::new();
    let mut checks = Vec::new();
    for column in 0..INPUT.len() {
        let first = schedule_input(&mut schedule, INPUT[column])?;
        let destination =
            schedule.tile_product(first, &row(&[UPSTREAM[0]])?, 0.0)?;
        let second = schedule_input(&mut schedule, SECOND_INPUT[column])?;
        schedule.accumulate_tile(
            second,
            &row(&[SECOND_UPSTREAM[0]])?,
            destination,
        )?;
        let expected = UPSTREAM[0] * INPUT[column]
            + SECOND_UPSTREAM[0] * SECOND_INPUT[column];
        checks.push(check(
            &format!("accumulated-{column}"),
            destination,
            expected,
            true,
        ));
    }
    cases.push(case("accumulated-weight-gradient", "matrix", schedule, checks));

    // Bias gradient through the accumulator: the tile input is a ones vector.
    let mut schedule = Schedule::new();
    let ones = schedule.bf16_input(&row(&[1.0, 1.0])?)?;
    let mut checks = Vec::new();
    for index in 0..UPSTREAM.len() {
        let gradients = [UPSTREAM[index], SECOND_UPSTREAM[index]];
        let slot = schedule.tile_product(ones, &row(&gradients)?, 0.0)?;
        checks.push(check(
            &format!("bias-gradient-{index}"),
            slot,
            gradients[0] + gradients[1],
            true,
        ));
    }
    cases.push(case("batch-accumulated-bias-gradient", "matrix", schedule, checks));
    Ok(cases)
}

/// One BF16 tile input carrying a single value in its first position.
fn schedule_input(
    schedule: &mut Schedule,
    value: f32,
) -> Result<Slot, Box<dyn Error>> {
    Ok(schedule.bf16_input(&row(&[value])?)?)
}

fn bias_cases() -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    // One sample: the bias gradient is the residual that reaches the layer.
    let mut schedule = Schedule::new();
    let mut checks = Vec::new();
    for (index, value) in UPSTREAM.iter().enumerate() {
        let gradient = schedule.scalar(*value)?;
        let slot = schedule.unary(gradient, Operation::Add(0.0))?;
        checks.push(check(&format!("bias-{index}"), slot, *value, true));
    }
    cases.push(case("bias-gradient-sample", "bias", schedule, checks));

    // Batch sum and batch mean over two samples.
    for (name, divisor) in [("bias-gradient-batch-sum", 1.0_f32),
        ("bias-gradient-batch-mean", 2.0)]
    {
        let mut schedule = Schedule::new();
        let mut checks = Vec::new();
        for index in 0..UPSTREAM.len() {
            let first = schedule.scalar(UPSTREAM[index])?;
            let second = schedule.scalar(SECOND_UPSTREAM[index])?;
            let total = schedule.combine(first, second, Combine::Add)?;
            let slot = schedule.unary(total, Operation::Divide(divisor))?;
            let expected =
                (UPSTREAM[index] + SECOND_UPSTREAM[index]) / divisor;
            checks.push(check(&format!("bias-{index}"), slot, expected, true));
        }
        cases.push(case(name, "bias", schedule, checks));
    }
    Ok(cases)
}

fn weight_gradient_cases() -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    // Outer product of one residual with one input, through the vector cluster.
    let mut schedule = Schedule::new();
    let mut checks = Vec::new();
    let inputs: Vec<Slot> = INPUT
        .iter()
        .map(|value| schedule.scalar(*value))
        .collect::<Result<_, _>>()?;
    for (index, gradient) in UPSTREAM.iter().enumerate() {
        let gradient_slot = schedule.scalar(*gradient)?;
        for (column, input) in inputs.iter().enumerate() {
            let slot =
                schedule.combine(gradient_slot, *input, Combine::Multiply)?;
            checks.push(check(
                &format!("weight-gradient-{index}-{column}"),
                slot,
                gradient * INPUT[column],
                true,
            ));
        }
    }
    cases.push(case("weight-gradient-outer-product", "weight-gradient", schedule, checks));

    // Mean outer product over a two-sample batch.
    let mut schedule = Schedule::new();
    let mut checks = Vec::new();
    for index in 0..UPSTREAM.len() {
        let first = schedule.scalar(UPSTREAM[index])?;
        let second = schedule.scalar(SECOND_UPSTREAM[index])?;
        for column in 0..INPUT.len() {
            let first_input = schedule.scalar(INPUT[column])?;
            let second_input = schedule.scalar(SECOND_INPUT[column])?;
            let left =
                schedule.combine(first, first_input, Combine::Multiply)?;
            let right =
                schedule.combine(second, second_input, Combine::Multiply)?;
            let total = schedule.combine(left, right, Combine::Add)?;
            let slot = schedule.unary(total, Operation::Divide(2.0))?;
            let expected = (UPSTREAM[index] * INPUT[column]
                + SECOND_UPSTREAM[index] * SECOND_INPUT[column])
                / 2.0;
            checks.push(check(
                &format!("weight-gradient-{index}-{column}"),
                slot,
                expected,
                true,
            ));
        }
    }
    cases.push(case("weight-gradient-batch-mean", "weight-gradient", schedule, checks));
    Ok(cases)
}

fn activation_cases() -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    for kind in ActivationDerivative::ALL {
        let mut schedule = Schedule::new();
        let mut checks = Vec::new();
        for (probe, upstream) in probes(kind).into_iter().zip(UPSTREAM_PROBES) {
            let input = schedule.scalar(probe)?;
            let gradient = schedule.scalar(upstream)?;
            let slot = kind.apply(&mut schedule, input, gradient)?;
            let expected = upstream * derivative(kind, probe);
            checks.push(check(
                &format!("at-{probe}"),
                slot,
                expected,
                kind == ActivationDerivative::Relu,
            ));
        }
        cases.push(case(kind.name(), "activation", schedule, checks));
    }
    Ok(cases)
}

fn update_cases() -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    for (index, rule) in rules(1).into_iter().enumerate() {
        let mut schedule = Schedule::new();
        let mut checks = Vec::new();
        let mut state = Moments {
            parameter: schedule.scalar(PARAMETER)?,
            gradient: schedule.scalar(GRADIENTS[0])?,
            first: schedule.scalar(0.0)?,
            second: schedule.scalar(0.0)?,
            maximum: schedule.scalar(0.0)?,
        };
        let mut reference = Reference {
            parameter: PARAMETER,
            ..Reference::default()
        };
        let exact = dyadic(rule);
        for step in 1..=2_u32 {
            let stepped = rules(step)[index];
            state = stepped.apply(&mut schedule, state)?;
            let gradient = GRADIENTS[usize::try_from(step)? - 1];
            reference = advance(stepped, reference, gradient);
            checks.push(check(
                &format!("parameter-step-{step}"),
                state.parameter,
                reference.parameter,
                exact,
            ));
            if step == 1 {
                state.gradient = schedule.scalar(GRADIENTS[1])?;
            }
        }
        checks.push(check("first-moment", state.first, reference.first, exact));
        checks.push(check(
            "second-moment",
            state.second,
            reference.second,
            exact,
        ));
        // The running maximum separates AMSGrad from Adam, and every other
        // rule leaves the slot at the value the upload publishes.
        checks.push(check(
            "peak-second-moment",
            state.maximum,
            reference.maximum,
            exact,
        ));
        cases.push(case(rule.name(), "update", schedule, checks));
    }
    Ok(cases)
}

fn vector_cases() -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    // One command scales four gradient lanes by the step size.
    let mut schedule = Schedule::new();
    let gradient = schedule.vector(LANE_GRADIENT)?;
    let scaled = schedule.unary(gradient, Operation::Multiply(RATE))?;
    let checks = LANE_GRADIENT
        .iter()
        .enumerate()
        .map(|(lane, value)| {
            lane_check(&format!("lane-{lane}"), scaled, lane, value * RATE, true)
        })
        .collect();
    cases.push(case("vector-scaled-gradient", "vector", schedule, checks));

    // One command shrinks four parameter lanes by the decoupled decay factor.
    let mut schedule = Schedule::new();
    let parameter = schedule.vector(LANE_PARAMETER)?;
    let factor = 1.0 - RATE * DECAY;
    let shrunk = schedule.unary(parameter, Operation::Multiply(factor))?;
    let checks = LANE_PARAMETER
        .iter()
        .enumerate()
        .map(|(lane, value)| {
            lane_check(&format!("lane-{lane}"), shrunk, lane, value * factor, true)
        })
        .collect();
    cases.push(case("vector-decoupled-decay", "vector", schedule, checks));

    // Two commands clip four gradient lanes into a symmetric band.
    let mut schedule = Schedule::new();
    let gradient = schedule.vector(LANE_GRADIENT)?;
    let capped = schedule.unary(gradient, Operation::Minimum(CLIP))?;
    let clipped = schedule.unary(capped, Operation::Maximum(-CLIP))?;
    let checks = LANE_GRADIENT
        .iter()
        .enumerate()
        .map(|(lane, value)| {
            lane_check(
                &format!("lane-{lane}"),
                clipped,
                lane,
                value.clamp(-CLIP, CLIP),
                true,
            )
        })
        .collect();
    cases.push(case("vector-gradient-clip", "vector", schedule, checks));

    // One fused command carries a whole SGD step over four lanes.
    let mut schedule = Schedule::new();
    let gradient = schedule.vector(LANE_GRADIENT)?;
    let stepped = schedule.unary(
        gradient,
        Operation::MultiplyAdd {
            multiplier: -RATE,
            bias: PARAMETER,
        },
    )?;
    let checks = LANE_GRADIENT
        .iter()
        .enumerate()
        .map(|(lane, value)| {
            lane_check(
                &format!("lane-{lane}"),
                stepped,
                lane,
                PARAMETER - RATE * value,
                true,
            )
        })
        .collect();
    cases.push(case("vector-fused-step", "vector", schedule, checks));

    // Two commands clip four gradient lanes against device-resident bounds,
    // so a bound the accelerator computes reaches every lane.
    let mut schedule = Schedule::new();
    let gradient = schedule.vector(LANE_GRADIENT)?;
    let ceiling = schedule.scalar(CLIP)?;
    let floor = schedule.scalar(-CLIP)?;
    let capped = schedule.combine(gradient, ceiling, Combine::Minimum)?;
    let bounded = schedule.combine(capped, floor, Combine::Maximum)?;
    let checks = LANE_GRADIENT
        .iter()
        .enumerate()
        .map(|(lane, value)| {
            lane_check(
                &format!("lane-{lane}"),
                bounded,
                lane,
                value.clamp(-CLIP, CLIP),
                true,
            )
        })
        .collect();
    cases.push(case(
        "vector-device-resident-clip",
        "vector",
        schedule,
        checks,
    ));
    Ok(cases)
}

fn step_cases() -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    // One whole step: DPE forward with a seeded bias, then every gradient and
    // every update through the vector cluster.
    let mut schedule = Schedule::new();
    let mut checks = Vec::new();
    let tile_input = schedule.bf16_input(&row(&INPUT)?)?;
    let outputs = forward(&WEIGHTS, &BIAS, &INPUT);
    let mut output_slots = Vec::new();
    for (index, weight_row) in WEIGHTS.iter().enumerate() {
        let slot =
            schedule.tile_product(tile_input, &row(weight_row)?, BIAS[index])?;
        checks.push(check(&format!("output-{index}"), slot, outputs[index], true));
        output_slots.push(slot);
    }
    let inputs: Vec<Slot> = INPUT
        .iter()
        .map(|value| schedule.scalar(*value))
        .collect::<Result<_, _>>()?;
    let weight_slots: Vec<Vec<Slot>> = WEIGHTS
        .iter()
        .map(|weight_row| {
            weight_row
                .iter()
                .map(|value| schedule.scalar(*value))
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<_, _>>()?;
    let bias_slots: Vec<Slot> = BIAS
        .iter()
        .map(|value| schedule.scalar(*value))
        .collect::<Result<_, _>>()?;
    let (next_weights, next_bias, _) = reference_step(&WEIGHTS, &BIAS, RATE);
    let mut residual_slots = Vec::new();
    for (index, output) in output_slots.iter().enumerate() {
        let target = schedule.scalar(TARGET[index])?;
        let residual = schedule.combine(*output, target, Combine::Subtract)?;
        checks.push(check(
            &format!("residual-{index}"),
            residual,
            outputs[index] - TARGET[index],
            true,
        ));
        residual_slots.push(residual);
    }
    for (index, residual) in residual_slots.iter().enumerate() {
        let gradient = outputs[index] - TARGET[index];
        for (column, input) in inputs.iter().enumerate() {
            let weight_gradient =
                schedule.combine(*residual, *input, Combine::Multiply)?;
            checks.push(check(
                &format!("weight-gradient-{index}-{column}"),
                weight_gradient,
                gradient * INPUT[column],
                true,
            ));
            let step =
                schedule.unary(weight_gradient, Operation::Multiply(RATE))?;
            let updated = schedule.combine(
                weight_slots[index][column],
                step,
                Combine::Subtract,
            )?;
            checks.push(check(
                &format!("updated-weight-{index}-{column}"),
                updated,
                next_weights[index][column],
                true,
            ));
        }
        let bias_gradient = schedule.unary(*residual, Operation::Add(0.0))?;
        checks.push(check(
            &format!("bias-gradient-{index}"),
            bias_gradient,
            gradient,
            true,
        ));
        let step = schedule.unary(bias_gradient, Operation::Multiply(RATE))?;
        let updated =
            schedule.combine(bias_slots[index], step, Combine::Subtract)?;
        checks.push(check(
            &format!("updated-bias-{index}"),
            updated,
            next_bias[index],
            true,
        ));
    }
    for column in 0..INPUT.len() {
        let mut total = schedule.combine(
            weight_slots[0][column],
            residual_slots[0],
            Combine::Multiply,
        )?;
        for index in 1..residual_slots.len() {
            let product = schedule.combine(
                weight_slots[index][column],
                residual_slots[index],
                Combine::Multiply,
            )?;
            total = schedule.combine(total, product, Combine::Add)?;
        }
        let expected: f32 = (0..WEIGHTS.len())
            .map(|index| {
                WEIGHTS[index][column] * (outputs[index] - TARGET[index])
            })
            .sum();
        checks.push(check(
            &format!("input-gradient-{column}"),
            total,
            expected,
            true,
        ));
    }
    cases.push(case("full-training-step", "step", schedule, checks));

    // Two whole steps in the vector cluster, with the loss recomputed from the
    // parameters each step leaves behind.
    let mut schedule = Schedule::new();
    let mut checks = Vec::new();
    let inputs: Vec<Slot> = INPUT
        .iter()
        .map(|value| schedule.scalar(*value))
        .collect::<Result<_, _>>()?;
    let targets: Vec<Slot> = TARGET
        .iter()
        .map(|value| schedule.scalar(*value))
        .collect::<Result<_, _>>()?;
    let mut dense = Dense {
        weights: WEIGHTS
            .iter()
            .map(|weight_row| {
                weight_row
                    .iter()
                    .map(|value| schedule.scalar(*value))
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<_, _>>()?,
        bias: BIAS
            .iter()
            .map(|value| schedule.scalar(*value))
            .collect::<Result<_, _>>()?,
    };
    let mut weights = WEIGHTS;
    let mut bias = BIAS;
    let mut losses = Vec::new();
    for step in 1..=2_u32 {
        let (next, loss) =
            vector_step(&mut schedule, &dense, &inputs, &targets, SMALL_RATE)?;
        let (next_weights, next_bias, value) =
            reference_step(&weights, &bias, SMALL_RATE);
        checks.push(check(
            &format!("loss-before-step-{step}"),
            loss,
            value,
            step == 1,
        ));
        losses.push(value);
        dense = next;
        weights = next_weights;
        bias = next_bias;
    }
    let (_, final_loss) =
        vector_step(&mut schedule, &dense, &inputs, &targets, SMALL_RATE)?;
    let (_, _, value) = reference_step(&weights, &bias, SMALL_RATE);
    checks.push(check("loss-after-two-steps", final_loss, value, false));
    losses.push(value);
    for (index, weight_row) in dense.weights.iter().enumerate() {
        for (column, slot) in weight_row.iter().enumerate() {
            checks.push(check(
                &format!("weight-{index}-{column}"),
                *slot,
                weights[index][column],
                false,
            ));
        }
        checks.push(check(
            &format!("bias-{index}"),
            dense.bias[index],
            bias[index],
            false,
        ));
    }
    if losses.windows(2).any(|pair| pair[1] >= pair[0]) {
        return Err(
            "the probed reference must lower the loss each step".into()
        );
    }
    // The three recorded loss values must fall on the accelerator readback,
    // so the decrease rests on the observed values.
    cases.push(Case {
        name: "two-step-loss-decrease".to_owned(),
        family: "step",
        schedule,
        checks,
        descending: vec![0, 1, 2],
    });
    Ok(cases)
}

/// Reference value and gradient of one loss, written directly from its
/// published definition and independent of the schedule the device runs.
fn loss_reference(
    kind: Loss,
    outputs: &[f32; 4],
    targets: &[f32; 4],
) -> (f32, [f32; 4]) {
    let count = 4.0_f32;
    let mut gradients = [0.0_f32; 4];
    let mut value = 0.0_f32;
    match kind {
        Loss::SquaredError => {
            for (index, gradient) in gradients.iter_mut().enumerate() {
                let residual = outputs[index] - targets[index];
                value += residual * residual;
                *gradient = 2.0 * residual / count;
            }
            value /= count;
        }
        Loss::AbsoluteError => {
            for (index, gradient) in gradients.iter_mut().enumerate() {
                let residual = outputs[index] - targets[index];
                value += residual.abs();
                *gradient = residual.signum() / count;
            }
            value /= count;
        }
        Loss::Huber { delta } => {
            for (index, gradient) in gradients.iter_mut().enumerate() {
                let residual = outputs[index] - targets[index];
                let magnitude = residual.abs();
                value += if magnitude <= delta {
                    0.5 * residual * residual
                } else {
                    delta * (magnitude - 0.5 * delta)
                };
                *gradient = residual.clamp(-delta, delta) / count;
            }
            value /= count;
        }
        Loss::SoftmaxCrossEntropy => {
            let peak = outputs.iter().fold(f32::NEG_INFINITY, |a, b| a.max(*b));
            let exponentials: Vec<f32> =
                outputs.iter().map(|value| (value - peak).exp()).collect();
            let total: f32 = exponentials.iter().sum();
            for (index, gradient) in gradients.iter_mut().enumerate() {
                let probability = exponentials[index] / total;
                value -= targets[index] * probability.ln();
                *gradient = probability - targets[index];
            }
        }
    }
    (value, gradients)
}

/// Losses whose probed fixture stays on the exact dyadic grid.
fn dyadic_loss(kind: Loss) -> bool {
    !matches!(kind, Loss::SoftmaxCrossEntropy)
}

fn loss_cases() -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    for kind in Loss::ALL {
        let mut schedule = Schedule::new();
        let mut checks = Vec::new();
        let (outputs, targets) = if kind == Loss::SoftmaxCrossEntropy {
            (LOGITS, ONE_HOT)
        } else {
            (LOSS_OUTPUT, LOSS_TARGET)
        };
        let output_slots: Vec<Slot> = outputs
            .iter()
            .map(|value| schedule.scalar(*value))
            .collect::<Result<_, _>>()?;
        let target_slots: Vec<Slot> = targets
            .iter()
            .map(|value| schedule.scalar(*value))
            .collect::<Result<_, _>>()?;
        let (loss, gradients) =
            kind.gradient(&mut schedule, &output_slots, &target_slots)?;
        let (expected_loss, expected_gradients) =
            loss_reference(kind, &outputs, &targets);
        let exact = dyadic_loss(kind);
        checks.push(check("loss", loss, expected_loss, exact));
        for (index, slot) in gradients.iter().enumerate() {
            checks.push(check(
                &format!("gradient-{index}"),
                *slot,
                expected_gradients[index],
                exact,
            ));
        }
        cases.push(case(kind.name(), "loss", schedule, checks));
    }
    Ok(cases)
}

/// Reference Euclidean norm, clip scale and clipped gradients.
fn norm_reference(gradients: &[f32; 4], limit: f32) -> (f32, f32, [f32; 4]) {
    let norm = gradients
        .iter()
        .map(|value| value * value)
        .sum::<f32>()
        .sqrt();
    let scale = (limit / norm).min(1.0);
    let mut clipped = [0.0_f32; 4];
    for (slot, value) in clipped.iter_mut().zip(gradients) {
        *slot = value * scale;
    }
    (norm, scale, clipped)
}

fn norm_cases() -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    for (name, gradients) in [
        ("gradient-global-norm-clip", NORM_GRADIENT),
        ("gradient-norm-passthrough", SMALL_GRADIENT),
    ] {
        let mut schedule = Schedule::new();
        let mut checks = Vec::new();
        let slots: Vec<Slot> = gradients
            .iter()
            .map(|value| schedule.scalar(*value))
            .collect::<Result<_, _>>()?;
        let clip = global_norm_clip(&mut schedule, &slots, NORM_LIMIT)?;
        let (norm, scale, clipped) = norm_reference(&gradients, NORM_LIMIT);
        checks.push(check("norm", clip.norm, norm, true));
        checks.push(check("scale", clip.scale, scale, true));
        for (index, slot) in clip.gradients.iter().enumerate() {
            checks.push(check(
                &format!("clipped-{index}"),
                *slot,
                clipped[index],
                true,
            ));
        }
        cases.push(case(name, "norm", schedule, checks));
    }
    Ok(cases)
}

/// Reference rate one schedule reaches at `step`.
fn rate_reference(kind: RateSchedule, base: f32, step: u32) -> f32 {
    let index = f32::from(
        u16::try_from(step).expect("the probed step index fits a halfword"),
    );
    match kind {
        RateSchedule::StepDecay { gamma } => {
            let mut rate = base;
            for _ in 0..step {
                rate *= gamma;
            }
            rate
        }
        RateSchedule::ExponentialDecay { lambda } => {
            let factor = (-lambda).exp();
            let mut rate = base;
            for _ in 0..step {
                rate *= factor;
            }
            rate
        }
        RateSchedule::CosineDecay { period } => {
            base * 0.5
                * (1.0 + (core::f32::consts::PI * index / period).cos())
        }
    }
}

fn schedule_cases() -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    for kind in RateSchedule::ALL {
        let mut schedule = Schedule::new();
        let mut checks = Vec::new();
        let base = schedule.scalar(RATE)?;
        let gradient = schedule.scalar(GRADIENTS[0])?;
        let mut parameter = schedule.scalar(PARAMETER)?;
        let exact = matches!(kind, RateSchedule::StepDecay { .. });
        let mut expected = PARAMETER;
        for step in 0..RATE_STEPS {
            let rate = kind.rate(&mut schedule, base, step)?;
            // The step size reaches the update as a device-resident operand,
            // so the schedule stays on the accelerator across steps.
            let delta = schedule.combine(gradient, rate, Combine::Multiply)?;
            parameter =
                schedule.combine(parameter, delta, Combine::Subtract)?;
            let value = rate_reference(kind, RATE, step);
            expected -= value * GRADIENTS[0];
            checks.push(check(&format!("rate-{step}"), rate, value, exact));
            checks.push(check(
                &format!("parameter-{step}"),
                parameter,
                expected,
                exact,
            ));
        }
        cases.push(case(kind.name(), "schedule", schedule, checks));
    }
    Ok(cases)
}

/// Reference forward and backward pass of the two-layer fixture network.
struct Chain {
    preactivation: [f32; 2],
    hidden: [f32; 2],
    output: [f32; 2],
    residual: [f32; 2],
    hidden_gradient: [f32; 2],
    preactivation_gradient: [f32; 2],
    second_weight_gradient: [[f32; 2]; 2],
    first_weight_gradient: [[f32; 4]; 2],
    input_gradient: [f32; 4],
}

/// Reference chain rule over dense, rectifier and dense, written from the
/// definitions and independent of the schedule the device runs.
fn chain_reference() -> Chain {
    let mut preactivation = HIDDEN_BIAS;
    for (value, weight_row) in preactivation.iter_mut().zip(&HIDDEN_WEIGHTS) {
        for (weight, element) in weight_row.iter().zip(&INPUT) {
            *value += weight * element;
        }
    }
    let mut hidden = [0.0_f32; 2];
    for (value, source) in hidden.iter_mut().zip(preactivation) {
        *value = source.max(0.0);
    }
    let mut output = SECOND_BIAS;
    for (value, weight_row) in output.iter_mut().zip(&SECOND_WEIGHTS) {
        for (weight, element) in weight_row.iter().zip(&hidden) {
            *value += weight * element;
        }
    }
    let mut residual = [0.0_f32; 2];
    for (value, (out, target)) in
        residual.iter_mut().zip(output.iter().zip(TARGET))
    {
        *value = out - target;
    }
    let mut hidden_gradient = [0.0_f32; 2];
    for (column, value) in hidden_gradient.iter_mut().enumerate() {
        for (weight_row, gradient) in SECOND_WEIGHTS.iter().zip(residual) {
            *value += weight_row[column] * gradient;
        }
    }
    let mut preactivation_gradient = [0.0_f32; 2];
    for (index, value) in preactivation_gradient.iter_mut().enumerate() {
        let slope = f32::from(u8::from(preactivation[index] > 0.0));
        *value = hidden_gradient[index] * slope;
    }
    let mut second_weight_gradient = [[0.0_f32; 2]; 2];
    for (index, weight_row) in second_weight_gradient.iter_mut().enumerate() {
        for (column, value) in weight_row.iter_mut().enumerate() {
            *value = residual[index] * hidden[column];
        }
    }
    let mut first_weight_gradient = [[0.0_f32; 4]; 2];
    for (index, weight_row) in first_weight_gradient.iter_mut().enumerate() {
        for (column, value) in weight_row.iter_mut().enumerate() {
            *value = preactivation_gradient[index] * INPUT[column];
        }
    }
    let mut input_gradient = [0.0_f32; 4];
    for (column, value) in input_gradient.iter_mut().enumerate() {
        for (index, weight_row) in HIDDEN_WEIGHTS.iter().enumerate() {
            *value += preactivation_gradient[index] * weight_row[column];
        }
    }
    Chain {
        preactivation,
        hidden,
        output,
        residual,
        hidden_gradient,
        preactivation_gradient,
        second_weight_gradient,
        first_weight_gradient,
        input_gradient,
    }
}

fn chain_cases() -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    // Dense, rectifier and dense, with the chain rule carried all the way back
    // to the layer input through the rectifier derivative.
    let mut schedule = Schedule::new();
    let mut checks = Vec::new();
    let model = chain_reference();
    let tile_input = schedule.bf16_input(&row(&INPUT)?)?;
    let mut preactivation = Vec::new();
    for (index, weight_row) in HIDDEN_WEIGHTS.iter().enumerate() {
        let slot =
            schedule.tile_product(tile_input, &row(weight_row)?, HIDDEN_BIAS[index])?;
        checks.push(check(
            &format!("preactivation-{index}"),
            slot,
            model.preactivation[index],
            true,
        ));
        preactivation.push(slot);
    }
    let mut hidden = Vec::new();
    for (index, slot) in preactivation.iter().enumerate() {
        let rectified = schedule.unary(*slot, Operation::Maximum(0.0))?;
        checks.push(check(
            &format!("hidden-{index}"),
            rectified,
            model.hidden[index],
            true,
        ));
        hidden.push(rectified);
    }
    let second_weights: Vec<Vec<Slot>> = SECOND_WEIGHTS
        .iter()
        .map(|weight_row| {
            weight_row
                .iter()
                .map(|value| schedule.scalar(*value))
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<_, _>>()?;
    let mut residual = Vec::new();
    for (index, weight_row) in second_weights.iter().enumerate() {
        let mut products = Vec::new();
        for (weight, activation) in weight_row.iter().zip(&hidden) {
            products.push(schedule.combine(
                *weight,
                *activation,
                Combine::Multiply,
            )?);
        }
        let total = schedule.sum(&products)?;
        let bias = schedule.scalar(SECOND_BIAS[index])?;
        let output = schedule.combine(total, bias, Combine::Add)?;
        checks.push(check(
            &format!("output-{index}"),
            output,
            model.output[index],
            true,
        ));
        let target = schedule.scalar(TARGET[index])?;
        let difference =
            schedule.combine(output, target, Combine::Subtract)?;
        checks.push(check(
            &format!("residual-{index}"),
            difference,
            model.residual[index],
            true,
        ));
        residual.push(difference);
    }
    let mut hidden_gradient = Vec::new();
    for column in 0..hidden.len() {
        let mut products = Vec::new();
        for (index, weight_row) in second_weights.iter().enumerate() {
            products.push(schedule.combine(
                weight_row[column],
                residual[index],
                Combine::Multiply,
            )?);
        }
        let total = schedule.sum(&products)?;
        checks.push(check(
            &format!("hidden-gradient-{column}"),
            total,
            model.hidden_gradient[column],
            true,
        ));
        hidden_gradient.push(total);
    }
    let mut preactivation_gradient = Vec::new();
    for (index, slot) in preactivation.iter().enumerate() {
        let gradient = ActivationDerivative::Relu.apply(
            &mut schedule,
            *slot,
            hidden_gradient[index],
        )?;
        checks.push(check(
            &format!("preactivation-gradient-{index}"),
            gradient,
            model.preactivation_gradient[index],
            true,
        ));
        preactivation_gradient.push(gradient);
    }
    for (index, weight_row) in SECOND_WEIGHTS.iter().enumerate() {
        for column in 0..weight_row.len() {
            let gradient = schedule.combine(
                residual[index],
                hidden[column],
                Combine::Multiply,
            )?;
            checks.push(check(
                &format!("second-weight-gradient-{index}-{column}"),
                gradient,
                model.second_weight_gradient[index][column],
                true,
            ));
        }
        let bias_gradient =
            schedule.unary(residual[index], Operation::Add(0.0))?;
        checks.push(check(
            &format!("second-bias-gradient-{index}"),
            bias_gradient,
            model.residual[index],
            true,
        ));
    }
    let inputs: Vec<Slot> = INPUT
        .iter()
        .map(|value| schedule.scalar(*value))
        .collect::<Result<_, _>>()?;
    for index in 0..HIDDEN_WEIGHTS.len() {
        for (column, input) in inputs.iter().enumerate() {
            let gradient = schedule.combine(
                preactivation_gradient[index],
                *input,
                Combine::Multiply,
            )?;
            checks.push(check(
                &format!("first-weight-gradient-{index}-{column}"),
                gradient,
                model.first_weight_gradient[index][column],
                true,
            ));
        }
        let bias_gradient = schedule
            .unary(preactivation_gradient[index], Operation::Add(0.0))?;
        checks.push(check(
            &format!("first-bias-gradient-{index}"),
            bias_gradient,
            model.preactivation_gradient[index],
            true,
        ));
    }
    for column in 0..INPUT.len() {
        let mut products = Vec::new();
        for (index, weight_row) in HIDDEN_WEIGHTS.iter().enumerate() {
            let weight = schedule.scalar(weight_row[column])?;
            products.push(schedule.combine(
                weight,
                preactivation_gradient[index],
                Combine::Multiply,
            )?);
        }
        let total = schedule.sum(&products)?;
        checks.push(check(
            &format!("input-gradient-{column}"),
            total,
            model.input_gradient[column],
            true,
        ));
    }
    cases.push(case("hidden-activation-chain", "chain", schedule, checks));

    // Two micro-batches accumulate one gradient, and one step follows.
    let mut schedule = Schedule::new();
    let mut checks = Vec::new();
    let first_inputs: Vec<Slot> = INPUT
        .iter()
        .map(|value| schedule.scalar(*value))
        .collect::<Result<_, _>>()?;
    let second_inputs: Vec<Slot> = SECOND_INPUT
        .iter()
        .map(|value| schedule.scalar(*value))
        .collect::<Result<_, _>>()?;
    for index in 0..UPSTREAM.len() {
        let first = schedule.scalar(UPSTREAM[index])?;
        let second = schedule.scalar(SECOND_UPSTREAM[index])?;
        for column in 0..INPUT.len() {
            let left = schedule.combine(
                first,
                first_inputs[column],
                Combine::Multiply,
            )?;
            let right = schedule.combine(
                second,
                second_inputs[column],
                Combine::Multiply,
            )?;
            let total = schedule.combine(left, right, Combine::Add)?;
            let mean = schedule.unary(total, Operation::Divide(2.0))?;
            let expected = (UPSTREAM[index] * INPUT[column]
                + SECOND_UPSTREAM[index] * SECOND_INPUT[column])
                / 2.0;
            checks.push(check(
                &format!("accumulated-weight-gradient-{index}-{column}"),
                mean,
                expected,
                true,
            ));
            let weight = schedule.scalar(WEIGHTS[index][column])?;
            let step = schedule.unary(mean, Operation::Multiply(RATE))?;
            let updated =
                schedule.combine(weight, step, Combine::Subtract)?;
            checks.push(check(
                &format!("updated-weight-{index}-{column}"),
                updated,
                WEIGHTS[index][column] - RATE * expected,
                true,
            ));
        }
        let total = schedule.combine(first, second, Combine::Add)?;
        let mean = schedule.unary(total, Operation::Divide(2.0))?;
        let expected = (UPSTREAM[index] + SECOND_UPSTREAM[index]) / 2.0;
        checks.push(check(
            &format!("accumulated-bias-gradient-{index}"),
            mean,
            expected,
            true,
        ));
        let bias = schedule.scalar(BIAS[index])?;
        let step = schedule.unary(mean, Operation::Multiply(RATE))?;
        let updated = schedule.combine(bias, step, Combine::Subtract)?;
        checks.push(check(
            &format!("updated-bias-{index}"),
            updated,
            BIAS[index] - RATE * expected,
            true,
        ));
    }
    cases.push(case(
        "micro-batch-gradient-accumulation",
        "chain",
        schedule,
        checks,
    ));
    Ok(cases)
}

/// Every enumerated mode, built before the session opens.
fn enumerate() -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = matrix_cases()?;
    cases.extend(bias_cases()?);
    cases.extend(weight_gradient_cases()?);
    cases.extend(loss_cases()?);
    cases.extend(norm_cases()?);
    cases.extend(activation_cases()?);
    cases.extend(update_cases()?);
    cases.extend(schedule_cases()?);
    cases.extend(vector_cases()?);
    cases.extend(chain_cases()?);
    cases.extend(step_cases()?);
    Ok(cases)
}

/// Whether the observed values at the listed positions fall strictly, in the
/// order the case lists them. An empty list holds.
fn descends(positions: &[usize], observed: &[f32]) -> bool {
    let mut values = Vec::with_capacity(positions.len());
    for position in positions {
        match observed.get(*position) {
            Some(value) if value.is_finite() => values.push(*value),
            _ => return false,
        }
    }
    values.windows(2).all(|pair| pair[1] < pair[0])
}

/// Upload one schedule, launch every chunk in order and read the window back.
fn run(
    session: &mut Session,
    schedule: &Schedule,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let values = schedule.values().to_vec();
    let weights = schedule.weight_image().to_vec();
    let mut readback = vec![0_u8; values.len()];
    let mut uploads: Vec<(u64, &[u8])> = vec![(training::WINDOW, &values)];
    if !weights.is_empty() {
        uploads.push((training::WEIGHT_BASE, &weights));
    }
    for (index, chunk) in schedule.chunks().enumerate() {
        let staged: &[(u64, &[u8])] = if index == 0 { &uploads } else { &[] };
        // SAFETY: every kernel comes from this crate's encoders, exits through
        // the pinned firmware coroutine, and reaches only the probe window.
        unsafe {
            session.execute_task(
                chunk,
                staged,
                training::WINDOW,
                &mut readback,
            )?;
        }
    }
    Ok(readback)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: rngd-training-probe CHIP BOOT FIRMWARE".into());
    }
    let chip: u8 = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let cases = enumerate()?;
    let kernels: usize =
        cases.iter().map(|entry| entry.schedule.operations()).sum();
    let values: usize = cases.iter().map(|entry| entry.checks.len()).sum();
    eprintln!(
        "enumerating {} training modes over {kernels} kernels and \
         {values} checked values",
        cases.len()
    );
    let mut session = open(chip, &boot, &firmware)?;
    let mut failures = 0_u32;
    for case in &cases {
        let chunk_bytes: Vec<usize> =
            case.schedule.chunks().map(<[u8]>::len).collect();
        let mut line = serde_json::json!({
            "case": case.name,
            "family": case.family,
            "window": format!("{:#x}", training::WINDOW),
            "operations": case.schedule.operations(),
            "weight_tiles": case.schedule.tiles(),
            "value_bytes": case.schedule.values().len(),
            "chunk_bytes": chunk_bytes,
        });
        match run(&mut session, &case.schedule) {
            Ok(readback) => {
                let mut rows = Vec::with_capacity(case.checks.len());
                let mut observations = Vec::with_capacity(case.checks.len());
                let mut matched = true;
                for probe in &case.checks {
                    // A readback shorter than the window answers as a value,
                    // so one short case leaves the rest of the run standing.
                    let observed = case
                        .schedule
                        .lanes(&readback, probe.slot)
                        .map_or(f32::NAN, |lanes| lanes[probe.lane]);
                    let allowed = if probe.exact {
                        0.0
                    } else {
                        TOLERANCE * (1.0 + probe.expected.abs())
                    };
                    let agrees = observed.is_finite()
                        && (observed - probe.expected).abs() <= allowed;
                    matched = matched && agrees;
                    observations.push(observed);
                    rows.push(serde_json::json!({
                        "label": probe.label,
                        "slot": probe.slot.index(),
                        "lane": probe.lane,
                        "expected": probe.expected,
                        "observed": observed,
                        "exact": probe.exact,
                        "matches": agrees,
                    }));
                }
                let falls = descends(&case.descending, &observations);
                let labels: Vec<&str> = case
                    .descending
                    .iter()
                    .filter_map(|index| case.checks.get(*index))
                    .map(|probe| probe.label.as_str())
                    .collect();
                matched = matched && falls;
                line["checks"] = serde_json::json!(rows);
                line["descending_labels"] = serde_json::json!(labels);
                line["descending_holds"] = serde_json::json!(falls);
                line["matches_model"] = serde_json::json!(matched);
                failures += u32::from(!matched);
            }
            Err(error) => {
                line["error"] = serde_json::json!(error.to_string());
                line["matches_model"] = serde_json::json!(false);
                failures += 1;
            }
        }
        let clean = line.get("error").is_none();
        println!("{line}");
        if !clean {
            // A kernel the controller holds occupies the queue, so the chip
            // reboots before the next mode publishes its schedule.
            drop(session);
            session = open(chip, &boot, &firmware)?;
        }
    }
    eprintln!("enumerated {} training modes", cases.len());
    if failures > 0 {
        return Err(
            format!("{failures} training modes miss their model").into()
        );
    }
    Ok(())
}
