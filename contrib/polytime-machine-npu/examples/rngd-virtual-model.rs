//! One synthetic signal-classification model: DPE projection, spectral
//! features, nonlinear features, a trained sparse head, and final class
//! probabilities. All forward/update arithmetic runs on RNGD. This does not
//! claim full ISA coverage.
use polytime_machine_npu::arch::furiosa::rngd::{
    compute::{Binary, Program, Value},
    dot,
    float::Operation,
    runtime::Session,
};
use std::{error::Error, path::Path, time::Duration};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
const ROWS: [usize; 5] = [0, 2, 4, 6, 8];
const COLS: [usize; 8] = [0, 3, 1, 4, 2, 5, 6, 7];
fn loss(p: &mut Program, prediction: &[Value]) -> Result<Value> {
    let mut loss = p.constant(0.0)?;
    for (&value, target) in prediction.iter().zip([0.25, -0.5, 0.75, -0.25]) {
        let error = p.unary(value, Operation::Subtract(target))?;
        let square = p.binary(error, error, Binary::Multiply)?;
        loss = p.binary(loss, square, Binary::Add)?;
    }
    Ok(p.unary(loss, Operation::Divide(4.0))?)
}
fn model() -> Result<(Program, Vec<f32>)> {
    let mut p = Program::new();
    let input: Vec<_> = (0..8)
        .map(|_| p.input())
        .collect::<std::result::Result<_, _>>()?;
    let zero = p.constant(0.0)?;
    let complex: Vec<_> = input.iter().map(|&x| (x, zero)).collect();
    let spectrum = p.fft(&complex, false)?;
    let restored = p.fft(&spectrum, true)?;
    let mut features = Vec::new();
    for (&(re, im), &(time, _)) in spectrum.iter().zip(&restored) {
        let rr = p.binary(re, re, Binary::Multiply)?;
        let ii = p.binary(im, im, Binary::Multiply)?;
        let energy = p.binary(rr, ii, Binary::Add)?;
        let energy = p.unary(energy, Operation::Add(1.25))?;
        let log = p.unary(energy, Operation::Log)?;
        let root = p.unary(log, Operation::Sqrt)?;
        let bounded = p.unary(root, Operation::Tanh)?;
        let g = p.gelu(bounded)?;
        let m = p.mish(g)?;
        let activated = p.silu(m)?;
        let phase = p.unary(time, Operation::Sin)?;
        let phase = p.unary(phase, Operation::Cos)?;
        let attenuated = p.unary(root, Operation::NegExp)?;
        let mix = p.binary(phase, attenuated, Binary::Multiply)?;
        let feature = p.binary(activated, mix, Binary::Add)?;
        features.push(p.unary(
            feature,
            Operation::MultiplyAdd {
                multiplier: 0.125,
                bias: 0.0625,
            },
        )?);
    }
    let initial = vec![0.125, -0.25, 0.375, -0.125, 0.25, 0.125, -0.375, 0.5];
    let mut weights: Vec<_> = initial
        .iter()
        .map(|&v| p.constant(v))
        .collect::<std::result::Result<_, _>>()?;
    for _ in 0..2 {
        let prediction = p.csr_matvec(&ROWS, &COLS, &weights, &features)?;
        let objective = loss(&mut p, &prediction)?;
        weights = p.sgd(objective, &weights, 0.125)?;
    }
    let logits = p.csr_matvec(&ROWS, &COLS, &weights, &features)?;
    let objective = loss(&mut p, &logits)?;
    let probabilities = p.softmax(&logits)?;
    let mut outputs = logits;
    outputs.extend(probabilities);
    outputs.extend(weights);
    outputs.push(objective);
    p.outputs(&outputs)?;
    Ok((p, initial))
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if !((args.len() == 2 && args[0] == "--emit") || args.len() == 3) {
        return Err(
            "usage: rngd-virtual-model --emit DIRECTORY | CHIP BOOT FIRMWARE"
                .into(),
        );
    }
    let input: [f32; 16] = std::array::from_fn(|j| {
        (f32::from(u16::try_from(j % 5).unwrap()) - 2.0) / 4.0
    });
    let weights: [[f32; 16]; 8] = std::array::from_fn(|r| {
        std::array::from_fn(|j| {
            (f32::from(u16::try_from((r + 2 * j) % 7).unwrap()) - 3.0) / 8.0
        })
    });
    let input_bytes: Vec<_> = input
        .iter()
        .flat_map(|v| u16::try_from(v.to_bits() >> 16).unwrap().to_le_bytes())
        .collect();
    let packed = dot::pack_weights(
        &weights
            .map(|row| row.map(|v| u16::try_from(v.to_bits() >> 16).unwrap())),
    );
    let dot_code = dot::task(0xc010300000, 0xc010600000, 0xc010400000)?;
    let (program, initial) = model()?;
    let metadata = serde_json::json!({"name":"spectral-sparse-trained-classifier", "input":input,"projection_weights":weights,"initial_sparse_weights":initial,"row_offsets":ROWS,"columns":COLS,"targets":[0.25,-0.5,0.75,-0.25],"training_steps":2,"learning_rate":0.125,"output_offsets":program.output_offsets(),"operations":program.operations(),"output_order":"4 logits, 4 probabilities, 8 updated sparse weights, final loss","all_hardware_isa_covered":false});
    if args[0] == "--emit" {
        let root = Path::new(&args[1]);
        std::fs::create_dir_all(root)?;
        std::fs::write(
            root.join("model.json"),
            serde_json::to_vec_pretty(&metadata)?,
        )?;
        std::fs::write(root.join("projection.bin"), dot_code)?;
        std::fs::write(
            root.join("initial.bin"),
            program.initial_bytes(&[0.0; 8])?,
        )?;
        for (i, chunk) in program.chunks().enumerate() {
            std::fs::write(root.join(format!("chunk-{i}.bin")), chunk)?;
        }
        return Ok(());
    }
    let mut session = Session::open(
        args[0].parse()?,
        &std::fs::read(&args[1])?,
        &std::fs::read(&args[2])?,
        Duration::from_secs(10),
    )?;
    let started = std::time::Instant::now();
    let mut projected = [0; 32];
    unsafe {
        session.execute_task(
            &dot_code,
            &[
                (0xc010300000, &input_bytes),
                (0xc010600000, &packed),
                (0xc010400000, &[0; 32]),
            ],
            0xc010400000,
            &mut projected,
        )
    }?;
    let projected: Vec<_> = projected
        .as_chunks::<4>()
        .0
        .iter()
        .map(|v| f32::from_le_bytes(*v))
        .collect();
    let output = session.run_program(&program, &projected)?;
    println!(
        "{}",
        serde_json::json!({"model":metadata,"output":output,"elapsed_us":started.elapsed().as_micros(),"execution":"RNGD DPE and native FP task graph","all_hardware_isa_covered":false})
    );
    Ok(())
}
