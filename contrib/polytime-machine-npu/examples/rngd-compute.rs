//! Native numerical fixtures and compiler-free artifacts for the VM runner.
use polytime_machine_npu::arch::furiosa::rngd::{
    compute::{Binary, Program},
    float::Operation,
    runtime::Session,
};
use std::{error::Error, time::Duration};
struct Case {
    name: String,
    program: Program,
    input: Vec<f32>,
    expected: Vec<f32>,
}
fn fft(n: usize) -> Result<Case, Box<dyn Error>> {
    let mut p = Program::new();
    let mut values = Vec::new();
    let mut input = Vec::new();
    for j in 0..n {
        values.push((p.input()?, p.input()?));
        input.extend([
            f32::from(i16::try_from(j % 5)?) - 2.0,
            f32::from(i16::try_from(j % 3)?) - 1.0,
        ]);
    }
    let transformed = p.fft(&values, false)?;
    let restored = p.fft(&transformed, true)?;
    let outputs: Vec<_> = transformed
        .iter()
        .chain(&restored)
        .flat_map(|&(r, i)| [r, i])
        .collect();
    p.outputs(&outputs)?;
    let mut expected = Vec::new();
    for k in 0..n {
        let (mut real, mut imag) = (0.0_f64, 0.0_f64);
        for j in 0..n {
            let a =
                -2.0 * std::f64::consts::PI * f64::from(u32::try_from(j * k)?)
                    / f64::from(u32::try_from(n)?);
            real += f64::from(input[j * 2]) * a.cos()
                - f64::from(input[j * 2 + 1]) * a.sin();
            imag += f64::from(input[j * 2]) * a.sin()
                + f64::from(input[j * 2 + 1]) * a.cos();
        }
        expected.extend([
            real.to_string().parse::<f32>()?,
            imag.to_string().parse::<f32>()?,
        ]);
    }
    expected.extend(&input);
    Ok(Case {
        name: format!("fft-{n}"),
        program: p,
        input,
        expected,
    })
}
fn sparse() -> Result<Case, Box<dyn Error>> {
    let mut p = Program::new();
    let x: Vec<_> = (0..5).map(|_| p.input()).collect::<Result<_, _>>()?;
    let w: Vec<_> = (0..6).map(|_| p.input()).collect::<Result<_, _>>()?;
    let y = p.csr_matvec(&[0, 2, 2, 5, 6], &[0, 4, 1, 2, 4, 3], &w, &x)?;
    p.outputs(&y)?;
    Ok(Case {
        name: "sparse-csr".into(),
        program: p,
        input: vec![1., 2., 3., 4., 5., 2., -1., 3., -2., 1., 0.5],
        expected: vec![-3., 0., 5., 2.],
    })
}
fn training() -> Result<Case, Box<dyn Error>> {
    let mut p = Program::new();
    let mut w = p.input()?;
    let mut b = p.input()?;
    let (mut wr, mut br) = (0.0_f32, 0.0_f32);
    for _ in 0..4 {
        let mut loss = p.constant(0.0)?;
        let (mut gw, mut gb) = (0.0, 0.0);
        for x in [-1.0_f32, 1.0, 2.0] {
            let wx = p.unary(w, Operation::Multiply(x))?;
            let prediction = p.binary(wx, b, Binary::Add)?;
            let error =
                p.unary(prediction, Operation::Subtract(2.0 * x + 1.0))?;
            let square = p.binary(error, error, Binary::Multiply)?;
            loss = p.binary(loss, square, Binary::Add)?;
            let er = wr * x + br - (2.0 * x + 1.0);
            gw += 2.0 * er * x / 3.0;
            gb += 2.0 * er / 3.0;
        }
        loss = p.unary(loss, Operation::Divide(3.0))?;
        let updated = p.sgd(loss, &[w, b], 0.1)?;
        w = updated[0];
        b = updated[1];
        wr -= 0.1 * gw;
        br -= 0.1 * gb;
    }
    p.outputs(&[w, b])?;
    Ok(Case {
        name: "training-sgd".into(),
        program: p,
        input: vec![0., 0.],
        expected: vec![wr, br],
    })
}
fn nonlinear() -> Result<Case, Box<dyn Error>> {
    let mut p = Program::new();
    let x = p.input()?;
    let s = p.silu(x)?;
    let g = p.gelu(x)?;
    let m = p.mish(x)?;
    let gradients = p.gradients(s, &[x])?;
    p.outputs(&[s, g, m, gradients[0]])?;
    let x = 0.5_f32;
    let sig = 1.0 / (1.0 + (-x).exp());
    Ok(Case {
        name: "nonlinear-gradient".into(),
        program: p,
        input: vec![x],
        expected: vec![
            x * sig,
            0.34573123,
            x * (1.0 + x.exp()).ln().tanh(),
            sig + x * sig * (1.0 - sig),
        ],
    })
}
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut stable = Program::new();
    let inputs: Vec<_> =
        (0..3).map(|_| stable.input()).collect::<Result<_, _>>()?;
    let probabilities = stable.softmax(&inputs)?;
    stable.outputs(&probabilities)?;
    let denominator = 1.0_f32 + (-1.0_f32).exp() + (-2.0_f32).exp();
    let mut fma = Program::new();
    let x = fma.input()?;
    let multiplier = f32::from_bits(0x3f7ff000);
    let y = fma.unary(
        x,
        Operation::MultiplyAdd {
            multiplier,
            bias: -1.0,
        },
    )?;
    let derivative = fma.gradients(y, &[x])?[0];
    fma.outputs(&[y, derivative])?;
    let cases = vec![
        fft(8)?,
        fft(16)?,
        sparse()?,
        training()?,
        nonlinear()?,
        Case {
            name: "fma-rounding-gradient".into(),
            program: fma,
            input: vec![f32::from_bits(0x3f800800)],
            expected: vec![-2.0_f32.powi(-24), multiplier],
        },
        Case {
            name: "stable-softmax".into(),
            program: stable,
            input: vec![1000., 999., 998.],
            expected: vec![
                1.0 / denominator,
                (-1.0_f32).exp() / denominator,
                (-2.0_f32).exp() / denominator,
            ],
        },
    ];
    if args[0] == "--emit" {
        for case in cases {
            let dir = std::path::Path::new(&args[1]).join(&case.name);
            std::fs::create_dir_all(&dir)?;
            for (i, chunk) in case.program.chunks().enumerate() {
                std::fs::write(dir.join(format!("chunk-{i}.bin")), chunk)?;
            }
            std::fs::write(
                dir.join("initial.bin"),
                case.program.initial_bytes(&case.input)?,
            )?;
            std::fs::write(
                dir.join("expected.json"),
                format!(
                    "{{\"name\":{:?},\"expected\":{:?},\"output_offsets\":{:?},\"operations\":{},\"exact\":{}}}",
                    case.name,
                    case.expected,
                    case.program.output_offsets(),
                    case.program.operations(),
                    case.name == "fma-rounding-gradient"
                ),
            )?;
        }
        return Ok(());
    }
    let mut session = Session::open(
        args[0].parse()?,
        &std::fs::read(&args[1])?,
        &std::fs::read(&args[2])?,
        Duration::from_secs(10),
    )?;
    for case in cases {
        for repeat in 0..2 {
            let start = std::time::Instant::now();
            let actual = session.run_program(&case.program, &case.input)?;
            let elapsed = start.elapsed();
            let valid = actual.iter().zip(&case.expected).all(|(v, e)| {
                if case.name == "fma-rounding-gradient" {
                    v.to_bits() == e.to_bits()
                } else {
                    (v - e).abs() < 2e-5 * (1.0 + e.abs())
                }
            });
            println!(
                "case={} repeat={repeat} operations={} chunks={} elapsed_us={} expected={:?} actual={actual:?} MATCH={valid}",
                case.name,
                case.program.operations(),
                case.program.chunks().len(),
                elapsed.as_micros(),
                case.expected
            );
            if !valid {
                return Err("compute numerical mismatch".into());
            }
        }
    }
    Ok(())
}
