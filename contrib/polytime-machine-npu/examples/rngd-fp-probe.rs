use polytime_machine_npu::arch::furiosa::rngd::{
    compute::{Binary, Program},
    float::Operation,
    runtime::Session,
};
use std::{error::Error, time::Duration};
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut program = Program::new();
    let x = program.input()?;
    let y = program.input()?;
    let mut outputs = Vec::new();
    for op in [
        Operation::Add(2.0),
        Operation::Subtract(2.0),
        Operation::Multiply(2.0),
        Operation::Divide(2.0),
        Operation::Sqrt,
        Operation::Exp,
        Operation::NegExp,
        Operation::Tanh,
        Operation::Sigmoid,
        Operation::Erf,
        Operation::Log,
        Operation::Sin,
        Operation::Cos,
        Operation::Minimum(2.0),
        Operation::Maximum(2.0),
        Operation::MultiplyAdd {
            multiplier: 2.0,
            bias: 3.0,
        },
    ] {
        outputs.push(program.unary(x, op)?);
    }
    for op in [
        Binary::Add,
        Binary::Subtract,
        Binary::Multiply,
        Binary::Divide,
        Binary::Minimum,
        Binary::Maximum,
    ] {
        outputs.push(program.binary(x, y, op)?);
    }
    outputs.push(program.silu(x)?);
    outputs.push(program.gelu(x)?);
    outputs.push(program.mish(x)?);
    program.outputs(&outputs)?;
    if args[0] == "--emit" {
        let dir = std::path::Path::new(&args[1]);
        std::fs::create_dir_all(dir)?;
        for (i, chunk) in program.chunks().enumerate() {
            std::fs::write(dir.join(format!("chunk-{i}.bin")), chunk)?;
        }
        std::fs::write(
            dir.join("initial.bin"),
            program.initial_bytes(&[0.5, 3.0])?,
        )?;
        println!("operations={} outputs={outputs:?}", program.operations());
        return Ok(());
    }
    let mut npu = Session::open(
        args[0].parse()?,
        &std::fs::read(&args[1])?,
        &std::fs::read(&args[2])?,
        Duration::from_secs(8),
    )?;
    for x in [-2_f32, -1.0, -0.5, 0.0, 0.5, 1.0, 2.0, 4.0] {
        let y = 3.0;
        let actual = npu.run_program(&program, &[x, y])?;
        let erf = |x: f32| {
            let t = 1.0 / (1.0 + 0.3275911 * x.abs());
            let v = 1.0
                - (((((1.0614054 * t - 1.4531521) * t) + 1.4214138) * t
                    - 0.28449672)
                    * t
                    + 0.2548296)
                    * t
                    * (-x * x).exp();
            v.copysign(x)
        };
        let expected = [
            x + 2.0,
            x - 2.0,
            x * 2.0,
            x / 2.0,
            x.sqrt(),
            x.exp(),
            (-x).exp(),
            x.tanh(),
            1.0 / (1.0 + (-x).exp()),
            erf(x),
            x.ln(),
            x.sin(),
            x.cos(),
            x.min(2.0),
            x.max(2.0),
            x.mul_add(2.0, 3.0),
            x + y,
            x - y,
            x * y,
            x / y,
            x.min(y),
            x.max(y),
            x / (1.0 + (-x).exp()),
            0.5 * x * (1.0 + erf(x * core::f32::consts::FRAC_1_SQRT_2)),
            x * (1.0 + x.exp()).ln().tanh(),
        ];
        for (i, (&v, &e)) in actual.iter().zip(&expected).enumerate() {
            if !(v == e
                || v.is_nan() && e.is_nan()
                || (v - e).abs() <= 3e-6 * (1.0 + e.abs()))
            {
                return Err(format!("FP mismatch input={x} op={i} expected={e} actual={v} all={actual:?}").into());
            }
        }
        println!(
            "input={x} operations={} outputs={actual:?} MATCH=true",
            program.operations()
        );
    }
    Ok(())
}
