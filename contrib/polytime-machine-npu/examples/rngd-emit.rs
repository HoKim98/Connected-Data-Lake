//! Emit a directly encoded RNGD numerical task for inspection or VM validation.
use polytime_machine_npu::arch::furiosa::rngd::{
    arithmetic::IntegerScalar, dot, model, pipeline, task,
};
use std::{error::Error, io::Write};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 3 && !(args.len() == 4 && args[0] == "pipeline") {
        return Err("usage: rngd-emit copy|relu|bf16|add|mul|affine|pipeline|dot|mlp SOURCE_HEX DESTINATION_HEX [LAYERS] (binary stdout; integer constants are 2)".into());
    }
    let source = u64::from_str_radix(args[1].trim_start_matches("0x"), 16)?;
    let destination =
        u64::from_str_radix(args[2].trim_start_matches("0x"), 16)?;
    let bytes = match args[0].as_str() {
        "pipeline" => {
            let layers = args
                .get(3)
                .map(|value| value.parse::<usize>())
                .transpose()?
                .unwrap_or(2);
            if !(1..=64).contains(&layers) {
                return Err("layer count must be 1..=64".into());
            }
            let mut bytes = vec![0; layers * pipeline::INTEGER_LAYER_BYTES];
            pipeline::integer_8(
                source,
                destination,
                0xc010500000,
                &vec![
                    IntegerScalar::Affine {
                        multiplier: 2,
                        bias: 2
                    };
                    layers
                ],
                &mut bytes,
            )?;
            bytes
        }
        "mlp" => model::Mlp16x8x8 {
            input: source,
            output: destination,
            preactivation: 0xc010500000,
            hidden: 0xc010500020,
            first_weights: 0xc010600000,
            second_weights: 0xc010700000,
        }
        .encode()?
        .to_vec(),
        "dot" => dot::task(source, 0xc010600000, destination)?.to_vec(),
        "copy" => task::tensor_copy_32(source, destination)?.to_vec(),
        "relu" => task::relu_bf16_8(source, destination)?.to_vec(),
        "bf16" => {
            let mut task = task::relu_bf16_8(source, destination)?;
            task[1024 + 0x100] = 1;
            task.to_vec()
        }
        kind => {
            let operation = match kind {
                "add" => IntegerScalar::Add(2),
                "mul" => IntegerScalar::Multiply(2),
                "affine" => IntegerScalar::Affine {
                    multiplier: 2,
                    bias: 2,
                },
                _ => return Err("unknown operation".into()),
            };
            task::integer_scalar_8(source, destination, operation)?.to_vec()
        }
    };
    std::io::stdout().lock().write_all(&bytes)?;
    Ok(())
}
