use polytime_machine_npu::arch::furiosa::rngd::{
    runtime::Session,
    tensor::{Activation, Dense, Plan},
};
use std::{error::Error, time::Duration};
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut session = if args[0] == "--emit" {
        None
    } else {
        Some(Session::open(
            args[0].parse()?,
            &std::fs::read(&args[1])?,
            &std::fs::read(&args[2])?,
            Duration::from_secs(10),
        )?)
    };
    for shape in [
        vec![5, 3],
        vec![17, 9],
        vec![33, 11],
        vec![64, 5],
        vec![129, 2],
        vec![17, 11, 7],
        vec![31, 19, 9, 5],
    ] {
        let matrices: Vec<Vec<u16>> = shape
            .windows(2)
            .map(|d| {
                (0..d[1])
                    .flat_map(|r| {
                        (0..d[0]).map(move |j| {
                            let v = f32::from(
                                i16::try_from((r * 3 + j * 7) % 5).unwrap(),
                            ) - 2.0;
                            u16::try_from(v.to_bits() >> 16).unwrap()
                        })
                    })
                    .collect()
            })
            .collect();
        let biases: Vec<Vec<f32>> = shape[1..]
            .iter()
            .map(|&n| {
                (0..n)
                    .map(|r| f32::from(i16::try_from(r % 3).unwrap()) - 1.0)
                    .collect()
            })
            .collect();
        let layers: Vec<_> = shape
            .windows(2)
            .enumerate()
            .map(|(i, d)| Dense {
                inputs: d[0],
                outputs: d[1],
                weights: &matrices[i],
                bias: Some(&biases[i]),
                activation: if i + 2 < shape.len() {
                    Activation::Relu
                } else {
                    Activation::None
                },
            })
            .collect();
        let plan = Plan::compile(&layers)?;
        for variant in 0..2 {
            let input: Vec<u16> = (0..shape[0])
                .map(|j| {
                    let v =
                        f32::from(i16::try_from((j + variant) % 3).unwrap())
                            - 1.0;
                    u16::try_from(v.to_bits() >> 16).unwrap()
                })
                .collect();
            let mut expected: Vec<f32> = input
                .iter()
                .map(|&v| f32::from_bits(u32::from(v) << 16))
                .collect();
            for (i, layer) in layers.iter().enumerate() {
                expected = (0..layer.outputs)
                    .map(|r| {
                        let v = biases[i][r]
                            + (0..layer.inputs)
                                .map(|j| {
                                    f32::from_bits(
                                        u32::from(
                                            matrices[i][r * layer.inputs + j],
                                        ) << 16,
                                    ) * expected[j]
                                })
                                .sum::<f32>();
                        if layer.activation == Activation::Relu {
                            v.max(0.0)
                        } else {
                            v
                        }
                    })
                    .collect();
                if i + 1 < layers.len() {
                    for &v in &expected {
                        assert_eq!(
                            v.to_bits() & 65535,
                            0,
                            "fixture must be exact BF16"
                        );
                    }
                }
            }
            if args[0] == "--emit" {
                let name = format!(
                    "{}-{variant}",
                    shape
                        .iter()
                        .map(usize::to_string)
                        .collect::<Vec<_>>()
                        .join("x")
                );
                let dir = std::path::Path::new(&args[1]).join(&name);
                std::fs::create_dir_all(&dir)?;
                for (i, chunk) in plan.chunks().enumerate() {
                    std::fs::write(dir.join(format!("chunk-{i}.bin")), chunk)?;
                }
                std::fs::write(dir.join("weights.bin"), plan.weights())?;
                std::fs::write(
                    dir.join("initial.bin"),
                    plan.initial_tensors(),
                )?;
                let mut bytes: Vec<_> =
                    input.iter().flat_map(|v| v.to_le_bytes()).collect();
                bytes.resize(input.len().div_ceil(16) * 32, 0);
                std::fs::write(dir.join("input.bin"), bytes)?;
                std::fs::write(
                    dir.join("expected.json"),
                    format!(
                        "{{\"name\":{name:?},\"expected\":{expected:?},\"output_address\":{},\"bf16\":{},\"kernels\":{}}}",
                        plan.output_address(),
                        plan.output_is_bf16(),
                        plan.kernels()
                    ),
                )?;
                continue;
            }
            let session = session.as_mut().expect("native session");
            let actual = session.run_network(&plan, &input)?;
            println!(
                "shape={shape:?} variant={variant} kernels={} chunks={} expected={expected:?} actual={actual:?} MATCH={}",
                plan.kernels(),
                plan.chunks().len(),
                actual == expected
            );
            if actual != expected {
                let mut all = vec![0; plan.initial_tensors().len()];
                unsafe {
                    session.execute_task(&polytime_machine_npu::arch::furiosa::rngd::task::exit(0),&[],polytime_machine_npu::arch::furiosa::rngd::tensor::TENSORS,&mut all)
                }?;
                let mut offset = 0;
                for (i, layer) in layers.iter().enumerate() {
                    let pre: Vec<f32> = (0..layer.outputs)
                        .map(|r| {
                            f32::from_le_bytes(
                                all[offset + r * 32..offset + r * 32 + 4]
                                    .try_into()
                                    .unwrap(),
                            )
                        })
                        .collect();
                    let post: Vec<f32> = (0..layer.outputs)
                        .map(|r| {
                            f32::from_bits(
                                u32::from(u16::from_le_bytes(
                                    all[offset + (layer.outputs + r) * 32
                                        ..offset
                                            + (layer.outputs + r) * 32
                                            + 2]
                                        .try_into()
                                        .unwrap(),
                                )) << 16,
                            )
                        })
                        .collect();
                    println!("layer={i} pre={pre:?} post={post:?}");
                    offset += layer.outputs * 64;
                }
                return Err("network numerical mismatch".into());
            }
        }
    }
    Ok(())
}
