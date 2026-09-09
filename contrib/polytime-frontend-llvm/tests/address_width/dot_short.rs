use super::*;

#[test]
fn unrolled_dot_handles_short_tails_and_poison_exit_phis() {
    let left: Vec<f64> =
        (0..12).map(|index| f64::from(index) * 0.25 - 2.0).collect();
    let right: Vec<f64> = (0..12)
        .map(|index| f64::from(index % 3) * 0.5 - 1.5)
        .collect();
    for width in [32, 64] {
        for level in [0, 3] {
            let source = format!(
                "target datalayout = \"e-p:{width}:{width}-i64:64-n8:16:32:64-S128\"\ntarget triple = \"wasm{width}-unknown-unknown\"\n{}",
                include_str!("unrolled_dot.llvm")
            );
            let bytes = LlvmFrontend::new(LlvmFrontendOptions {
                entry: String::new(),
                opt_level: level,
                stub_unlowerable: false,
                ..Default::default()
            })
            .image(source.as_bytes())
            .unwrap();
            let bodies = Bodies::open(&bytes).unwrap();
            let bodies = shape_ir(
                &bodies,
                &ShapeOptions::inert(),
                &mut Metrics::default(),
            )
            .unwrap();
            let body = bodies
                .bodies()
                .iter()
                .find(|body| bodies.name(body) == b"unrolled_dot")
                .unwrap();
            for left_len in 0..12 {
                for right_len in 0..12 {
                    let mut lent = Lent {
                        registers: [0xa5a5_a5a5_a5a5_a5a5;
                            executable::REGISTER_SET_WIDTH],
                        floats: [0x7ff8_dead_beef_cafe;
                            executable::REGISTER_SET_WIDTH],
                        low: [0; PAGE],
                        high: [0; PAGE],
                        stack: [0; PAGE],
                        accessed: Vec::new(),
                    };
                    let base = 0;
                    let memory = &mut lent.low;
                    for (index, (&a, &b)) in left.iter().zip(&right).enumerate()
                    {
                        memory[128 + index * 8..136 + index * 8]
                            .copy_from_slice(&a.to_le_bytes());
                        memory[512 + index * 8..520 + index * 8]
                            .copy_from_slice(&b.to_le_bytes());
                    }
                    lent.registers[0] = base + 128;
                    lent.registers[1] = left_len as u64;
                    lent.registers[2] = base + 512;
                    lent.registers[3] = right_len as u64;
                    let expected = left
                        .iter()
                        .zip(&right)
                        .take(left_len.min(right_len))
                        .fold(0.0_f64, |sum, (&a, &b)| sum + a * b);
                    polytime_backend_interpret::run(
                        &bodies,
                        body.record,
                        &mut lent,
                        &InterpretOptions::default(),
                        &(),
                    )
                    .unwrap();
                    assert_eq!(
                        lent.floats[0],
                        expected.to_bits(),
                        "width={width}, O{level}, left_len={left_len}, right_len={right_len}"
                    );
                }
            }
        }
    }
}
