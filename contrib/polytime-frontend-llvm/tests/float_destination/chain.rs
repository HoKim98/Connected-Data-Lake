use super::*;

fn source(width: u32, variant: &str, observed: bool) -> String {
    let ty = if width == 32 { "float" } else { "double" };
    let mut before = String::new();
    let mut after = String::new();
    if variant == "pressure" {
        for index in 1..25 {
            before.push_str(&format!(
                "%held{index} = fadd {ty} %right, {index}.0\n"
            ));
            after.push_str(&keep(
                width,
                &format!("held{index}"),
                256 + index * 8,
            ));
        }
    }
    let old = if observed || variant == "old_exit" {
        keep(width, "sum", 24)
    } else {
        String::new()
    };
    let middle = if variant == "multiple" {
        keep(width, "s0", 32)
    } else {
        String::new()
    };
    let rhs = if variant == "rhs_alias" {
        "sum"
    } else {
        "right"
    };
    let boundary = if variant == "side_exit" {
        format!(
            "%leave = icmp eq i32 %rounds, 1\nbr i1 %leave, label %side, label %body\nside:\n{}\nbody:\n",
            result(width, "sum")
                .replace("%bits", "%side_bits")
                .replace("%answer", "%side_answer")
        )
    } else if variant == "between" {
        keep(width, "sum", 40).replace("%sum_kept", "%sum_kept_between")
    } else {
        String::new()
    };
    let latch = if variant == "side_exit" {
        "body"
    } else {
        "loop"
    };
    let output = if variant == "old_exit" { "sum" } else { "s3" };
    format!("{PREFIX}define i64 @compute(i64 %left_input, i64 %right_input, i32 %rounds) {{
entry:
{}
{before}%empty = icmp eq i32 %rounds, 0
br i1 %empty, label %zero, label %loop
zero:
{}
loop:
%sum = phi {ty} [%left, %entry], [%s3, %{latch}]
%i = phi i32 [0, %entry], [%next, %{latch}]
%s0 = fadd {ty} %sum, %right
{boundary}%s1 = fadd {ty} %s0, %{rhs}
%s2 = fadd {ty} %s1, %right
%s3 = fadd {ty} %s2, %right
{old}{middle}%next = add i32 %i, 1
%done = icmp eq i32 %next, %rounds
br i1 %done, label %exit, label %loop
exit:
%value = phi {ty} [%{output}, %{latch}]
{after}{}
}}", prologue(width), result(width, "left").replace("%bits", "%zero_bits").replace("%answer", "%zero_answer"), result(width, "value"))
}

fn adds(bodies: &Bodies, width: u32) -> Vec<(u8, u8, u8)> {
    let body = bodies
        .bodies()
        .iter()
        .find(|body| bodies.name(body) == b"compute")
        .unwrap();
    bodies
        .window(body)
        .iter()
        .filter(|step| step.opcode == opcode("fadd", width))
        .map(|step| {
            (
                step.regs[0].unwrap().number(),
                step.regs[1].unwrap().number(),
                step.regs[2].unwrap().number(),
            )
        })
        .collect()
}

#[test]
fn sum_chain_reuses_only_a_proven_single_consumer_phi_seat() {
    for width in [32, 64] {
        for variant in [
            "plain",
            "old_exit",
            "multiple",
            "rhs_alias",
            "side_exit",
            "between",
            "pressure",
        ] {
            let bodies = lowered(
                &source(width, variant, false),
                0,
                &ShapeOptions::inert(),
            );
            let instructions = adds(&bodies, width);
            if variant == "plain" {
                assert_eq!(instructions.len(), 4);
                assert!(
                    instructions.iter().all(|&(into, left, _)| into == left)
                );
                assert!(
                    instructions
                        .iter()
                        .all(|&(into, _, _)| into == instructions[0].0)
                );
            } else if variant != "pressure" {
                assert!(
                    instructions.iter().any(|&(into, left, _)| into != left),
                    "width={width}, variant={variant}"
                );
            }
        }
    }
}

#[test]
fn sum_chain_keeps_a_previously_shared_unrolled_dot_loop_in_place() {
    let source = format!(
        "{PREFIX}{}",
        include_str!("../address_width/unrolled_dot.llvm")
            .replace("@unrolled_dot(", "@compute(")
    );
    for level in [0, 3] {
        let bodies = lowered(&source, level, &ShapeOptions::inert());
        let instructions = adds(&bodies, 64);
        // O3 may unroll the short epilogue too; the first four additions
        // remain the main loop's sequential accumulation.
        assert!(instructions.len() >= 5);
        let shared = instructions[3].0 == instructions[0].1;
        if level == 0 {
            assert!(shared);
        }
        // Additional LLVM optimization can also remove the original
        // final-to-phi sharing opportunity. This pass does not invent one.
        if shared {
            assert!(
                instructions[..4]
                    .iter()
                    .all(|&(into, left, _)| into == left),
                "O{level}: {instructions:?}"
            );
            assert!(
                instructions[..4]
                    .iter()
                    .all(|&(into, _, _)| into == instructions[0].0)
            );
        }
    }
}

#[test]
fn sum_chain_preserves_nan_payloads_zero_rounds_old_exits_and_pressure() {
    for width in [32, 64] {
        for variant in [
            "plain",
            "old_exit",
            "multiple",
            "rhs_alias",
            "side_exit",
            "between",
            "pressure",
        ] {
            for level in [0, 3] {
                for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                    let candidate =
                        lowered(&source(width, variant, false), level, &shape);
                    // A volatile late read of the old phi forbids overwriting
                    // it anywhere in the chain, providing an independent seat
                    // allocation with exactly the same arithmetic operands.
                    let reference =
                        lowered(&source(width, variant, true), level, &shape);
                    for &left in inputs(width) {
                        for &right in inputs(width) {
                            // LLVM itself may choose either NaN's payload
                            // when optimizing a commutative FAdd. O0 covers
                            // every payload pair exactly; O3 retains exact
                            // comparisons when at most one operand is NaN.
                            let nan = |bits| {
                                if width == 32 {
                                    f32::from_bits(bits as u32).is_nan()
                                } else {
                                    f64::from_bits(bits).is_nan()
                                }
                            };
                            if level == 3 && nan(left) && nan(right) {
                                continue;
                            }
                            for rounds in [0, 1, 2, 5] {
                                let args = [left, right, rounds];
                                let actual = execute(&candidate, &args);
                                let expected = execute(&reference, &args);
                                assert_eq!(
                                    actual.registers[0], expected.registers[0],
                                    "width={width}, variant={variant}, O{level}, left={left:x}, right={right:x}, rounds={rounds}"
                                );
                                if variant == "old_exit" {
                                    assert_eq!(
                                        &actual.memory
                                            [24..24 + width as usize / 8],
                                        &expected.memory
                                            [24..24 + width as usize / 8]
                                    );
                                }
                                if variant == "multiple" {
                                    assert_eq!(
                                        &actual.memory
                                            [32..32 + width as usize / 8],
                                        &expected.memory
                                            [32..32 + width as usize / 8]
                                    );
                                }
                                if variant == "between" {
                                    assert_eq!(
                                        &actual.memory
                                            [40..40 + width as usize / 8],
                                        &expected.memory
                                            [40..40 + width as usize / 8]
                                    );
                                }
                                if variant == "pressure" {
                                    assert_eq!(
                                        &actual.memory[256..464],
                                        &expected.memory[256..464]
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
