//! Loop carries can share update registers while outgoing edges keep values.

#![feature(const_trait_impl)]

use polyasm_format::executable::{Opcode, REGISTER_SET_WIDTH};
use polytime_backend_interpret::{Calling, Environment, InterpretOptions};
use polytime_backend_jit::analysis::{Bodies, Metrics, ShapeOptions, shape_ir};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
};
use polytime_frontend_llvm::{LlvmFrontend, options::LlvmFrontendOptions};

#[path = "phi_coalescing/two_blocks.rs"]
mod two_blocks;

struct Lent {
    registers: [u64; REGISTER_SET_WIDTH],
    floats: [u64; REGISTER_SET_WIDTH],
    memory: Vec<u8>,
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: 8192,
                stack_base: 4096,
                stack_bytes: 4096,
                max_access_bytes: 8,
                read_only_bytes: 0,
            },
            ..Default::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.memory
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floats)
    }

    fn call(&mut self, _: Calling<'_>) -> Result<usize> {
        panic!("no host call")
    }

    fn enter(&mut self, _: u32) -> Result<u32> {
        panic!("no external record")
    }
}

fn lowered(source: &str) -> Bodies {
    let bytes = LlvmFrontend::new(LlvmFrontendOptions {
        entry: String::new(),
        opt_level: 0,
        stub_unlowerable: false,
        ..Default::default()
    })
    .image(source.as_bytes())
    .unwrap();
    let bodies = Bodies::open(&bytes).unwrap();
    shape_ir(&bodies, &ShapeOptions::inert(), &mut Metrics::default()).unwrap()
}

fn answer(bodies: &Bodies, args: &[u64]) -> u64 {
    let body = bodies
        .bodies()
        .iter()
        .find(|body| bodies.name(body) == b"carry")
        .unwrap();
    let mut lent = Lent {
        registers: [0xa5a5_a5a5_a5a5_a5a5; REGISTER_SET_WIDTH],
        floats: [0xa5a5_a5a5_a5a5_a5a5; REGISTER_SET_WIDTH],
        memory: vec![0; 8192],
    };
    lent.registers[..args.len()].copy_from_slice(args);
    polytime_backend_interpret::run(
        bodies,
        body.record,
        &mut lent,
        &InterpretOptions::default(),
        &(),
    )
    .unwrap();
    lent.registers[0]
}

#[test]
fn loop_updates_share_exit_values_but_preserve_old_values_on_other_exits() {
    for width in [32, 64] {
        for old_exit in [false, true] {
            let narrow = if width == 32 {
                "%initial = trunc i64 %seed to i32\n%increment = trunc i64 %by to i32\n%limit = trunc i64 %rounds to i32".to_owned()
            } else {
                "%initial = add i64 %seed, 0\n%increment = add i64 %by, 0\n%limit = add i64 %rounds, 0".to_owned()
            };
            let choice = if old_exit {
                "%low = and i64 %by, 1\n%old = icmp ne i64 %low, 0\n%exit_kind = select i1 %old, i32 2, i32 1".to_owned()
            } else {
                "%exit_kind = add i32 1, 0".to_owned()
            };
            let branch = if old_exit {
                "%selector = select i1 %done, i32 %exit_kind, i32 0\nswitch i32 %selector, label %loop [i32 1, label %new_exit i32 2, label %old_exit]".to_owned()
            } else {
                "br i1 %done, label %new_exit, label %loop".to_owned()
            };
            let widen = |value: &str| {
                if width == 32 {
                    format!(
                        "%wide_{value} = zext i32 %{value} to i64\nret i64 %wide_{value}"
                    )
                } else {
                    format!("ret i64 %{value}")
                }
            };
            let other = if old_exit {
                format!(
                    "old_exit:\n%prior = phi i{width} [%state, %loop]\n{}",
                    widen("prior")
                )
            } else {
                String::new()
            };
            let source = format!(
                "define i64 @carry(i64 %seed, i64 %by, i64 %rounds) {{\nentry:\n\
                 {narrow}\n{choice}\nbr label %loop\nloop:\n\
                 %state = phi i{width} [%initial, %entry], [%updated, %loop]\n\
                 %i = phi i{width} [0, %entry], [%next, %loop]\n\
                 %updated = add i{width} %state, %increment\n\
                 %next = add i{width} %i, 1\n\
                 %done = icmp eq i{width} %next, %limit\n{branch}\n\
                 new_exit:\n%left = phi i{width} [%updated, %loop]\n\
                 %right = phi i{width} [%updated, %loop]\n\
                 %twice = shl i{width} %left, 1\n\
                 %total = add i{width} %twice, %right\n{}\n{other}\n}}",
                widen("total")
            );
            let bodies = lowered(&source);
            let body = bodies
                .bodies()
                .iter()
                .find(|body| bodies.name(body) == b"carry")
                .unwrap();
            let opcode = if width == 32 {
                Opcode::Xadd32
            } else {
                Opcode::Xadd64
            };
            let update = bodies
                .window(body)
                .iter()
                .find(|step| step.opcode == opcode)
                .unwrap();
            assert_eq!(
                update.regs[0] == update.regs[1],
                !old_exit,
                "width={width}, old_exit={old_exit}"
            );
            let mask = u64::MAX >> (64 - width);
            for seed in [0, 1, 1 << 63, u64::MAX] {
                for by in [2_u64, 7, u64::MAX - 1] {
                    for rounds in [1_u64, 2, 3, 17, 64] {
                        let previous = old_exit && by & 1 != 0;
                        let updates = rounds - u64::from(previous);
                        let expected =
                            seed.wrapping_add(by.wrapping_mul(updates));
                        let expected = if previous {
                            expected
                        } else {
                            expected.wrapping_mul(3)
                        } & mask;
                        assert_eq!(
                            answer(&bodies, &[seed, by, rounds]),
                            expected,
                            "width={width}, old_exit={old_exit}, seed={seed:#x}, by={by:#x}, rounds={rounds}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn constant_pointer_updates_can_feed_backedges_and_multiple_exit_phis() {
    let source = "target datalayout = \"e-p:64:64\"\n\
        define i64 @carry(ptr %base, i64 %rounds) {\nentry:\nbr label %loop\nloop:\n\
        %p = phi ptr [%base, %entry], [%advanced, %loop]\n\
        %i = phi i64 [0, %entry], [%next, %loop]\n\
        %advanced = getelementptr i8, ptr %p, i64 4\n\
        %next = add i64 %i, 1\n%done = icmp eq i64 %next, %rounds\n\
        br i1 %done, label %exit, label %loop\nexit:\n\
        %first = phi ptr [%advanced, %loop]\n%second = phi ptr [%advanced, %loop]\n\
        %a = ptrtoint ptr %first to i64\n%b = ptrtoint ptr %second to i64\n\
        %result = add i64 %a, %b\nret i64 %result\n}";
    let bodies = lowered(source);
    let body = bodies
        .bodies()
        .iter()
        .find(|body| bodies.name(body) == b"carry")
        .unwrap();
    let update = bodies
        .window(body)
        .iter()
        .find(|step| step.opcode == Opcode::Xadd64U32 && step.aux == 4)
        .unwrap();
    assert_eq!(update.regs[0], update.regs[1]);
    for base in [0_u64, 128, 1 << 63, u64::MAX - 1] {
        for rounds in [1_u64, 2, 31] {
            assert_eq!(
                answer(&bodies, &[base, rounds]),
                base.wrapping_add(4 * rounds).wrapping_mul(2)
            );
        }
    }
}

#[test]
fn simultaneous_cross_phi_swaps_preserve_both_old_values() {
    let source = "define i64 @carry(i64 %left, i64 %right, i64 %rounds) {\nentry:\nbr label %loop\nloop:\n\
        %a = phi i64 [%left, %entry], [%b, %loop]\n\
        %b = phi i64 [%right, %entry], [%a, %loop]\n\
        %i = phi i64 [0, %entry], [%next, %loop]\n\
        %next = add i64 %i, 1\n%done = icmp eq i64 %next, %rounds\n\
        br i1 %done, label %exit, label %loop\nexit:\n\
        %x = phi i64 [%a, %loop]\n%y = phi i64 [%b, %loop]\n\
        %triple = mul i64 %x, 3\n%result = add i64 %triple, %y\nret i64 %result\n}";
    let bodies = lowered(source);
    for (left, right) in [(1_u64, 9_u64), (u64::MAX, 0), (1 << 63, 17)] {
        for rounds in [1_u64, 2, 3, 8, 31] {
            let (a, b) = if rounds & 1 == 0 {
                (right, left)
            } else {
                (left, right)
            };
            assert_eq!(
                answer(&bodies, &[left, right, rounds]),
                a.wrapping_mul(3).wrapping_add(b)
            );
        }
    }
}

#[test]
fn scalar_float_updates_read_either_operand_before_writing_the_carry() {
    for width in [32, 64] {
        let ty = if width == 32 { "float" } else { "double" };
        for operation in ["fadd", "fsub", "fmul"] {
            for swapped in [false, true] {
                for old_exit in [false, true] {
                    let narrow = if width == 32 {
                        "%seed_bits = trunc i64 %seed to i32\n%by_bits = trunc i64 %by to i32"
                    } else {
                        "%seed_bits = add i64 %seed, 0\n%by_bits = add i64 %by, 0"
                    };
                    let operands = if swapped {
                        "%increment, %state"
                    } else {
                        "%state, %increment"
                    };
                    let carried = if old_exit { "state" } else { "updated" };
                    let widen = if width == 32 {
                        "%wide = zext i32 %bits to i64\nret i64 %wide"
                    } else {
                        "ret i64 %bits"
                    };
                    let source = format!(
                        "define i64 @carry(i64 %seed, i64 %by, i64 %rounds) {{\nentry:\n\
                         {narrow}\n%initial = bitcast i{width} %seed_bits to {ty}\n\
                         %increment = bitcast i{width} %by_bits to {ty}\nbr label %loop\nloop:\n\
                         %state = phi {ty} [%initial, %entry], [%updated, %loop]\n\
                         %i = phi i64 [0, %entry], [%next, %loop]\n\
                         %updated = {operation} {ty} {operands}\n\
                         %next = add i64 %i, 1\n%done = icmp eq i64 %next, %rounds\n\
                         br i1 %done, label %exit, label %loop\nexit:\n\
                         %result = phi {ty} [%{carried}, %loop]\n\
                         %bits = bitcast {ty} %result to i{width}\n{widen}\n}}"
                    );
                    let bodies = lowered(&source);
                    let body = bodies
                        .bodies()
                        .iter()
                        .find(|body| bodies.name(body) == b"carry")
                        .unwrap();
                    let opcode = match (operation, width) {
                        ("fadd", 32) => Opcode::Fadd32,
                        ("fadd", _) => Opcode::Fadd64,
                        ("fsub", 32) => Opcode::Fsub32,
                        ("fsub", _) => Opcode::Fsub64,
                        ("fmul", 32) => Opcode::Fmul32,
                        _ => Opcode::Fmul64,
                    };
                    let update = bodies
                        .window(body)
                        .iter()
                        .find(|step| step.opcode == opcode)
                        .unwrap();
                    assert_eq!(
                        update.regs[0]
                            == update.regs[if swapped { 2 } else { 1 }],
                        !old_exit,
                        "{operation}{width}, swapped={swapped}, old_exit={old_exit}"
                    );
                    for seed in [0.0_f64, 1.25, -3.0] {
                        for by in [0.5_f64, 2.0] {
                            for rounds in [1_u64, 2, 7] {
                                let mut expected = seed;
                                for _ in 0..rounds - u64::from(old_exit) {
                                    let (a, b) = if swapped {
                                        (by, expected)
                                    } else {
                                        (expected, by)
                                    };
                                    expected = match operation {
                                        "fadd" => a + b,
                                        "fsub" => a - b,
                                        _ => a * b,
                                    };
                                    if width == 32 {
                                        expected = f64::from(expected as f32);
                                    }
                                }
                                let bits = |value: f64| {
                                    if width == 32 {
                                        u64::from((value as f32).to_bits())
                                    } else {
                                        value.to_bits()
                                    }
                                };
                                assert_eq!(
                                    answer(
                                        &bodies,
                                        &[bits(seed), bits(by), rounds]
                                    ),
                                    bits(expected),
                                    "{operation}{width}, swapped={swapped}, old_exit={old_exit}, seed={seed}, by={by}, rounds={rounds}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
