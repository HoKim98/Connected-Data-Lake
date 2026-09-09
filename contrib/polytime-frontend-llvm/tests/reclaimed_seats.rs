//! Freed phi seats keep a hot bound in registers without losing live values.

#![feature(const_trait_impl)]

use polyasm_format::{access::access, executable::REGISTER_SET_WIDTH};
use polytime_backend_interpret::{Calling, Environment, InterpretOptions};
use polytime_backend_jit::analysis::{Bodies, Metrics, ShapeOptions, shape_ir};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
};
use polytime_frontend_llvm::{LlvmFrontend, options::LlvmFrontendOptions};

struct Lent {
    integers: [u64; REGISTER_SET_WIDTH],
    floats: [u64; REGISTER_SET_WIDTH],
    memory: Vec<u8>,
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: 16_384,
                stack_base: 8192,
                stack_bytes: 8192,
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
        &mut self.integers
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

fn source(width: u32, called: bool) -> String {
    let initial = if width == 32 {
        "%initial = trunc i64 %seed to i32".to_owned()
    } else {
        String::new()
    };
    let initial_value = if width == 32 { "%initial" } else { "%seed" };
    let called_operand = if called {
        "%operand64 = call i64 @disturb(i64 %bias)".to_owned()
    } else {
        String::new()
    };
    let called_value = if called { "%operand64" } else { "%bias" };
    let operand = if width == 32 {
        format!("%operand = trunc i64 {called_value} to i32")
    } else {
        String::new()
    };
    let operand_value = if width == 32 {
        "%operand"
    } else {
        called_value
    };
    let result = if width == 32 {
        "%wide = zext i32 %rx to i64".to_owned()
    } else {
        String::new()
    };
    let result_value = if width == 32 { "%wide" } else { "%rx" };
    format!(
        "target datalayout = \"e-p:32:32-i64:64-n8:16:32:64-S128\"\n\
         define i64 @disturb(i64 %x) noinline {{\n\
           %triple = mul i64 %x, 3\n\
           %scrambled = xor i64 %triple, -6510615555426900571\n\
           %small = and i64 %x, 7\n\
           %converted = uitofp i64 %small to double\n\
           %advanced = fadd double %converted, 1.0\n\
           %float_bits = bitcast double %advanced to i64\n\
           %mixed = xor i64 %scrambled, %float_bits\n\
           ret i64 %mixed\n}}\n\
         define i64 @carry(i64 %seed, i64 %limit, i64 %bias) {{\nentry:\n\
           {initial}\n\
           %masked = and i64 %limit, 31\n\
           %bound = add i64 %masked, 1\n\
           br label %loop\nloop:\n\
           %state = phi i{width} [{initial_value}, %entry], [%updated, %loop]\n\
           %i = phi i64 [0, %entry], [%next, %loop]\n\
           %acc = phi double [0.0, %entry], [%fnext, %loop]\n\
           {called_operand}\n{operand}\n\
           %updated = xor i{width} %state, {operand_value}\n\
           %next = add i64 %i, 1\n\
           %fnext = fadd double %acc, 1.0\n\
           %again = icmp ult i64 %next, %bound\n\
           br i1 %again, label %loop, label %exit\nexit:\n\
           %rx = phi i{width} [%updated, %loop]\n\
           %ri = phi i64 [%next, %loop]\n\
           %rf = phi double [%fnext, %loop]\n\
           %bits = bitcast double %rf to i64\n\
           {result}\n\
           %sum = xor i64 {result_value}, %ri\n\
           %answer = xor i64 %sum, %bits\n\
           ret i64 %answer\n}}"
    )
}

#[test]
fn mixed_loop_values_survive_pressure_and_callee_clobbers() {
    let mut executed = 0;
    for width in [32, 64] {
        for called in [false, true] {
            for registers in if called { [28, 32] } else { [19, 32] } {
                let bytes = LlvmFrontend::new(LlvmFrontendOptions {
                    entry: String::new(),
                    opt_level: 0,
                    registers,
                    stub_unlowerable: false,
                    ..Default::default()
                })
                .image(source(width, called).as_bytes())
                .unwrap();
                let opened = Bodies::open(&bytes).unwrap();
                let bodies = shape_ir(
                    &opened,
                    &ShapeOptions::inert(),
                    &mut Metrics::default(),
                )
                .unwrap();
                let body = bodies
                    .bodies()
                    .iter()
                    .find(|body| bodies.name(body) == b"carry")
                    .unwrap();
                if !called && registers == 19 && width == 64 {
                    // This loop's bound used to be stored to frame offset0
                    // and loaded on every turn although its three updates
                    // already shared their phi registers.
                    assert_eq!(
                        bodies
                            .window(body)
                            .iter()
                            .filter(|step| access(step.opcode).is_some())
                            .count(),
                        0,
                        "{:?}",
                        bodies.window(body)
                    );
                }
                for seed in [0, 1, 0x8000_0000_0000_0000, u64::MAX] {
                    for limit in [0, 1, 2, 16, 31, u64::MAX] {
                        for bias in [2_u64, 7, 0x8000_0000_ffff_ffff, u64::MAX]
                        {
                            let iterations = (limit & 31) + 1;
                            let operand = if called {
                                bias.wrapping_mul(3)
                                    ^ 0xa5a5_a5a5_a5a5_a5a5
                                    ^ (((bias & 7) + 1) as f64).to_bits()
                            } else {
                                bias
                            };
                            let state = seed
                                ^ if iterations & 1 != 0 { operand } else { 0 };
                            let mask = u64::MAX >> (64 - width);
                            let expected = (state & mask)
                                ^ iterations
                                ^ (iterations as f64).to_bits();
                            let mut lent = Lent {
                                integers: [0xd3d3_d3d3_d3d3_d3d3;
                                    REGISTER_SET_WIDTH],
                                floats: [0xd3d3_d3d3_d3d3_d3d3;
                                    REGISTER_SET_WIDTH],
                                memory: vec![0; 16_384],
                            };
                            lent.integers[..3]
                                .copy_from_slice(&[seed, limit, bias]);
                            polytime_backend_interpret::run(
                                &bodies,
                                body.record,
                                &mut lent,
                                &InterpretOptions::default(),
                                &(),
                            )
                            .unwrap();
                            assert_eq!(
                                lent.integers[0], expected,
                                "width={width}, called={called}, registers={registers}, seed={seed:#x}, limit={limit}, bias={bias:#x}"
                            );
                            executed += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(executed, 768);
}
