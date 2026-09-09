//! Open-coded choices preserve live values without charging a call frame.

#![feature(const_trait_impl)]

use polyasm_format::{access::access, executable, register::Register};
use polytime_backend_interpret::{Calling, Environment, InterpretOptions};
use polytime_backend_jit::analysis::{Bodies, Metrics, ShapeOptions, shape_ir};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
};
use polytime_frontend_llvm::{LlvmFrontend, options::LlvmFrontendOptions};

struct Lent {
    registers: [u64; executable::REGISTER_SET_WIDTH],
    memory: [u8; 65_536],
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: self.memory.len() as u64,
                stack_base: 32_768,
                stack_bytes: 32_768,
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

    fn call(&mut self, _: Calling<'_>) -> Result<usize> {
        panic!("the choice requires no host binding")
    }

    fn enter(&mut self, _: u32) -> Result<u32> {
        panic!("the interpreter owns the fixture's calls")
    }
}

fn module(stem: &str, width: u32, real_call: bool) -> String {
    let (inputs, result) = if width == 32 {
        (
            "%left = trunc i64 %a to i32\n%right = trunc i64 %b to i32",
            "%wide = zext i32 %picked to i64",
        )
    } else {
        (
            "%left = add i64 %a, 0\n%right = add i64 %b, 0",
            "%wide = add i64 %picked, 0",
        )
    };
    let after = if real_call {
        "%called = call i64 @rotate(i64 %wide)\n%answer = xor i64 %called, %carry"
    } else {
        "%answer = xor i64 %wide, %carry"
    };
    format!(
        "target datalayout = \"e-p:64:64-i64:64-n32:64-S128\"\n\
         target triple = \"wasm64-unknown-unknown\"\n\
         declare i{width} @llvm.{stem}.i{width}(i{width}, i{width})\n\
         define i64 @rotate(i64 %value) noinline {{\n\
           %high = shl i64 %value, 17\n\
           %low = lshr i64 %value, 47\n\
           %rotated = or i64 %high, %low\n\
           ret i64 %rotated\n}}\n\
         define i64 @pick(i64 %a, i64 %b, i64 %carry) {{\n\
           {inputs}\n\
           %picked = call i{width} @llvm.{stem}.i{width}(i{width} %left, i{width} %right)\n\
           {result}\n{after}\nret i64 %answer\n}}\n"
    )
}

fn choice(stem: &str, width: u32, left: u64, right: u64) -> u64 {
    let mask = u64::MAX >> (64 - width);
    let left = left & mask;
    let right = right & mask;
    let less = if stem.starts_with('s') {
        let shift = 64 - width;
        ((left << shift) as i64) < ((right << shift) as i64)
    } else {
        left < right
    };
    if less == stem.ends_with("min") {
        left
    } else {
        right
    }
}

#[test]
fn scalar_min_max_are_leaves_and_keep_values_across_real_calls() {
    let inputs = [
        0,
        1,
        u64::MAX,
        0x8000_0000,
        0x7fff_ffff,
        0x8000_0000_0000_0000,
        0x7fff_ffff_ffff_ffff,
        0xfedc_ba98_7654_3210,
    ];
    let mut executed = 0;
    for level in [0, 3] {
        for width in [32, 64] {
            for stem in ["umin", "umax", "smin", "smax"] {
                for real_call in [false, true] {
                    let source = module(stem, width, real_call);
                    let bytes = LlvmFrontend::new(LlvmFrontendOptions {
                        entry: String::new(),
                        opt_level: level,
                        stub_unlowerable: false,
                        ..Default::default()
                    })
                    .image(source.as_bytes())
                    .expect("min/max fixture lowers");
                    let bodies = Bodies::open(&bytes).expect("image opens");
                    let shaped = shape_ir(
                        &bodies,
                        &ShapeOptions::inert(),
                        &mut Metrics::default(),
                    )
                    .expect("fixture shapes");
                    let body = shaped
                        .bodies()
                        .iter()
                        .find(|body| shaped.name(body) == b"pick")
                        .expect("choice body exists");
                    if !real_call {
                        assert!(
                            shaped.window(body).iter().all(|step| {
                                access(step.opcode).is_none()
                                    && step.opcode
                                        != executable::Opcode::PushFrameSave
                                    && step.opcode
                                        != executable::Opcode::PopFrameRestore
                            }),
                            "{stem}.i{width} at O{level} must not spill or save a call frame"
                        );
                    }
                    for left in inputs {
                        for right in inputs {
                            let carry = 0xa53c_97e1_f00d_cafe;
                            let mut lent = Lent {
                                registers: [0xdead_beef_fedc_ab98;
                                    executable::REGISTER_SET_WIDTH],
                                memory: [0; 65_536],
                            };
                            lent.registers
                                [usize::from(Register::R0.number())] = left;
                            lent.registers
                                [usize::from(Register::R1.number())] = right;
                            lent.registers
                                [usize::from(Register::R2.number())] = carry;
                            polytime_backend_interpret::run(
                                &shaped,
                                body.record,
                                &mut lent,
                                &InterpretOptions::default(),
                                &(),
                            )
                            .expect("choice executes");
                            let expected = choice(stem, width, left, right);
                            let expected = if real_call {
                                expected.rotate_left(17)
                            } else {
                                expected
                            } ^ carry;
                            assert_eq!(
                                lent.registers[0], expected,
                                "{stem}.i{width}, O{level}, real_call={real_call}, left={left:#x}, right={right:#x}"
                            );
                            executed += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(executed, 2048);
}
