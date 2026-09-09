//! A dying left operand can be reused without changing floating evaluation.

#![feature(const_trait_impl)]

use polyasm_format::executable::{Opcode, REGISTER_SET_WIDTH};
use polytime_backend_interpret::{Calling, Environment, InterpretOptions};
use polytime_backend_jit::analysis::{Bodies, Metrics, ShapeOptions, shape_ir};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
};
use polytime_frontend_llvm::{LlvmFrontend, options::LlvmFrontendOptions};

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

const PREFIX: &str = "target datalayout = \"e-p:32:32-i64:64-n32-S128\"\ntarget triple = \"wasm32-unknown-unknown\"\n";

fn lowered(source: &str, level: u8, options: &ShapeOptions) -> Bodies {
    let image = LlvmFrontend::new(LlvmFrontendOptions {
        entry: String::new(),
        opt_level: level,
        stub_unlowerable: false,
        ..Default::default()
    })
    .image(source.as_bytes())
    .expect("float fixture lowers");
    let bodies = Bodies::open(&image).unwrap();
    shape_ir(&bodies, options, &mut Metrics::default()).unwrap()
}

fn execute(bodies: &Bodies, args: &[u64]) -> Lent {
    let body = bodies
        .bodies()
        .iter()
        .find(|body| bodies.name(body) == b"compute")
        .unwrap();
    let mut lent = Lent {
        registers: [0xa5a5_a5a5_a5a5_a5a5; REGISTER_SET_WIDTH],
        floats: [0x7ff0_dead_beef_cafe; REGISTER_SET_WIDTH],
        memory: vec![0xa5; 8192],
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
    lent
}

fn inputs(width: u32) -> &'static [u64] {
    if width == 32 {
        &[
            0,
            0x8000_0000,
            1,
            0x007f_ffff,
            0x3f80_0000,
            0xbf00_0000,
            0x7f7f_ffff,
            0x7f80_0000,
            0xff80_0000,
            0x7f80_1234,
            0xff80_5678,
            0x7fc0_abcd,
            0xffc0_dcba,
        ]
    } else {
        &[
            0,
            0x8000_0000_0000_0000,
            1,
            0x000f_ffff_ffff_ffff,
            0x3ff0_0000_0000_0000,
            0xbfe0_0000_0000_0000,
            0x7fef_ffff_ffff_ffff,
            0x7ff0_0000_0000_0000,
            0xfff0_0000_0000_0000,
            0x7ff0_0000_0000_1234,
            0xfff0_0000_0000_5678,
            0x7ff8_0000_0000_abcd,
            0xfff8_0000_0000_dcba,
        ]
    }
}

fn opcode(operation: &str, width: u32) -> Opcode {
    match (operation, width) {
        ("fadd", 32) => Opcode::Fadd32,
        ("fadd", _) => Opcode::Fadd64,
        ("fsub", 32) => Opcode::Fsub32,
        ("fsub", _) => Opcode::Fsub64,
        ("fmul", 32) => Opcode::Fmul32,
        ("fmul", _) => Opcode::Fmul64,
        ("fdiv", 32) => Opcode::Fdiv32,
        ("fdiv", _) => Opcode::Fdiv64,
        _ => unreachable!(),
    }
}

fn prologue(width: u32) -> String {
    let ty = if width == 32 { "float" } else { "double" };
    let narrow = if width == 32 {
        "%left_bits = trunc i64 %left_input to i32\n%right_bits = trunc i64 %right_input to i32"
    } else {
        "%left_bits = add i64 %left_input, 0\n%right_bits = add i64 %right_input, 0"
    };
    format!(
        "{narrow}\n%left = bitcast i{width} %left_bits to {ty}\n%right = bitcast i{width} %right_bits to {ty}"
    )
}

fn result(width: u32, value: &str) -> String {
    let ty = if width == 32 { "float" } else { "double" };
    let widen = if width == 32 {
        "%answer = zext i32 %bits to i64\nret i64 %answer"
    } else {
        "ret i64 %bits"
    };
    format!("%bits = bitcast {ty} %{value} to i{width}\n{widen}")
}

fn keep(width: u32, value: &str, address: u32) -> String {
    let ty = if width == 32 { "float" } else { "double" };
    format!(
        "%{value}_kept = bitcast {ty} %{value} to i{width}\nstore volatile i{width} %{value}_kept, ptr inttoptr (i32 {address} to ptr), align 1\n"
    )
}

fn straight(
    width: u32,
    operation: &str,
    live: u8,
    same: bool,
    call: bool,
) -> String {
    let ty = if width == 32 { "float" } else { "double" };
    let right = if same { "left" } else { "right" };
    let preserved = format!(
        "{}{}",
        if live & 1 != 0 {
            keep(width, "left", 8)
        } else {
            String::new()
        },
        if live & 2 != 0 {
            keep(width, "right", 16)
        } else {
            String::new()
        }
    );
    let call = if call { "call void @touch()\n" } else { "" };
    format!(
        "{PREFIX}\ndefine void @touch() noinline {{ store volatile i64 123, ptr inttoptr (i32 64 to ptr), align 8\nret void }}\n\
        define i64 @compute(i64 %left_input, i64 %right_input) {{\n{}\n\
        %updated = {operation} {ty} %left, %{right}\n{call}{preserved}{}\n}}",
        prologue(width),
        result(width, "updated")
    )
}

#[test]
fn only_a_retired_left_operand_is_preferred() {
    for width in [32, 64] {
        for operation in ["fadd", "fsub", "fmul", "fdiv"] {
            for live in 0..4 {
                for same in [false, true] {
                    let bodies = lowered(
                        &straight(width, operation, live, same, false),
                        0,
                        &ShapeOptions::inert(),
                    );
                    let body = bodies
                        .bodies()
                        .iter()
                        .find(|body| bodies.name(body) == b"compute")
                        .unwrap();
                    let update = bodies
                        .window(body)
                        .iter()
                        .find(|step| step.opcode == opcode(operation, width))
                        .unwrap();
                    assert_eq!(
                        update.regs[0] == update.regs[1],
                        live & 1 == 0,
                        "{operation}{width}, live={live}, same={same}: {update:?}"
                    );
                    if !same {
                        assert_eq!(
                            update.regs[0] == update.regs[2],
                            live == 1,
                            "{operation}{width}, live={live}: {update:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn liveness_and_calls_preserve_exact_results_and_live_operands() {
    for width in [32, 64] {
        let bytes = (width / 8) as usize;
        for operation in ["fadd", "fsub", "fmul", "fdiv"] {
            // Both inputs remain live in the reference, forcing a distinct
            // destination. Compare bits rather than IEEE equality so NaN
            // payloads, signaling inputs and either zero remain observable.
            let reference = lowered(
                &straight(width, operation, 3, false, false),
                0,
                &ShapeOptions::inert(),
            );
            let answers: Vec<_> = inputs(width)
                .iter()
                .flat_map(|left| {
                    let reference = &reference;
                    inputs(width).iter().map(move |right| {
                        execute(reference, &[*left, *right]).registers[0]
                    })
                })
                .collect();
            for level in [0, 3] {
                for options in [ShapeOptions::inert(), ShapeOptions::default()]
                {
                    for live in 0..4 {
                        for same in [false, true] {
                            for call in [false, true] {
                                let bodies = lowered(
                                    &straight(
                                        width, operation, live, same, call,
                                    ),
                                    level,
                                    &options,
                                );
                                for (li, left) in
                                    inputs(width).iter().enumerate()
                                {
                                    for (ri, right) in
                                        inputs(width).iter().enumerate()
                                    {
                                        let lent =
                                            execute(&bodies, &[*left, *right]);
                                        let expected = answers[li
                                            * inputs(width).len()
                                            + if same { li } else { ri }];
                                        assert_eq!(
                                            lent.registers[0], expected,
                                            "{operation}{width}, level={level}, live={live}, same={same}, call={call}, left={left:x}, right={right:x}"
                                        );
                                        for (mask, address, value) in
                                            [(1, 8, left), (2, 16, right)]
                                        {
                                            if live & mask != 0 {
                                                assert_eq!(
                                                    &lent.memory[address
                                                        ..address + bytes],
                                                    &value.to_le_bytes()
                                                        [..bytes]
                                                );
                                            } else {
                                                assert_eq!(
                                                    &lent.memory
                                                        [address..address + 8],
                                                    &[0xa5; 8]
                                                );
                                            }
                                        }
                                        if call {
                                            assert_eq!(
                                                &lent.memory[64..72],
                                                &123_u64.to_le_bytes()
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
    }
}

#[test]
fn loop_carries_keep_operand_order_and_old_exit_values() {
    for width in [32, 64] {
        let ty = if width == 32 { "float" } else { "double" };
        for operation in ["fadd", "fsub", "fmul", "fdiv"] {
            let reference = lowered(
                &straight(width, operation, 3, false, false),
                0,
                &ShapeOptions::inert(),
            );
            for swapped in [false, true] {
                for old_exit in [false, true] {
                    let operands = if swapped {
                        "%right, %state"
                    } else {
                        "%state, %right"
                    };
                    let exit = if old_exit { "state" } else { "updated" };
                    let source = format!(
                        "{PREFIX}\ndefine i64 @compute(i64 %left_input, i64 %right_input, i64 %rounds) {{\nentry:\n{}\nbr label %loop\n\
                        loop:\n%state = phi {ty} [%left, %entry], [%updated, %loop]\n%i = phi i64 [0, %entry], [%next, %loop]\n\
                        %updated = {operation} {ty} {operands}\n%next = add i64 %i, 1\n%done = icmp eq i64 %next, %rounds\n\
                        br i1 %done, label %exit, label %loop\nexit:\n%value = phi {ty} [%{exit}, %loop]\n{}\n}}",
                        prologue(width),
                        result(width, "value")
                    );
                    for level in [0, 3] {
                        for options in
                            [ShapeOptions::inert(), ShapeOptions::default()]
                        {
                            let bodies = lowered(&source, level, &options);
                            for left in inputs(width) {
                                for right in inputs(width) {
                                    for rounds in [1, 2, 5] {
                                        let mut expected = *left;
                                        for _ in 0..rounds - u64::from(old_exit)
                                        {
                                            let operands = if swapped {
                                                [*right, expected]
                                            } else {
                                                [expected, *right]
                                            };
                                            expected =
                                                execute(&reference, &operands)
                                                    .registers[0];
                                        }
                                        let actual = execute(
                                            &bodies,
                                            &[*left, *right, rounds],
                                        )
                                        .registers[0];
                                        // LLVM's O3 loop optimizer itself
                                        // commutes fadd/fmul to put the carry
                                        // first. With two different NaNs,
                                        // either original payload can win.
                                        // O0 still requires the exact source
                                        // order for every signaling input.
                                        let nan = |bits| {
                                            if width == 32 {
                                                bits & 0x7fff_ffff > 0x7f80_0000
                                            } else {
                                                bits & 0x7fff_ffff_ffff_ffff
                                                    > 0x7ff0_0000_0000_0000
                                            }
                                        };
                                        if actual != expected
                                            && level == 3
                                            && matches!(
                                                operation,
                                                "fadd" | "fmul"
                                            )
                                            && nan(*left)
                                            && nan(*right)
                                        {
                                            expected = *left;
                                            for _ in
                                                0..rounds - u64::from(old_exit)
                                            {
                                                let operands = if swapped {
                                                    [expected, *right]
                                                } else {
                                                    [*right, expected]
                                                };
                                                expected = execute(
                                                    &reference, &operands,
                                                )
                                                .registers[0];
                                            }
                                        }
                                        assert_eq!(
                                            actual, expected,
                                            "{operation}{width}, level={level}, swapped={swapped}, old_exit={old_exit}, rounds={rounds}, left={left:x}, right={right:x}"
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
}

#[path = "float_destination/chain.rs"]
mod chain;
