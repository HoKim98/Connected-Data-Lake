//! Pointer width belongs to the LLVM address space, independently of a value.

#![feature(const_trait_impl)]

use polyasm_format::{access::access, executable, register::Register};
use polytime_backend_interpret::{Calling, Environment, InterpretOptions};
use polytime_backend_jit::analysis::{Bodies, Metrics, ShapeOptions, shape_ir};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    environment::Ranged,
};
use polytime_frontend_llvm::{LlvmFrontend, options::LlvmFrontendOptions};

const HIGH: u64 = 0x1234_5678_0000_0000;
const STACK: u64 = HIGH + 8192;
const PAGE: usize = 4096;

struct Lent {
    registers: [u64; executable::REGISTER_SET_WIDTH],
    low: [u8; PAGE],
    high: [u8; PAGE],
    stack: [u8; PAGE],
    accessed: Vec<u64>,
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: HIGH + PAGE as u64,
                stack_base: STACK,
                stack_bytes: PAGE as u64,
                max_access_bytes: 8,
                read_only_bytes: 0,
            },
            ..Default::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.low
    }

    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        self.accessed.push(ranged.at);
        let (base, bytes) = if ranged.at >= STACK {
            (STACK, &self.stack)
        } else if ranged.at >= HIGH {
            (HIGH, &self.high)
        } else {
            (0, &self.low)
        };
        let start = usize::try_from(ranged.at.checked_sub(base)?).ok()?;
        bytes.get(start..start.checked_add(ranged.len)?)
    }

    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        self.accessed.push(ranged.at);
        let (base, bytes) = if ranged.at >= STACK {
            (STACK, &mut self.stack)
        } else if ranged.at >= HIGH {
            (HIGH, &mut self.high)
        } else {
            (0, &mut self.low)
        };
        let start = usize::try_from(ranged.at.checked_sub(base)?).ok()?;
        bytes.get_mut(start..start.checked_add(ranged.len)?)
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn call(&mut self, _: Calling<'_>) -> Result<usize> {
        panic!("a memory access cannot require a host binding")
    }

    fn enter(&mut self, _: u32) -> Result<u32> {
        panic!("the interpreter owns the fixture's calls")
    }
}

#[test]
fn each_integer_width_uses_its_pointer_address_space() {
    let mut executions = 0;
    let mut failures = Vec::new();
    for level in [0, 3] {
        for width in [8, 16, 32, 64] {
            for space in [0, 1] {
                let pointer = if space == 0 {
                    String::from("ptr")
                } else {
                    String::from("ptr addrspace(1)")
                };
                let result = if width == 64 {
                    String::from("ret i64 %loaded")
                } else {
                    format!(
                        "%result = zext i{width} %loaded to i64\n ret i64 %result"
                    )
                };
                let source = format!(
                    "target datalayout = \"e-p:64:64-p1:32:32-i64:64-n32:64-S128\"\n\
                     target triple = \"wasm64-unknown-unknown\"\n\
                     define i64 @access({pointer} %pointer, {pointer} %source, i{width} %value) {{\n\
                     %offset = getelementptr i8, {pointer} %pointer, i32 3\n\
                     store volatile i{width} %value, {pointer} %offset, align 1\n\
                     %read_at = getelementptr i8, {pointer} %source, i32 3\n\
                     %loaded = load volatile i{width}, {pointer} %read_at, align 1\n\
                     {result}\n}}\n"
                );
                let bytes = LlvmFrontend::new(LlvmFrontendOptions {
                    entry: String::new(),
                    opt_level: level,
                    stub_unlowerable: false,
                    memory_bytes: PAGE as u64,
                    ..Default::default()
                })
                .image(source.as_bytes())
                .expect("integer memory fixture lowers");
                let bodies =
                    Bodies::open(&bytes).expect("the canonical image opens");
                for options in [ShapeOptions::inert(), ShapeOptions::default()]
                {
                    let shaped =
                        shape_ir(&bodies, &options, &mut Metrics::default())
                            .expect("memory shaping succeeds");
                    let body = shaped
                        .bodies()
                        .iter()
                        .find(|body| shaped.name(body) == b"access")
                        .expect("the original body exists");
                    let accesses: Vec<_> = shaped
                        .window(body)
                        .iter()
                        .filter_map(|step| access(step.opcode))
                        .collect();
                    assert_eq!(accesses.len(), 2);
                    assert!(accesses.iter().all(|access| access.address_bytes
                        == if space == 0 { 8 } else { 4 }));
                    for input in [
                        0,
                        42,
                        0x8000_0000_0000_0000,
                        u64::MAX,
                        0xfedc_ba98_7654_3210,
                    ] {
                        let mut lent = Lent {
                            registers: [0xa5a5_a5a5_a5a5_a5a5;
                                executable::REGISTER_SET_WIDTH],
                            low: [0x5a; PAGE],
                            high: [0xa5; PAGE],
                            stack: [0; PAGE],
                            accessed: Vec::new(),
                        };
                        lent.registers[usize::from(Register::R0.number())] =
                            HIGH + 64;
                        lent.registers[usize::from(Register::R1.number())] =
                            HIGH + 96;
                        lent.registers[usize::from(Register::R2.number())] =
                            input;
                        let initial = if space == 0 {
                            &mut lent.high
                        } else {
                            &mut lent.low
                        };
                        initial[99..99 + width as usize / 8].copy_from_slice(
                            &input.to_le_bytes()[..width as usize / 8],
                        );
                        polytime_backend_interpret::run(
                            &shaped,
                            body.record,
                            &mut lent,
                            &InterpretOptions::default(),
                            &(),
                        )
                        .expect("the original memory operation executes");
                        let expected = input & (u64::MAX >> (64 - width));
                        let observed =
                            lent.registers[usize::from(Register::R0.number())];
                        if observed != expected {
                            failures.push(format!("space={space}, width={width}: value={observed:#x}, expected={expected:#x}"));
                        }
                        let at = if space == 0 { HIGH + 67 } else { 67 };
                        if lent.accessed != [at, at + 32] {
                            failures.push(format!(
                                "level={level}, value_width={width}, address_space={space}, input={input:#018x}: accessed={:?}, expected={at:#018x}",
                                lent.accessed,
                            ));
                        }
                        let written =
                            if space == 0 { &lent.high } else { &lent.low };
                        let expected_bytes = input.to_le_bytes();
                        if written[67..67 + width as usize / 8]
                            != expected_bytes[..width as usize / 8]
                        {
                            failures.push(format!("value bytes were written through the wrong address space {space}"));
                        }
                        let untouched =
                            if space == 0 { &lent.low } else { &lent.high };
                        if !untouched.iter().all(|byte| {
                            *byte == if space == 0 { 0x5a } else { 0xa5 }
                        }) {
                            failures.push(format!("the unrelated address space changed for {space}"));
                        }
                        executions += 1;
                    }
                }
            }
        }
    }
    assert_eq!(executions, 160);
    assert!(
        failures.is_empty(),
        "{executions} executed, {} observations failed: {}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn recursive_frames_keep_full_width_addresses_and_values() {
    let source = r#"
        target datalayout = "e-p:64:64-i64:64-n32:64-S128"
        target triple = "wasm64-unknown-unknown"
        define i64 @frame(i64 %depth, i64 %value) noinline optnone {
        entry:
            %slot = alloca i64, align 8
            store volatile i64 %value, ptr %slot, align 8
            %done = icmp eq i64 %depth, 0
            br i1 %done, label %base, label %next
        base:
            %last = load volatile i64, ptr %slot, align 8
            ret i64 %last
        next:
            %less = sub i64 %depth, 1
            %changed = add i64 %value, 4294967297
            %child = call i64 @frame(i64 %less, i64 %changed)
            %current = load volatile i64, ptr %slot, align 8
            %result = xor i64 %child, %current
            ret i64 %result
        }
    "#;
    let mut executions = 0;
    for level in [0, 3] {
        let bytes = LlvmFrontend::new(LlvmFrontendOptions {
            entry: String::new(),
            opt_level: level,
            stub_unlowerable: false,
            memory_bytes: PAGE as u64,
            ..Default::default()
        })
        .image(source.as_bytes())
        .expect("recursive pointer fixture lowers");
        let bodies = Bodies::open(&bytes).expect("the canonical image opens");
        for options in [ShapeOptions::inert(), ShapeOptions::default()] {
            let shaped = shape_ir(&bodies, &options, &mut Metrics::default())
                .expect("recursive memory shaping succeeds");
            let body = shaped
                .bodies()
                .iter()
                .find(|body| shaped.name(body) == b"frame")
                .expect("the original recursive body remains");
            let accesses: Vec<_> = shaped
                .window(body)
                .iter()
                .filter_map(|step| access(step.opcode))
                .collect();
            assert!(!accesses.is_empty());
            assert!(accesses.iter().all(|access| access.address_bytes == 8));
            for depth in [0_u64, 1, 2, 8, 16] {
                for input in [42_u64, u64::MAX, 0xfedc_ba98_7654_3210] {
                    let mut lent = Lent {
                        registers: [0xa5a5_a5a5_a5a5_a5a5;
                            executable::REGISTER_SET_WIDTH],
                        low: [0x5a; PAGE],
                        high: [0xa5; PAGE],
                        stack: [0; PAGE],
                        accessed: Vec::new(),
                    };
                    lent.registers[usize::from(Register::R0.number())] = depth;
                    lent.registers[usize::from(Register::R1.number())] = input;
                    polytime_backend_interpret::run(
                        &shaped,
                        body.record,
                        &mut lent,
                        &InterpretOptions::default(),
                        &(),
                    )
                    .expect("the recursive original body executes");
                    let expected = (0..=depth).fold(0, |value, turn| {
                        value ^ input.wrapping_add(turn * 4294967297)
                    });
                    assert_eq!(
                        lent.registers[usize::from(Register::R0.number())],
                        expected
                    );
                    assert!(!lent.accessed.is_empty());
                    assert!(lent.accessed.iter().all(|at| *at >= STACK && *at < STACK + PAGE as u64));
                    assert!(lent.low.iter().all(|byte| *byte == 0x5a));
                    assert!(lent.high.iter().all(|byte| *byte == 0xa5));
                    executions += 1;
                }
            }
        }
    }
    assert_eq!(executions, 60);
}
