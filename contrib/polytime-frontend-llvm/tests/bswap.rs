//! Each LLVM byte reversal keeps its own width through emission and shaping.

#![feature(const_trait_impl)]

use polyasm_format::{
    executable::{self, Opcode},
    register::Register,
};
use polytime_backend_interpret::{Calling, Environment, InterpretOptions};
use polytime_backend_jit::analysis::{Bodies, Metrics, ShapeOptions, shape_ir};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
};
use polytime_frontend_llvm::{LlvmFrontend, options::LlvmFrontendOptions};

const SOURCE: &str = include_str!("fixtures/bswap.ll");
const UPPER_BITS: [u64; 4] = [
    0,
    0xffff_ffff_ffff_0000,
    0x8000_0000_0000_0000,
    0x1234_5678_abcd_0000,
];

struct Lent {
    registers: [u64; executable::REGISTER_SET_WIDTH],
    memory: [u8; 4096],
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: 4096,
                stack_base: 2048,
                stack_bytes: 2048,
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
        panic!("a byte reversal cannot call a host binding")
    }

    fn enter(&mut self, _: u32) -> Result<u32> {
        panic!("the interpreter owns the fixture's calls")
    }
}

struct Subject {
    name: &'static str,
    opcode: Opcode,
    expected: fn(u64) -> u64,
}

#[test]
fn every_short_value_keeps_its_width_with_poisoned_upper_bits() {
    let subjects = [
        Subject {
            name: "swap16",
            opcode: Opcode::Bswap16,
            expected: |input| u64::from((input as u16).swap_bytes()),
        },
        Subject {
            name: "swap32",
            opcode: Opcode::Bswap32,
            expected: |input| u64::from((input as u32).swap_bytes()),
        },
        Subject {
            name: "swap64",
            opcode: Opcode::Bswap64,
            expected: u64::swap_bytes,
        },
    ];
    let mut executions = 0;
    for level in [0, 3] {
        let bytes = LlvmFrontend::new(LlvmFrontendOptions {
            entry: String::new(),
            opt_level: level,
            stub_unlowerable: false,
            memory_bytes: 4096,
            ..Default::default()
        })
        .image(SOURCE.as_bytes())
        .expect("all byte reversal widths lower");
        let bodies = Bodies::open(&bytes).expect("the emitted image opens");
        for options in [ShapeOptions::inert(), ShapeOptions::default()] {
            let shaped = shape_ir(&bodies, &options, &mut Metrics::default())
                .expect("byte reversal shaping succeeds");
            for subject in &subjects {
                let body = shaped
                    .bodies()
                    .iter()
                    .find(|body| shaped.name(body) == subject.name.as_bytes())
                    .expect("the original function remains present");
                let reversals: Vec<_> = shaped
                    .window(body)
                    .iter()
                    .filter_map(|step| {
                        matches!(
                            step.opcode,
                            Opcode::Bswap16 | Opcode::Bswap32 | Opcode::Bswap64
                        )
                        .then_some(step.opcode)
                    })
                    .collect();
                assert_eq!(reversals, [subject.opcode]);
                let mut lent = Lent {
                    registers: [0; executable::REGISTER_SET_WIDTH],
                    memory: [0; 4096],
                };
                for upper in UPPER_BITS {
                    for low in 0..=u16::MAX {
                        let input = upper | u64::from(low);
                        lent.registers.fill(0xa5a5_a5a5_a5a5_a5a5);
                        lent.registers[usize::from(Register::R0.number())] =
                            input;
                        polytime_backend_interpret::run(
                            &shaped,
                            body.record,
                            &mut lent,
                            &InterpretOptions::default(),
                            &(),
                        )
                        .expect("the original emitted byte reversal executes");
                        assert_eq!(
                            lent.registers[usize::from(Register::R0.number())],
                            (subject.expected)(input),
                            "{} at {input:#018x}, frontend level {level}",
                            subject.name,
                        );
                        executions += 1;
                    }
                }
            }
        }
    }
    assert_eq!(executions, 3_145_728);
}
