//! Branch constants retain their declared sign, and tables remain in their
//! body.

mod fixture;

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_backend_interpret::{
    Calling, Environment, InterpretBackend, InterpretOptions, Reach,
};
use polytime_backend_jit::analysis::{Bodies, ShapeOptions};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    machine::Emitter,
};

use fixture::{Body, Guest, OPERAND_OFFSET};

const INPUT: Banked<IntegerFile> = Banked {
    register: Register::R1,
    file: IntegerFile,
};
const ANSWER: Banked<IntegerFile> = Banked {
    register: Register::R0,
    file: IntegerFile,
};

#[derive(Default)]
struct Lent {
    registers: [u64; polyasm_format::executable::REGISTER_SET_WIDTH],
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows::default(),
            ..Default::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut []
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        panic!("a branch must not call the host")
    }
}

struct Case {
    instruction: OpCode<'static>,
    expected: fn(u64) -> bool,
}

/// Every immediate relation, at both register widths and both encoded widths.
fn cases() -> Vec<Case> {
    vec![
        Case {
            instruction: OpCode::BrIfXeq32I8(operands::BrIfXeq32I8 {
                lhs: INPUT,
                rhs: i8::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) == -128,
        },
        Case {
            instruction: OpCode::BrIfXeq32I8(operands::BrIfXeq32I8 {
                lhs: INPUT,
                rhs: i8::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) == 127,
        },
        Case {
            instruction: OpCode::BrIfXneq32I8(operands::BrIfXneq32I8 {
                lhs: INPUT,
                rhs: i8::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) != -128,
        },
        Case {
            instruction: OpCode::BrIfXneq32I8(operands::BrIfXneq32I8 {
                lhs: INPUT,
                rhs: i8::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) != 127,
        },
        Case {
            instruction: OpCode::BrIfXslt32I8(operands::BrIfXslt32I8 {
                lhs: INPUT,
                rhs: i8::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) < -128,
        },
        Case {
            instruction: OpCode::BrIfXslt32I8(operands::BrIfXslt32I8 {
                lhs: INPUT,
                rhs: i8::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) < 127,
        },
        Case {
            instruction: OpCode::BrIfXslteq32I8(operands::BrIfXslteq32I8 {
                lhs: INPUT,
                rhs: i8::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) <= -128,
        },
        Case {
            instruction: OpCode::BrIfXslteq32I8(operands::BrIfXslteq32I8 {
                lhs: INPUT,
                rhs: i8::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) <= 127,
        },
        Case {
            instruction: OpCode::BrIfXsgt32I8(operands::BrIfXsgt32I8 {
                lhs: INPUT,
                rhs: i8::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) > -128,
        },
        Case {
            instruction: OpCode::BrIfXsgt32I8(operands::BrIfXsgt32I8 {
                lhs: INPUT,
                rhs: i8::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) > 127,
        },
        Case {
            instruction: OpCode::BrIfXsgteq32I8(operands::BrIfXsgteq32I8 {
                lhs: INPUT,
                rhs: i8::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) >= -128,
        },
        Case {
            instruction: OpCode::BrIfXsgteq32I8(operands::BrIfXsgteq32I8 {
                lhs: INPUT,
                rhs: i8::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) >= 127,
        },
        Case {
            instruction: OpCode::BrIfXult32U8(operands::BrIfXult32U8 {
                lhs: INPUT,
                rhs: 1_u8 << 7,
                target: 0,
            }),
            expected: |input| (input as u32) < 128,
        },
        Case {
            instruction: OpCode::BrIfXult32U8(operands::BrIfXult32U8 {
                lhs: INPUT,
                rhs: u8::MAX,
                target: 0,
            }),
            expected: |input| (input as u32) < 255,
        },
        Case {
            instruction: OpCode::BrIfXulteq32U8(operands::BrIfXulteq32U8 {
                lhs: INPUT,
                rhs: 1_u8 << 7,
                target: 0,
            }),
            expected: |input| (input as u32) <= 128,
        },
        Case {
            instruction: OpCode::BrIfXulteq32U8(operands::BrIfXulteq32U8 {
                lhs: INPUT,
                rhs: u8::MAX,
                target: 0,
            }),
            expected: |input| (input as u32) <= 255,
        },
        Case {
            instruction: OpCode::BrIfXugt32U8(operands::BrIfXugt32U8 {
                lhs: INPUT,
                rhs: 1_u8 << 7,
                target: 0,
            }),
            expected: |input| (input as u32) > 128,
        },
        Case {
            instruction: OpCode::BrIfXugt32U8(operands::BrIfXugt32U8 {
                lhs: INPUT,
                rhs: u8::MAX,
                target: 0,
            }),
            expected: |input| (input as u32) > 255,
        },
        Case {
            instruction: OpCode::BrIfXugteq32U8(operands::BrIfXugteq32U8 {
                lhs: INPUT,
                rhs: 1_u8 << 7,
                target: 0,
            }),
            expected: |input| (input as u32) >= 128,
        },
        Case {
            instruction: OpCode::BrIfXugteq32U8(operands::BrIfXugteq32U8 {
                lhs: INPUT,
                rhs: u8::MAX,
                target: 0,
            }),
            expected: |input| (input as u32) >= 255,
        },
        Case {
            instruction: OpCode::BrIfXeq32I32(operands::BrIfXeq32I32 {
                lhs: INPUT,
                rhs: i32::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) == -2147483648,
        },
        Case {
            instruction: OpCode::BrIfXeq32I32(operands::BrIfXeq32I32 {
                lhs: INPUT,
                rhs: i32::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) == 2147483647,
        },
        Case {
            instruction: OpCode::BrIfXneq32I32(operands::BrIfXneq32I32 {
                lhs: INPUT,
                rhs: i32::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) != -2147483648,
        },
        Case {
            instruction: OpCode::BrIfXneq32I32(operands::BrIfXneq32I32 {
                lhs: INPUT,
                rhs: i32::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) != 2147483647,
        },
        Case {
            instruction: OpCode::BrIfXslt32I32(operands::BrIfXslt32I32 {
                lhs: INPUT,
                rhs: i32::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) < -2147483648,
        },
        Case {
            instruction: OpCode::BrIfXslt32I32(operands::BrIfXslt32I32 {
                lhs: INPUT,
                rhs: i32::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) < 2147483647,
        },
        Case {
            instruction: OpCode::BrIfXslteq32I32(operands::BrIfXslteq32I32 {
                lhs: INPUT,
                rhs: i32::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) <= -2147483648,
        },
        Case {
            instruction: OpCode::BrIfXslteq32I32(operands::BrIfXslteq32I32 {
                lhs: INPUT,
                rhs: i32::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) <= 2147483647,
        },
        Case {
            instruction: OpCode::BrIfXsgt32I32(operands::BrIfXsgt32I32 {
                lhs: INPUT,
                rhs: i32::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) > -2147483648,
        },
        Case {
            instruction: OpCode::BrIfXsgt32I32(operands::BrIfXsgt32I32 {
                lhs: INPUT,
                rhs: i32::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) > 2147483647,
        },
        Case {
            instruction: OpCode::BrIfXsgteq32I32(operands::BrIfXsgteq32I32 {
                lhs: INPUT,
                rhs: i32::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) >= -2147483648,
        },
        Case {
            instruction: OpCode::BrIfXsgteq32I32(operands::BrIfXsgteq32I32 {
                lhs: INPUT,
                rhs: i32::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i32) >= 2147483647,
        },
        Case {
            instruction: OpCode::BrIfXult32U32(operands::BrIfXult32U32 {
                lhs: INPUT,
                rhs: 1_u32 << 31,
                target: 0,
            }),
            expected: |input| (input as u32) < 2147483648,
        },
        Case {
            instruction: OpCode::BrIfXult32U32(operands::BrIfXult32U32 {
                lhs: INPUT,
                rhs: u32::MAX,
                target: 0,
            }),
            expected: |input| (input as u32) < 4294967295,
        },
        Case {
            instruction: OpCode::BrIfXulteq32U32(operands::BrIfXulteq32U32 {
                lhs: INPUT,
                rhs: 1_u32 << 31,
                target: 0,
            }),
            expected: |input| (input as u32) <= 2147483648,
        },
        Case {
            instruction: OpCode::BrIfXulteq32U32(operands::BrIfXulteq32U32 {
                lhs: INPUT,
                rhs: u32::MAX,
                target: 0,
            }),
            expected: |input| (input as u32) <= 4294967295,
        },
        Case {
            instruction: OpCode::BrIfXugt32U32(operands::BrIfXugt32U32 {
                lhs: INPUT,
                rhs: 1_u32 << 31,
                target: 0,
            }),
            expected: |input| (input as u32) > 2147483648,
        },
        Case {
            instruction: OpCode::BrIfXugt32U32(operands::BrIfXugt32U32 {
                lhs: INPUT,
                rhs: u32::MAX,
                target: 0,
            }),
            expected: |input| (input as u32) > 4294967295,
        },
        Case {
            instruction: OpCode::BrIfXugteq32U32(operands::BrIfXugteq32U32 {
                lhs: INPUT,
                rhs: 1_u32 << 31,
                target: 0,
            }),
            expected: |input| (input as u32) >= 2147483648,
        },
        Case {
            instruction: OpCode::BrIfXugteq32U32(operands::BrIfXugteq32U32 {
                lhs: INPUT,
                rhs: u32::MAX,
                target: 0,
            }),
            expected: |input| (input as u32) >= 4294967295,
        },
        Case {
            instruction: OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
                lhs: INPUT,
                rhs: i8::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) == -128,
        },
        Case {
            instruction: OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
                lhs: INPUT,
                rhs: i8::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) == 127,
        },
        Case {
            instruction: OpCode::BrIfXneq64I8(operands::BrIfXneq64I8 {
                lhs: INPUT,
                rhs: i8::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) != -128,
        },
        Case {
            instruction: OpCode::BrIfXneq64I8(operands::BrIfXneq64I8 {
                lhs: INPUT,
                rhs: i8::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) != 127,
        },
        Case {
            instruction: OpCode::BrIfXslt64I8(operands::BrIfXslt64I8 {
                lhs: INPUT,
                rhs: i8::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) < -128,
        },
        Case {
            instruction: OpCode::BrIfXslt64I8(operands::BrIfXslt64I8 {
                lhs: INPUT,
                rhs: i8::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) < 127,
        },
        Case {
            instruction: OpCode::BrIfXslteq64I8(operands::BrIfXslteq64I8 {
                lhs: INPUT,
                rhs: i8::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) <= -128,
        },
        Case {
            instruction: OpCode::BrIfXslteq64I8(operands::BrIfXslteq64I8 {
                lhs: INPUT,
                rhs: i8::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) <= 127,
        },
        Case {
            instruction: OpCode::BrIfXsgt64I8(operands::BrIfXsgt64I8 {
                lhs: INPUT,
                rhs: i8::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) > -128,
        },
        Case {
            instruction: OpCode::BrIfXsgt64I8(operands::BrIfXsgt64I8 {
                lhs: INPUT,
                rhs: i8::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) > 127,
        },
        Case {
            instruction: OpCode::BrIfXsgteq64I8(operands::BrIfXsgteq64I8 {
                lhs: INPUT,
                rhs: i8::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) >= -128,
        },
        Case {
            instruction: OpCode::BrIfXsgteq64I8(operands::BrIfXsgteq64I8 {
                lhs: INPUT,
                rhs: i8::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) >= 127,
        },
        Case {
            instruction: OpCode::BrIfXult64U8(operands::BrIfXult64U8 {
                lhs: INPUT,
                rhs: 1_u8 << 7,
                target: 0,
            }),
            expected: |input| (input as u64) < 128,
        },
        Case {
            instruction: OpCode::BrIfXult64U8(operands::BrIfXult64U8 {
                lhs: INPUT,
                rhs: u8::MAX,
                target: 0,
            }),
            expected: |input| (input as u64) < 255,
        },
        Case {
            instruction: OpCode::BrIfXulteq64U8(operands::BrIfXulteq64U8 {
                lhs: INPUT,
                rhs: 1_u8 << 7,
                target: 0,
            }),
            expected: |input| (input as u64) <= 128,
        },
        Case {
            instruction: OpCode::BrIfXulteq64U8(operands::BrIfXulteq64U8 {
                lhs: INPUT,
                rhs: u8::MAX,
                target: 0,
            }),
            expected: |input| (input as u64) <= 255,
        },
        Case {
            instruction: OpCode::BrIfXugt64U8(operands::BrIfXugt64U8 {
                lhs: INPUT,
                rhs: 1_u8 << 7,
                target: 0,
            }),
            expected: |input| (input as u64) > 128,
        },
        Case {
            instruction: OpCode::BrIfXugt64U8(operands::BrIfXugt64U8 {
                lhs: INPUT,
                rhs: u8::MAX,
                target: 0,
            }),
            expected: |input| (input as u64) > 255,
        },
        Case {
            instruction: OpCode::BrIfXugteq64U8(operands::BrIfXugteq64U8 {
                lhs: INPUT,
                rhs: 1_u8 << 7,
                target: 0,
            }),
            expected: |input| (input as u64) >= 128,
        },
        Case {
            instruction: OpCode::BrIfXugteq64U8(operands::BrIfXugteq64U8 {
                lhs: INPUT,
                rhs: u8::MAX,
                target: 0,
            }),
            expected: |input| (input as u64) >= 255,
        },
        Case {
            instruction: OpCode::BrIfXeq64I32(operands::BrIfXeq64I32 {
                lhs: INPUT,
                rhs: i32::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) == -2147483648,
        },
        Case {
            instruction: OpCode::BrIfXeq64I32(operands::BrIfXeq64I32 {
                lhs: INPUT,
                rhs: i32::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) == 2147483647,
        },
        Case {
            instruction: OpCode::BrIfXneq64I32(operands::BrIfXneq64I32 {
                lhs: INPUT,
                rhs: i32::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) != -2147483648,
        },
        Case {
            instruction: OpCode::BrIfXneq64I32(operands::BrIfXneq64I32 {
                lhs: INPUT,
                rhs: i32::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) != 2147483647,
        },
        Case {
            instruction: OpCode::BrIfXslt64I32(operands::BrIfXslt64I32 {
                lhs: INPUT,
                rhs: i32::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) < -2147483648,
        },
        Case {
            instruction: OpCode::BrIfXslt64I32(operands::BrIfXslt64I32 {
                lhs: INPUT,
                rhs: i32::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) < 2147483647,
        },
        Case {
            instruction: OpCode::BrIfXslteq64I32(operands::BrIfXslteq64I32 {
                lhs: INPUT,
                rhs: i32::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) <= -2147483648,
        },
        Case {
            instruction: OpCode::BrIfXslteq64I32(operands::BrIfXslteq64I32 {
                lhs: INPUT,
                rhs: i32::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) <= 2147483647,
        },
        Case {
            instruction: OpCode::BrIfXsgt64I32(operands::BrIfXsgt64I32 {
                lhs: INPUT,
                rhs: i32::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) > -2147483648,
        },
        Case {
            instruction: OpCode::BrIfXsgt64I32(operands::BrIfXsgt64I32 {
                lhs: INPUT,
                rhs: i32::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) > 2147483647,
        },
        Case {
            instruction: OpCode::BrIfXsgteq64I32(operands::BrIfXsgteq64I32 {
                lhs: INPUT,
                rhs: i32::MIN.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) >= -2147483648,
        },
        Case {
            instruction: OpCode::BrIfXsgteq64I32(operands::BrIfXsgteq64I32 {
                lhs: INPUT,
                rhs: i32::MAX.cast_unsigned(),
                target: 0,
            }),
            expected: |input| (input as i64) >= 2147483647,
        },
        Case {
            instruction: OpCode::BrIfXult64U32(operands::BrIfXult64U32 {
                lhs: INPUT,
                rhs: 1_u32 << 31,
                target: 0,
            }),
            expected: |input| (input as u64) < 2147483648,
        },
        Case {
            instruction: OpCode::BrIfXult64U32(operands::BrIfXult64U32 {
                lhs: INPUT,
                rhs: u32::MAX,
                target: 0,
            }),
            expected: |input| (input as u64) < 4294967295,
        },
        Case {
            instruction: OpCode::BrIfXulteq64U32(operands::BrIfXulteq64U32 {
                lhs: INPUT,
                rhs: 1_u32 << 31,
                target: 0,
            }),
            expected: |input| (input as u64) <= 2147483648,
        },
        Case {
            instruction: OpCode::BrIfXulteq64U32(operands::BrIfXulteq64U32 {
                lhs: INPUT,
                rhs: u32::MAX,
                target: 0,
            }),
            expected: |input| (input as u64) <= 4294967295,
        },
        Case {
            instruction: OpCode::BrIfXugt64U32(operands::BrIfXugt64U32 {
                lhs: INPUT,
                rhs: 1_u32 << 31,
                target: 0,
            }),
            expected: |input| (input as u64) > 2147483648,
        },
        Case {
            instruction: OpCode::BrIfXugt64U32(operands::BrIfXugt64U32 {
                lhs: INPUT,
                rhs: u32::MAX,
                target: 0,
            }),
            expected: |input| (input as u64) > 4294967295,
        },
        Case {
            instruction: OpCode::BrIfXugteq64U32(operands::BrIfXugteq64U32 {
                lhs: INPUT,
                rhs: 1_u32 << 31,
                target: 0,
            }),
            expected: |input| (input as u64) >= 2147483648,
        },
        Case {
            instruction: OpCode::BrIfXugteq64U32(operands::BrIfXugteq64U32 {
                lhs: INPUT,
                rhs: u32::MAX,
                target: 0,
            }),
            expected: |input| (input as u64) >= 4294967295,
        },
    ]
}

#[test]
fn immediate_relations_extend_the_constant_at_its_declared_width() {
    let inputs = [
        0,
        1,
        126,
        127,
        128,
        129,
        254,
        255,
        256,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ff7f,
        0xffff_ff80,
        0xffff_fffe,
        0xffff_ffff,
        0x1_0000_0000,
        0x1_0000_007f,
        0x1_0000_0080,
        0x1_0000_00ff,
        0x1_8000_0000,
        0x1_ffff_ffff,
        0x7fff_ffff_ffff_ffff,
        0x8000_0000_0000_0000,
        0xffff_ffff_7fff_ffff,
        0xffff_ffff_8000_0000,
        0xffff_ffff_ffff_ff7f,
        0xffff_ffff_ffff_ff80,
        0xffff_ffff_ffff_ffff,
    ];
    let cases = cases();
    assert_eq!(cases.len(), 80);
    for case in cases {
        let mut body = Body::new(OPERAND_OFFSET);
        let taken = body.label();
        assert_eq!(taken, 0);
        body.emit(&case.instruction).unwrap();
        body.emit(&OpCode::Xzero(operands::Xzero { into: ANSWER }))
            .unwrap();
        body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        body.bind(taken).unwrap();
        body.emit(&OpCode::Xone(operands::Xone { into: ANSWER }))
            .unwrap();
        body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        let mut guest = Guest::default();
        guest.record("control/branch", body);
        guest.enter(0);
        let bytes = guest.build().unwrap();
        let bodies = Bodies::open(&bytes).unwrap();
        for input in inputs {
            for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                let mut lent = Lent::default();
                lent.registers[usize::from(Register::R1.number())] = input;
                InterpretBackend::new(InterpretOptions {
                    shape,
                    ..Default::default()
                })
                .perform(&bodies, Reach::Entered(0), &mut lent)
                .unwrap();
                assert_eq!(
                    lent.registers[usize::from(Register::R0.number())],
                    u64::from((case.expected)(input)),
                    "{:?}: {input:#018x}",
                    case.instruction
                );
            }
        }
    }
}

/// The first arm is backward, the second forward, and the last the default.
/// All three carry different results so a transfer to another body cannot pass.
fn switch_body() -> Body {
    let mut body = Body::new(OPERAND_OFFSET);
    let dispatch = body.label();
    let backward = body.label();
    let forward = body.label();
    let default = body.label();
    body.emit(&OpCode::Jump(operands::Jump {
        target: dispatch as u32,
    }))
    .unwrap();
    body.bind(backward).unwrap();
    body.emit(&OpCode::Xconst64(operands::Xconst64 {
        into: ANSWER,
        immediate: 17,
    }))
    .unwrap();
    body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    body.bind(dispatch).unwrap();
    body.emit(&OpCode::BrTable32(operands::BrTable32 {
        index: INPUT,
        arms: &[
            Some(backward as u32),
            Some(forward as u32),
            Some(default as u32),
        ],
    }))
    .unwrap();
    body.bind(forward).unwrap();
    body.emit(&OpCode::Xconst64(operands::Xconst64 {
        into: ANSWER,
        immediate: 23,
    }))
    .unwrap();
    body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    body.bind(default).unwrap();
    body.emit(&OpCode::Xconst64(operands::Xconst64 {
        into: ANSWER,
        immediate: 41,
    }))
    .unwrap();
    body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    body
}

#[test]
fn tables_reach_backward_forward_and_default_arms_in_their_own_body() {
    let mut guest = Guest::default();
    guest.record("control/first", switch_body());
    guest.record("control/second", switch_body());
    guest.record("control/third", switch_body());
    guest.enter(0);
    let bytes = guest.build().unwrap();
    let opened = Bodies::open(&bytes).unwrap();
    let reopened = Bodies::from_ir(&opened).unwrap();
    for bodies in [&opened, &reopened] {
        for record in 0..3 {
            for (input, expected) in [
                (0, 17),
                (1, 23),
                (2, 41),
                (u64::MAX, 41),
                (1 << 32, 17),
                ((1 << 32) + 1, 23),
            ] {
                for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                    let mut lent = Lent::default();
                    lent.registers[usize::from(Register::R1.number())] = input;
                    InterpretBackend::new(InterpretOptions {
                        shape,
                        ..Default::default()
                    })
                    .perform(bodies, Reach::Entered(record), &mut lent)
                    .unwrap();
                    assert_eq!(
                        lent.registers[usize::from(Register::R0.number())],
                        expected,
                        "record {record}, input {input}"
                    );
                }
            }
        }
    }
}
