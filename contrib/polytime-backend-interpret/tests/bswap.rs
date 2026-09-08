//! Byte reversal executes from the canonical wire with every destination bit
//! checked.

use polyasm_format::{
    bank::IntegerFile,
    executable::{
        CallingConvention, DefinedFunction, Function, Image, Linkage, Opcode,
        STACK_POINTER,
    },
    operands::{self, OpCode},
    register::{Banked, Register},
    spill::Slot,
};
use polytime_backend_interpret::{
    Calling, Environment, InterpretBackend, InterpretOptions, Reach, run,
};
use polytime_backend_jit::analysis::{Bodies, Metrics, ShapeOptions, shape_ir};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    machine::Emitter,
};
use polytime_machine_polyasm::{Body, OPERAND_OFFSET, image::envelope};

const POISON: u64 = 0xdead_beef_8765_4321;
const UPPER_BITS: [u64; 4] = [
    0,
    0x0000_0000_0001_0000,
    0x8000_0000_0000_0000,
    0xffff_ffff_ffff_0000,
];
const PRIVATE: Slot = Slot { index: u16::MAX };

struct Lent {
    registers: [u64; Register::WIDTH],
    floats: [u64; Register::WIDTH],
    memory: [u8; 256],
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            registers: [POISON; Register::WIDTH],
            floats: [POISON; Register::WIDTH],
            memory: [0xa5; 256],
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: 256,
                stack_base: 128,
                stack_bytes: 128,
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

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        panic!("byte reversal has no host-call effect")
    }
}

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn image(records: Vec<Body>) -> Bodies {
    let mut image = Image::empty(Some(0));
    for (ordinal, body) in records.into_iter().enumerate() {
        let emitted = body.finish().unwrap();
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: format!("record-{ordinal:04}"),
            params: vec![],
            returns: vec![],
            stream: emitted.stream,
            relocations: emitted.relocations,
        }));
    }
    Bodies::open(&envelope(&image, 256).unwrap()).unwrap()
}

#[test]
fn all_sixteen_bit_inputs_execute_with_poison_and_aliasing() {
    for answer in [Register::R0, Register::R1] {
        let mut body = Body::new(OPERAND_OFFSET);
        body.emit(&OpCode::Bswap16(operands::Bswap16 {
            into: integer(answer),
            from: integer(Register::R1),
        }))
        .unwrap();
        body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        let decoded = image(vec![body]);
        for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
            let options = InterpretOptions {
                shape,
                ..Default::default()
            };
            let bodies =
                shape_ir(&decoded, &options.shape, &mut Metrics::default())
                    .unwrap();
            assert_eq!(
                bodies
                    .steps()
                    .iter()
                    .filter(|step| step.live && step.opcode == Opcode::Bswap16)
                    .count(),
                1
            );
            let mut environment = Lent::default();
            for upper in UPPER_BITS {
                for low in 0..=u16::MAX {
                    let source = upper | u64::from(low);
                    environment.registers.fill(POISON);
                    environment.registers[usize::from(Register::R1.number())] =
                        source;
                    run(&bodies, 0, &mut environment, &options, &()).unwrap();
                    // The independent byte-array oracle also states that the
                    // whole register, rather than only its low half, is
                    // written.
                    let expected =
                        u64::from(u16::from_be_bytes(low.to_le_bytes()));
                    assert_eq!(
                        environment.registers[usize::from(answer.number())],
                        expected,
                        "source={source:#018x}, answer={answer:?}"
                    );
                    if answer != Register::R1 {
                        assert_eq!(
                            environment.registers
                                [usize::from(Register::R1.number())],
                            source
                        );
                    }
                }
            }
            assert_eq!(environment.memory, [0xa5; 256]);
            assert_eq!(environment.floats, [POISON; Register::WIDTH]);
        }
    }
}

#[test]
fn every_register_pair_defines_the_whole_answer() {
    for from in Register::EVERY {
        for into in Register::EVERY {
            for source in [0, 0x0008, 0x8000, 0xffff, 0xfedc_ba98_7654_3210_u64]
            {
                let mut body = Body::new(OPERAND_OFFSET);
                for opcode in [
                    OpCode::Xconst64(operands::Xconst64 {
                        into: integer(from),
                        immediate: source.cast_signed(),
                    }),
                    OpCode::Bswap16(operands::Bswap16 {
                        into: integer(into),
                        from: integer(from),
                    }),
                    OpCode::Xmov(operands::Xmov {
                        into: integer(Register::R0),
                        from: integer(into),
                    }),
                    OpCode::Ret(operands::Ret {}),
                ] {
                    body.emit(&opcode).unwrap();
                }
                let bodies = image(vec![body]);
                let bytes = source.to_le_bytes();
                let answer =
                    u64::from(u16::from_be_bytes([bytes[0], bytes[1]]));
                let mut environment = Lent::default();
                run(
                    &bodies,
                    0,
                    &mut environment,
                    &InterpretOptions::default(),
                    &(),
                )
                .unwrap();
                let mut expected = [POISON; Register::WIDTH];
                expected[usize::from(STACK_POINTER.number())] = 256;
                expected[usize::from(from.number())] = source;
                expected[usize::from(into.number())] = answer;
                expected[usize::from(Register::R0.number())] = answer;
                assert_eq!(
                    environment.registers, expected,
                    "{from:?} -> {into:?}"
                );
                assert_eq!(environment.memory, [0xa5; 256]);
                assert_eq!(environment.floats, [POISON; Register::WIDTH]);

                // Shaping may remove an intermediate register write, so the
                // resulting value is made observable through the return ABI.
                let mut environment = Lent::default();
                InterpretBackend::default()
                    .perform(&bodies, Reach::Loaded, &mut environment)
                    .unwrap();
                assert_eq!(
                    environment.registers[usize::from(Register::R0.number())],
                    answer,
                    "{from:?} -> {into:?}"
                );
                assert_eq!(environment.memory, [0xa5; 256]);
                assert_eq!(environment.floats, [POISON; Register::WIDTH]);
            }
        }
    }
}

#[test]
fn each_byte_reversal_width_reads_its_own_source_bits() {
    let mut body = Body::new(OPERAND_OFFSET);
    for opcode in [
        OpCode::Bswap16(operands::Bswap16 {
            into: integer(Register::R0),
            from: integer(Register::R1),
        }),
        OpCode::Bswap32(operands::Bswap32 {
            into: integer(Register::R2),
            from: integer(Register::R1),
        }),
        OpCode::Bswap64(operands::Bswap64 {
            into: integer(Register::R3),
            from: integer(Register::R1),
        }),
        OpCode::Ret(operands::Ret {}),
    ] {
        body.emit(&opcode).unwrap();
    }
    let bodies = image(vec![body]);
    for source in [0, 0x0008, 0x8000, u64::MAX, 0xfedc_ba98_7654_3210] {
        for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
            let mut environment = Lent::default();
            environment.registers[usize::from(Register::R1.number())] = source;
            InterpretBackend::new(InterpretOptions {
                shape,
                ..Default::default()
            })
            .perform(&bodies, Reach::Loaded, &mut environment)
            .unwrap();
            let bytes = source.to_le_bytes();
            assert_eq!(
                environment.registers[usize::from(Register::R0.number())],
                u64::from(u16::from_be_bytes([bytes[0], bytes[1]]))
            );
            assert_eq!(
                environment.registers[usize::from(Register::R2.number())],
                u64::from(u32::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3]
                ]))
            );
            assert_eq!(
                environment.registers[usize::from(Register::R3.number())],
                u64::from_be_bytes(bytes)
            );
            assert_eq!(
                environment.registers[usize::from(Register::R1.number())],
                source
            );
        }
    }
}

#[test]
fn an_ethernet_type_branch_observes_only_the_swapped_half_word() {
    let mut body = Body::new(OPERAND_OFFSET);
    let drop_packet = body.label();
    for opcode in [
        OpCode::Bswap16(operands::Bswap16 {
            into: integer(Register::R0),
            from: integer(Register::R1),
        }),
        OpCode::BrIfXeq32I32(operands::BrIfXeq32I32 {
            lhs: integer(Register::R0),
            rhs: 0x0800,
            target: u32::try_from(drop_packet).unwrap(),
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 2,
        }),
        OpCode::Ret(operands::Ret {}),
    ] {
        body.emit(&opcode).unwrap();
    }
    body.bind(drop_packet).unwrap();
    body.emit(&OpCode::Xconst64(operands::Xconst64 {
        into: integer(Register::R0),
        immediate: 1,
    }))
    .unwrap();
    body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    let bodies = image(vec![body]);
    for upper in UPPER_BITS {
        for network_bytes in [[0x08, 0x00], [0x86, 0xdd], [0x08, 0x06], [0, 0]]
        {
            for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                let mut environment = Lent::default();
                environment.registers[usize::from(Register::R1.number())] =
                    upper | u64::from(u16::from_le_bytes(network_bytes));
                InterpretBackend::new(InterpretOptions {
                    shape,
                    ..Default::default()
                })
                .perform(&bodies, Reach::Loaded, &mut environment)
                .unwrap();
                assert_eq!(
                    environment.registers[usize::from(Register::R0.number())],
                    if network_bytes == [0x08, 0x00] { 1 } else { 2 }
                );
            }
        }
    }
}

#[test]
fn calls_branches_and_private_slots_keep_the_narrow_result_separate() {
    for indirect in [false, true] {
        let mut caller = Body::new(OPERAND_OFFSET);
        let after_call = caller.label();
        for opcode in [
            OpCode::XSpill64(operands::XSpill64 {
                slot: PRIVATE,
                value: integer(Register::R1),
            }),
            OpCode::Bswap16(operands::Bswap16 {
                into: integer(Register::R0),
                from: integer(Register::R1),
            }),
            OpCode::BrIfNot(operands::BrIfNot {
                condition: integer(Register::R4),
                target: u32::try_from(after_call).unwrap(),
            }),
        ] {
            caller.emit(&opcode).unwrap();
        }
        let call = if indirect {
            OpCode::CallIndirect(operands::CallIndirect {
                target: integer(Register::R5),
            })
        } else {
            OpCode::Call(operands::Call { record: 1 })
        };
        caller.emit(&call).unwrap();
        caller.bind(after_call).unwrap();
        for opcode in [
            OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R2),
                slot: PRIVATE,
            }),
            OpCode::Bswap16(operands::Bswap16 {
                into: integer(Register::R2),
                from: integer(Register::R2),
            }),
            OpCode::Ret(operands::Ret {}),
        ] {
            caller.emit(&opcode).unwrap();
        }
        let mut callee = Body::new(OPERAND_OFFSET);
        for opcode in [
            OpCode::XSpill64(operands::XSpill64 {
                slot: PRIVATE,
                value: integer(Register::R0),
            }),
            OpCode::Bswap16(operands::Bswap16 {
                into: integer(Register::R0),
                from: integer(Register::R0),
            }),
            OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R3),
                slot: PRIVATE,
            }),
            OpCode::Ret(operands::Ret {}),
        ] {
            callee.emit(&opcode).unwrap();
        }
        let bodies = image(vec![caller, callee]);
        for source in [0, 0x0008, 0x8000, u64::MAX, 0xfedc_ba98_7654_3210] {
            for taken in [false, true] {
                for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                    let mut environment = Lent::default();
                    environment.registers[usize::from(Register::R1.number())] =
                        source;
                    environment.registers[usize::from(Register::R4.number())] =
                        u64::from(taken);
                    environment.registers[usize::from(Register::R5.number())] =
                        u64::from(bodies.bodies()[1].pc);
                    let ran = InterpretBackend::new(InterpretOptions {
                        shape,
                        ..Default::default()
                    })
                    .perform(&bodies, Reach::Loaded, &mut environment)
                    .unwrap();
                    let bytes = source.to_le_bytes();
                    let expected =
                        u64::from(u16::from_be_bytes([bytes[0], bytes[1]]));
                    assert_eq!(
                        environment.registers
                            [usize::from(Register::R2.number())],
                        expected
                    );
                    assert_eq!(
                        environment.registers
                            [usize::from(Register::R1.number())],
                        source
                    );
                    assert_eq!(
                        environment.registers
                            [usize::from(Register::R0.number())],
                        if taken { source & 0xffff } else { expected }
                    );
                    assert_eq!(
                        environment.registers
                            [usize::from(Register::R3.number())],
                        if taken { expected } else { POISON }
                    );
                    assert_eq!(ran.depth, u32::from(taken));
                    assert_eq!(environment.memory, [0xa5; 256]);
                    assert_eq!(environment.floats, [POISON; Register::WIDTH]);
                }
            }
        }
    }
}
