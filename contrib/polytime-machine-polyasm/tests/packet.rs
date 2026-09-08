//! Packet instructions retain their fixed roles through both wire emitters.

use polyasm_format::{
    bank::IntegerFile,
    executable::{InstructionRecord, InstructionStream, instructions},
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Finishing, Selecting};
use polytime_machine_polyasm::{
    Body, OPERAND_OFFSET, PolyasmMachine, SCRATCH,
    select::{self, Selected},
};

struct Case {
    instruction: OpCode<'static>,
    tag: u16,
    expected: &'static [u8],
}

fn cases() -> [Case; 20] {
    let answer = Banked {
        register: Register::R31,
        file: IntegerFile,
    };
    let context = Banked {
        register: Register::R6,
        file: IntegerFile,
    };
    let offset = Banked {
        register: Register::R9,
        file: IntegerFile,
    };
    [
        Case {
            instruction: OpCode::PacketDataLoad8Abs(
                operands::PacketDataLoad8Abs {
                    answer,
                    context,
                    displacement: -2,
                },
            ),
            tag: 5376,
            expected: &[31, 6, 0xfe, 0xff, 0xff, 0xff],
        },
        Case {
            instruction: OpCode::PacketDataLoad16BeAbs(
                operands::PacketDataLoad16BeAbs {
                    answer,
                    context,
                    displacement: -2,
                },
            ),
            tag: 5377,
            expected: &[31, 6, 0xfe, 0xff, 0xff, 0xff],
        },
        Case {
            instruction: OpCode::PacketDataLoad32BeAbs(
                operands::PacketDataLoad32BeAbs {
                    answer,
                    context,
                    displacement: -2,
                },
            ),
            tag: 5378,
            expected: &[31, 6, 0xfe, 0xff, 0xff, 0xff],
        },
        Case {
            instruction: OpCode::PacketDataLoad8Ind(
                operands::PacketDataLoad8Ind {
                    answer,
                    context,
                    offset,
                },
            ),
            tag: 5379,
            expected: &[31, 6, 9],
        },
        Case {
            instruction: OpCode::PacketDataLoad16BeInd(
                operands::PacketDataLoad16BeInd {
                    answer,
                    context,
                    offset,
                },
            ),
            tag: 5380,
            expected: &[31, 6, 9],
        },
        Case {
            instruction: OpCode::PacketDataLoad32BeInd(
                operands::PacketDataLoad32BeInd {
                    answer,
                    context,
                    offset,
                },
            ),
            tag: 5381,
            expected: &[31, 6, 9],
        },
        Case {
            instruction: OpCode::PacketMacLoad8Abs(
                operands::PacketMacLoad8Abs {
                    answer,
                    context,
                    displacement: -2,
                },
            ),
            tag: 5382,
            expected: &[31, 6, 0xfe, 0xff, 0xff, 0xff],
        },
        Case {
            instruction: OpCode::PacketMacLoad16BeAbs(
                operands::PacketMacLoad16BeAbs {
                    answer,
                    context,
                    displacement: -2,
                },
            ),
            tag: 5383,
            expected: &[31, 6, 0xfe, 0xff, 0xff, 0xff],
        },
        Case {
            instruction: OpCode::PacketMacLoad32BeAbs(
                operands::PacketMacLoad32BeAbs {
                    answer,
                    context,
                    displacement: -2,
                },
            ),
            tag: 5384,
            expected: &[31, 6, 0xfe, 0xff, 0xff, 0xff],
        },
        Case {
            instruction: OpCode::PacketMacLoad8Ind(
                operands::PacketMacLoad8Ind {
                    answer,
                    context,
                    offset,
                },
            ),
            tag: 5385,
            expected: &[31, 6, 9],
        },
        Case {
            instruction: OpCode::PacketMacLoad16BeInd(
                operands::PacketMacLoad16BeInd {
                    answer,
                    context,
                    offset,
                },
            ),
            tag: 5386,
            expected: &[31, 6, 9],
        },
        Case {
            instruction: OpCode::PacketMacLoad32BeInd(
                operands::PacketMacLoad32BeInd {
                    answer,
                    context,
                    offset,
                },
            ),
            tag: 5387,
            expected: &[31, 6, 9],
        },
        Case {
            instruction: OpCode::PacketNetworkLoad8Abs(
                operands::PacketNetworkLoad8Abs {
                    answer,
                    context,
                    displacement: -2,
                },
            ),
            tag: 5388,
            expected: &[31, 6, 0xfe, 0xff, 0xff, 0xff],
        },
        Case {
            instruction: OpCode::PacketNetworkLoad16BeAbs(
                operands::PacketNetworkLoad16BeAbs {
                    answer,
                    context,
                    displacement: -2,
                },
            ),
            tag: 5389,
            expected: &[31, 6, 0xfe, 0xff, 0xff, 0xff],
        },
        Case {
            instruction: OpCode::PacketNetworkLoad32BeAbs(
                operands::PacketNetworkLoad32BeAbs {
                    answer,
                    context,
                    displacement: -2,
                },
            ),
            tag: 5390,
            expected: &[31, 6, 0xfe, 0xff, 0xff, 0xff],
        },
        Case {
            instruction: OpCode::PacketNetworkLoad8Ind(
                operands::PacketNetworkLoad8Ind {
                    answer,
                    context,
                    offset,
                },
            ),
            tag: 5391,
            expected: &[31, 6, 9],
        },
        Case {
            instruction: OpCode::PacketNetworkLoad16BeInd(
                operands::PacketNetworkLoad16BeInd {
                    answer,
                    context,
                    offset,
                },
            ),
            tag: 5392,
            expected: &[31, 6, 9],
        },
        Case {
            instruction: OpCode::PacketNetworkLoad32BeInd(
                operands::PacketNetworkLoad32BeInd {
                    answer,
                    context,
                    offset,
                },
            ),
            tag: 5393,
            expected: &[31, 6, 9],
        },
        Case {
            instruction: OpCode::PacketDataStart(operands::PacketDataStart {
                answer,
                context,
            }),
            tag: 5394,
            expected: &[31, 6],
        },
        Case {
            instruction: OpCode::PacketDataEnd(operands::PacketDataEnd {
                answer,
                context,
            }),
            tag: 5395,
            expected: &[31, 6],
        },
    ]
}

#[test]
fn packet_bodies_and_arenas_round_trip_each_fixed_opcode() {
    for case in cases() {
        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut body, &case.instruction)
            .expect("packet body emission");
        let emitted = body.finish().expect("packet body framing");
        assert!(emitted.relocations.is_empty());
        let mut decoded =
            instructions(emitted.stream.bytes(), emitted.stream.code_size())
                .expect("packet body decoding");
        let instruction = decoded.next().expect("one packet instruction");
        assert_eq!(instruction.opcode(), case.instruction.opcode());
        assert_eq!(instruction.opcode().tag(), case.tag);
        assert_eq!(instruction.operands(), case.expected);
        assert!(decoded.next().is_none());

        let mut machine = PolyasmMachine::<32, 16, 1>::default();
        Emitter::open(&mut machine, 0).expect("packet record open");
        Emitter::emit(&mut machine, &case.instruction)
            .expect("packet arena emission");
        Emitter::close(&mut machine).expect("packet record close");
        assert_eq!(machine.bytes(), case.expected);
        assert_eq!(machine.frames().len(), 1);
        let frame = machine.frames()[0];
        assert_eq!(frame.opcode.tag(), case.tag);
        assert_eq!(frame.pc, 0);
        assert_eq!(usize::from(frame.operand_len), case.expected.len());
        assert_eq!(
            usize::from(frame.advance),
            case.expected.len() + usize::from(OPERAND_OFFSET)
        );
        let stream = InstructionStream::try_encoded(&[InstructionRecord {
            advance: frame.advance,
            opcode: frame.opcode,
            operand_offset: frame.operand_offset,
            operands: machine.operands(&frame).to_vec(),
        }])
        .expect("packet arena framing");
        assert_eq!(stream.bytes(), emitted.stream.bytes());
        assert_eq!(&stream.bytes()[..2], &case.tag.to_le_bytes());
    }
}

#[test]
fn packet_selection_uses_the_required_typed_emitter() {
    let machine = PolyasmMachine::<32, 16, 1>::default();
    for case in cases() {
        let mut selected = [Selected::default(); 1];
        let count = Emitter::select(
            &machine,
            Selecting {
                opcode: &case.instruction,
                into: &mut selected,
            },
        )
        .expect("packet selection");
        assert_eq!(count, 1);
        assert_eq!(selected[0].opcode().tag(), case.tag);
        let mut output = [0u8; 16];
        let length = Emitter::finish(
            &machine,
            Finishing {
                emits: &selected,
                into: &mut output,
            },
        )
        .expect("packet selection emission");
        assert_eq!(length, case.expected.len() + 2);
        assert_eq!(&output[..2], &case.tag.to_le_bytes());
        assert_eq!(&output[2..length], case.expected);
    }
}

#[test]
fn packet_frames_reject_invalid_registers_and_truncation() {
    for case in cases() {
        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut body, &case.instruction)
            .expect("packet body emission");
        let emitted = body.finish().expect("packet body framing");
        for length in 1..emitted.stream.bytes().len() {
            assert!(
                instructions(
                    &emitted.stream.bytes()[..length],
                    emitted.stream.code_size()
                )
                .is_err(),
                "packet {} accepted {length} truncated bytes",
                case.tag
            );
        }
        let register_count = if case.expected.len() == 3 { 3 } else { 2 };
        for field in 0..register_count {
            let mut invalid = emitted.stream.bytes().to_vec();
            invalid[usize::from(OPERAND_OFFSET) + field] = 32;
            assert!(
                instructions(&invalid, emitted.stream.code_size()).is_err(),
                "packet {} accepted register 32 in field {field}",
                case.tag
            );
        }
    }
}

#[test]
fn packet_selection_rejects_missing_inputs_and_wide_displacements() {
    for case in cases() {
        let selected = select::flattened(&case.instruction);
        let mut output = [0u8; SCRATCH];
        for field in 0..if case.expected.len() == 3 { 3 } else { 2 } {
            let mut missing = selected;
            missing.registers[field] = None;
            assert!(select::encode(&missing, None, &mut output).is_err());
        }
        assert!(select::encode(&selected, Some(0), &mut output).is_err());
        if case.expected.len() == 6 {
            for immediate in [i64::from(i32::MIN) - 1, i64::from(i32::MAX) + 1]
            {
                let invalid = Selected {
                    immediate,
                    ..selected
                };
                assert!(select::encode(&invalid, None, &mut output).is_err());
            }
            for immediate in [i32::MIN, i32::MAX] {
                let boundary = Selected {
                    immediate: i64::from(immediate),
                    ..selected
                };
                let length = select::encode(&boundary, None, &mut output)
                    .expect("signed displacement boundary");
                assert_eq!(length, 6);
                assert_eq!(&output[2..6], &immediate.to_le_bytes());
            }
        }
    }
}

#[test]
fn refused_packet_emission_does_not_publish_a_partial_frame() {
    for case in cases() {
        let mut unopened = PolyasmMachine::<32, 16, 1>::default();
        assert!(Emitter::emit(&mut unopened, &case.instruction).is_err());
        assert!(unopened.frames().is_empty());
        assert!(unopened.bytes().is_empty());

        let mut no_operands = PolyasmMachine::<32, 1, 1>::default();
        Emitter::open(&mut no_operands, 0).expect("small record opens");
        assert!(Emitter::emit(&mut no_operands, &case.instruction).is_err());
        assert!(no_operands.frames().is_empty());
        assert!(no_operands.bytes().is_empty());

        let mut full = PolyasmMachine::<32, 16, 1>::default();
        Emitter::open(&mut full, 0).expect("one-row record opens");
        Emitter::emit(&mut full, &case.instruction).expect("first packet fits");
        let frame = full.frames()[0];
        assert!(Emitter::emit(&mut full, &case.instruction).is_err());
        assert_eq!(full.frames(), &[frame]);
        assert_eq!(full.bytes(), case.expected);
    }
}
