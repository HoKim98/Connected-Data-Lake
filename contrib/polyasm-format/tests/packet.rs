//! Packet rows round-trip through the executable wire and retain their effects.

use polyasm_format::{
    bank::Bank,
    executable::{
        InstructionRecord, InstructionStream, Opcode, OperandLayout,
        instructions,
    },
    fault::fault,
    packet::{Action, Control, Origin, Read, ReadWidth, Reads, effects},
    width::seated,
    wire::{self, SchemaSlot, WireOperand},
    written::{Field, Written, written},
};

#[test]
fn packet_rows_have_fixed_storage_and_register_effects() {
    struct Case {
        opcode: Opcode,
        origin: Origin,
        width: ReadWidth,
        bits: u32,
        reads: Reads,
    }
    let cases = [
        Case {
            opcode: Opcode::PacketDataLoad8Abs,
            origin: Origin::Data,
            width: ReadWidth::Octet,
            bits: 8,
            reads: Reads::Context,
        },
        Case {
            opcode: Opcode::PacketDataLoad16BeAbs,
            origin: Origin::Data,
            width: ReadWidth::BigEndian16,
            bits: 16,
            reads: Reads::Context,
        },
        Case {
            opcode: Opcode::PacketDataLoad32BeAbs,
            origin: Origin::Data,
            width: ReadWidth::BigEndian32,
            bits: 32,
            reads: Reads::Context,
        },
        Case {
            opcode: Opcode::PacketDataLoad8Ind,
            origin: Origin::Data,
            width: ReadWidth::Octet,
            bits: 8,
            reads: Reads::ContextAndOffset,
        },
        Case {
            opcode: Opcode::PacketDataLoad16BeInd,
            origin: Origin::Data,
            width: ReadWidth::BigEndian16,
            bits: 16,
            reads: Reads::ContextAndOffset,
        },
        Case {
            opcode: Opcode::PacketDataLoad32BeInd,
            origin: Origin::Data,
            width: ReadWidth::BigEndian32,
            bits: 32,
            reads: Reads::ContextAndOffset,
        },
        Case {
            opcode: Opcode::PacketMacLoad8Abs,
            origin: Origin::Mac,
            width: ReadWidth::Octet,
            bits: 8,
            reads: Reads::Context,
        },
        Case {
            opcode: Opcode::PacketMacLoad16BeAbs,
            origin: Origin::Mac,
            width: ReadWidth::BigEndian16,
            bits: 16,
            reads: Reads::Context,
        },
        Case {
            opcode: Opcode::PacketMacLoad32BeAbs,
            origin: Origin::Mac,
            width: ReadWidth::BigEndian32,
            bits: 32,
            reads: Reads::Context,
        },
        Case {
            opcode: Opcode::PacketMacLoad8Ind,
            origin: Origin::Mac,
            width: ReadWidth::Octet,
            bits: 8,
            reads: Reads::ContextAndOffset,
        },
        Case {
            opcode: Opcode::PacketMacLoad16BeInd,
            origin: Origin::Mac,
            width: ReadWidth::BigEndian16,
            bits: 16,
            reads: Reads::ContextAndOffset,
        },
        Case {
            opcode: Opcode::PacketMacLoad32BeInd,
            origin: Origin::Mac,
            width: ReadWidth::BigEndian32,
            bits: 32,
            reads: Reads::ContextAndOffset,
        },
        Case {
            opcode: Opcode::PacketNetworkLoad8Abs,
            origin: Origin::Network,
            width: ReadWidth::Octet,
            bits: 8,
            reads: Reads::Context,
        },
        Case {
            opcode: Opcode::PacketNetworkLoad16BeAbs,
            origin: Origin::Network,
            width: ReadWidth::BigEndian16,
            bits: 16,
            reads: Reads::Context,
        },
        Case {
            opcode: Opcode::PacketNetworkLoad32BeAbs,
            origin: Origin::Network,
            width: ReadWidth::BigEndian32,
            bits: 32,
            reads: Reads::Context,
        },
        Case {
            opcode: Opcode::PacketNetworkLoad8Ind,
            origin: Origin::Network,
            width: ReadWidth::Octet,
            bits: 8,
            reads: Reads::ContextAndOffset,
        },
        Case {
            opcode: Opcode::PacketNetworkLoad16BeInd,
            origin: Origin::Network,
            width: ReadWidth::BigEndian16,
            bits: 16,
            reads: Reads::ContextAndOffset,
        },
        Case {
            opcode: Opcode::PacketNetworkLoad32BeInd,
            origin: Origin::Network,
            width: ReadWidth::BigEndian32,
            bits: 32,
            reads: Reads::ContextAndOffset,
        },
    ];
    for case in cases {
        let effect =
            effects(case.opcode).expect("a packet row has packet effects");
        assert_eq!(
            effect.action,
            Action::Read(Read {
                origin: case.origin,
                width: case.width
            })
        );
        assert_eq!(effect.control, Control::ExitProgramZeroOnInvalidRange);
        assert_eq!(effect.reads, case.reads);
        assert_eq!(effect.writes, Field::Answer);
        assert_eq!(written(case.opcode), Written::One(Field::Answer));
        assert_eq!(
            case.opcode.access(),
            None,
            "packet reads are not linear accesses"
        );
        assert_eq!(case.opcode.run(), None, "packet reads are not memory runs");
        assert_eq!(
            fault(case.opcode),
            None,
            "program result zero is not a refusal"
        );
        let fill =
            seated(case.opcode).expect("packet answers are zero-extended");
        assert_eq!(fill.bits(), case.bits);
        assert_eq!(fill.extended(u64::MAX), (1u64 << case.bits) - 1);
        assert!(
            case.opcode
                .banks()
                .slots()
                .iter()
                .flatten()
                .all(|bank| *bank == Bank::Integer)
        );
    }
    for (opcode, action) in [
        (Opcode::PacketDataStart, Action::DataStart),
        (Opcode::PacketDataEnd, Action::DataEnd),
    ] {
        let effect = effects(opcode).expect("a boundary has packet effects");
        assert_eq!(effect.action, action);
        assert_eq!(effect.control, Control::Continue);
        assert_eq!(effect.reads, Reads::Context);
        assert_eq!(written(opcode), Written::One(Field::Answer));
        assert_eq!(
            seated(opcode),
            None,
            "boundary pointers keep their complete address width"
        );
        assert_eq!(opcode.access(), None);
    }
    assert_eq!(
        (0..=u16::MAX)
            .filter_map(Opcode::from_tag)
            .filter(|row| effects(*row).is_some())
            .count(),
        21
    );
}

#[test]
fn packet_frames_use_little_endian_tags_and_signed_displacements() {
    for tag in 5376..5396 {
        let opcode =
            Opcode::from_tag(tag).expect("all twenty tags are defined");
        let operands = match opcode.operand_layout() {
            OperandLayout::PacketAbsolute => vec![7, 6, 0xfe, 0xff, 0xff, 0xff],
            OperandLayout::PacketIndirect => vec![7, 6, 9],
            OperandLayout::PacketBoundary => vec![7, 6],
            _ => panic!("a packet row has a packet schema"),
        };
        let record = InstructionRecord {
            advance: u16::try_from(operands.len() + 2).unwrap(),
            opcode,
            operand_offset: 2,
            operands: operands.clone(),
        };
        let encoded = InstructionStream::try_encoded(&[record])
            .expect("the packet frame encodes");
        assert_eq!(&encoded.bytes()[..2], &tag.to_le_bytes());
        let mut decoded = instructions(encoded.bytes(), encoded.code_size())
            .expect("packet frame decodes");
        let instruction = decoded.next().expect("one complete packet frame");
        assert_eq!(instruction.opcode(), opcode);
        assert_eq!(instruction.operands(), operands);
        assert!(decoded.next().is_none());
        assert_eq!(
            wire::register_slots(opcode.operand_layout()),
            if opcode.operand_layout() == OperandLayout::PacketIndirect {
                3
            } else {
                2
            }
        );
        assert_eq!(
            wire::offset(
                opcode.operand_layout(),
                WireOperand::Register(SchemaSlot::First)
            ),
            Some(0)
        );
        assert_eq!(
            wire::offset(
                opcode.operand_layout(),
                WireOperand::Register(SchemaSlot::Second)
            ),
            Some(1)
        );
        if opcode.operand_layout() == OperandLayout::PacketAbsolute {
            assert_eq!(
                wire::offset(opcode.operand_layout(), WireOperand::Signed),
                Some(2)
            );
            assert_eq!(
                i32::from_le_bytes(
                    instruction.operands()[2..6].try_into().unwrap()
                ),
                -2
            );
        }
        for length in 1..encoded.bytes().len() {
            let invalid =
                instructions(&encoded.bytes()[..length], encoded.code_size());
            assert!(
                invalid.is_err(),
                "{opcode:?} accepts a truncated frame of {length} bytes"
            );
        }
    }
}

#[test]
fn packet_range_has_an_unsigned_prefix_and_preserves_pointer_operands() {
    use polyasm_format::{
        bank::IntegerFile,
        decode::{Fields, decoded},
        operands::{OpCode, PacketDataRange},
        register::{Banked, Register},
    };

    let opcode = Opcode::PacketDataRange;
    assert_eq!(opcode.tag(), 5396);
    assert_eq!(opcode.operand_layout(), OperandLayout::PacketRange);
    assert_eq!(wire::register_slots(OperandLayout::PacketRange), 3);
    assert_eq!(
        wire::offset(OperandLayout::PacketRange, WireOperand::Unsigned),
        Some(3)
    );
    assert_eq!(
        effects(opcode).unwrap().control,
        Control::ContinueWithRangeProof
    );
    assert_eq!(effects(opcode).unwrap().action, Action::DataRange);
    assert_eq!(effects(opcode).unwrap().reads, Reads::StartAndEnd);
    assert_eq!(written(opcode), Written::One(Field::Answer));
    assert_eq!(fault(opcode), None);
    assert_eq!(opcode.access(), None);
    assert_eq!(opcode.run(), None);
    assert_eq!(seated(opcode).unwrap().bits(), 8);
    assert!(seated(opcode).unwrap().extended(u64::MAX) <= u8::MAX.into());

    for length in [0, 1, 14, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
        let operands = PacketDataRange {
            answer: Banked::<IntegerFile>::holding(Register::R31),
            start: Banked::<IntegerFile>::holding(Register::R17),
            end: Banked::<IntegerFile>::holding(Register::R29),
            length,
        };
        let mut bytes = vec![31, 17, 29];
        bytes.extend_from_slice(&length.to_le_bytes());
        let stream = InstructionStream::try_encoded(&[InstructionRecord {
            advance: 9,
            opcode,
            operand_offset: 2,
            operands: bytes.clone(),
        }])
        .unwrap();
        assert_eq!(stream.code_size(), 9);
        assert_eq!(&stream.bytes()[..2], &5396u16.to_le_bytes());
        let mut records =
            instructions(stream.bytes(), stream.code_size()).unwrap();
        assert_eq!(records.next().unwrap().operands(), bytes);
        assert!(records.next().is_none());

        let registers = [
            Some(Register::R31),
            Some(Register::R17),
            Some(Register::R29),
            None,
            None,
            None,
        ];
        let fields = Fields {
            opcode,
            registers,
            auxiliary: length,
            immediate: i64::MIN,
            step: i32::MIN,
            mask: u128::MAX,
            landing: None,
            address: 0,
            target_index: 0,
            target_offset: 0,
            arms: &[],
            site: 19,
        };
        let OpCode::PacketDataRange(carried) = decoded(&fields).unwrap() else {
            panic!("the range decoder changed the row");
        };
        assert_eq!(carried.answer, operands.answer);
        assert_eq!(carried.start, operands.start);
        assert_eq!(carried.end, operands.end);
        assert_eq!(carried.length, length);
        for slot in 0..3 {
            let mut missing = fields;
            missing.registers[slot] = None;
            assert!(decoded(&missing).is_err());
        }
        for extent in 1..stream.bytes().len() {
            assert!(
                instructions(&stream.bytes()[..extent], stream.code_size())
                    .is_err()
            );
        }
    }
}
