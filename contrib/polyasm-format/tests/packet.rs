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
        20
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
