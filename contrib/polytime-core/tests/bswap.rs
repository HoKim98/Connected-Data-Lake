//! The portable inlet retains byte-swap identity and checked register names.

use polyasm_format::{
    decode::decoded,
    executable::{InstructionRecord, InstructionStream, Opcode, OperandLayout},
    ir::Attributes,
    operands::OpCode,
    register::Register,
};
use polytime_core::portable::{decode::decode, link::RawFunction};

#[test]
fn bswap16_wire_preserves_all_register_pairs_and_refuses_invalid_names() {
    assert_eq!(Opcode::Bswap16.tag(), 5153);
    assert_eq!(Opcode::from_tag(5153), Some(Opcode::Bswap16));
    assert_eq!(
        Opcode::Bswap16.operand_layout(),
        OperandLayout::TwoRegisters
    );

    let mut accepted = 0;
    for into_wire in 0..=u8::MAX {
        for from_wire in 0..=u8::MAX {
            let stream = InstructionStream::try_encoded(&[InstructionRecord {
                advance: 4,
                opcode: Opcode::Bswap16,
                operand_offset: 2,
                operands: vec![into_wire, from_wire],
            }]);
            let expected =
                Register::named(into_wire).zip(Register::named(from_wire));
            let Ok(stream) = stream else {
                assert!(expected.is_none());
                continue;
            };
            assert_eq!(&stream.bytes()[..2], &[0x21, 0x14]);
            assert_eq!(stream.bytes().len(), 12);
            assert_eq!(stream.code_size(), 4);
            let program = decode(&[RawFunction {
                approximate_dot: None,
                architecture: None,
                attributes: Attributes::NONE,
                code: stream.bytes().to_vec(),
                code_size: stream.code_size(),
                name: "bswap16".into(),
                params: vec![],
                record: 7,
                returns: vec![],
                start: 0,
            }]);
            let Some((into, from)) = expected else {
                assert!(program.is_err());
                continue;
            };
            let program = program.expect("declared registers decode");
            let instruction = &program.body_of(7).unwrap().1[0];
            let fields = program.fields(instruction).unwrap();
            let opcode = decoded(&fields).unwrap();
            let OpCode::Bswap16(operands) = opcode else {
                panic!("sixteen-bit reversal changed opcode during decoding");
            };
            assert_eq!(operands.into.register, into);
            assert_eq!(operands.from.register, from);
            assert_eq!(
                fields.registers,
                [Some(into), Some(from), None, None, None, None]
            );
            accepted += 1;
        }
    }
    assert_eq!(accepted, Register::WIDTH * Register::WIDTH);
}

#[test]
fn bswap16_wire_refuses_truncated_and_extra_operands() {
    for operands in [vec![], vec![0], vec![0, 1, 2]] {
        assert!(
            InstructionStream::try_encoded(&[InstructionRecord {
                advance: u16::try_from(operands.len() + 2).unwrap(),
                opcode: Opcode::Bswap16,
                operand_offset: 2,
                operands,
            }])
            .is_err()
        );
    }
}
