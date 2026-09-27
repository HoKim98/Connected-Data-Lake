//! Packet contexts and typed operands survive the actual portable decoder.

use polyasm_format::{
    decode::decoded,
    executable::{InstructionRecord, InstructionStream, Opcode, OperandLayout},
    ir::Attributes,
    operands::OpCode,
    register::Register,
};
use polytime_core::portable::{decode::decode, link::RawFunction};

#[test]
fn portable_decode_preserves_every_packet_operand() {
    for tag in 5376..5396 {
        let opcode = Opcode::from_tag(tag).expect("a packet tag");
        let operands = match opcode.operand_layout() {
            OperandLayout::PacketAbsolute => vec![7, 6, 0xfe, 0xff, 0xff, 0xff],
            OperandLayout::PacketIndirect => vec![7, 6, 9],
            OperandLayout::PacketBoundary => vec![7, 6],
            _ => panic!("packet schema"),
        };
        let stream = InstructionStream::try_encoded(&[InstructionRecord {
            advance: u16::try_from(operands.len() + 2).unwrap(),
            opcode,
            operand_offset: 2,
            operands,
        }])
        .expect("a complete executable packet frame");
        let program = decode(&[RawFunction {
            approximate_dot: None,
            architecture: None,
            attributes: Attributes::NONE,
            code: stream.bytes().to_vec(),
            code_size: stream.code_size(),
            name: "packet".into(),
            params: vec![],
            record: 7,
            returns: vec![],
            start: 16,
        }])
        .expect("portable decoder accepts a packet frame");
        let instruction = &program.body_of(7).unwrap().1[0];
        let fields = program.fields(instruction).expect("decoded fields");
        let carried = decoded(&fields).expect("typed packet operands");
        assert_eq!(carried.opcode(), opcode);
        assert_eq!(fields.registers[0], Some(Register::R7));
        assert_eq!(fields.registers[1], Some(Register::R6));
        match carried {
            OpCode::PacketDataLoad8Abs(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.displacement, -2);
            }
            OpCode::PacketDataLoad16BeAbs(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.displacement, -2);
            }
            OpCode::PacketDataLoad32BeAbs(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.displacement, -2);
            }
            OpCode::PacketDataLoad8Ind(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.offset.register, Register::R9);
            }
            OpCode::PacketDataLoad16BeInd(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.offset.register, Register::R9);
            }
            OpCode::PacketDataLoad32BeInd(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.offset.register, Register::R9);
            }
            OpCode::PacketMacLoad8Abs(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.displacement, -2);
            }
            OpCode::PacketMacLoad16BeAbs(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.displacement, -2);
            }
            OpCode::PacketMacLoad32BeAbs(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.displacement, -2);
            }
            OpCode::PacketMacLoad8Ind(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.offset.register, Register::R9);
            }
            OpCode::PacketMacLoad16BeInd(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.offset.register, Register::R9);
            }
            OpCode::PacketMacLoad32BeInd(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.offset.register, Register::R9);
            }
            OpCode::PacketNetworkLoad8Abs(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.displacement, -2);
            }
            OpCode::PacketNetworkLoad16BeAbs(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.displacement, -2);
            }
            OpCode::PacketNetworkLoad32BeAbs(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.displacement, -2);
            }
            OpCode::PacketNetworkLoad8Ind(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.offset.register, Register::R9);
            }
            OpCode::PacketNetworkLoad16BeInd(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.offset.register, Register::R9);
            }
            OpCode::PacketNetworkLoad32BeInd(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
                assert_eq!(operands.offset.register, Register::R9);
            }
            OpCode::PacketDataStart(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
            }
            OpCode::PacketDataEnd(operands) => {
                assert_eq!(operands.answer.register, Register::R7);
                assert_eq!(operands.context.register, Register::R6);
            }
            _ => panic!("the typed decoder changed the opcode"),
        }
    }
}

#[test]
fn packet_context_forwarding_keeps_storage_separate_and_addresses_whole() {
    use polytime_core::Result;
    use polytime_core::{
        capability::Capabilities,
        environment::{Calling, Environment},
        packet::{
            Context, ContextAddress, Fragment, Identity, Lookup, Pointer,
            Storage, StorageAddress, StorageOffset,
        },
    };

    struct Lent {
        linear: [u8; 4],
        packet: [u8; 4],
        registers: [u64; 1],
    }
    impl Environment for Lent {
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }

        fn linear(&mut self) -> &mut [u8] {
            &mut self.linear
        }

        fn registers(&mut self) -> &mut [u64] {
            &mut self.registers
        }

        fn enter(&mut self, _record: u32) -> Result<u32> {
            Ok(0)
        }

        fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
            Ok(0)
        }

        fn packet(&mut self, lookup: Lookup) -> Option<Context<'_>> {
            (lookup.address
                == ContextAddress {
                    value: 0x1_ffff_1234,
                })
            .then_some(Context {
                identity: Identity { value: 17 },
                address: lookup.address,
                storage: Storage {
                    address: StorageAddress {
                        value: 0x7fff_1234_0000,
                    },
                    bytes: &self.packet,
                },
                data_start: StorageOffset { bytes: 1 },
                network_start: StorageOffset { bytes: 2 },
                mac_start: Some(StorageOffset { bytes: 0 }),
                fragments: &[],
            })
        }
    }
    let mut environment = Lent {
        linear: [0; 4],
        packet: [9, 8, 7, 6],
        registers: [0],
    };
    let lookup = Lookup {
        address: ContextAddress {
            value: 0x1_ffff_1234,
        },
    };
    let mut borrowed: &mut Lent = &mut environment;
    let context =
        <&mut Lent as Environment>::packet(&mut borrowed, lookup).unwrap();
    assert_eq!(context.storage.bytes, &[9, 8, 7, 6]);
    assert_eq!(context.storage.address.value, 0x7fff_1234_0000);
    assert_eq!(context.address, lookup.address);
    assert_eq!(context.identity, Identity { value: 17 });
    assert_eq!(context.data_start, StorageOffset { bytes: 1 });
    assert_eq!(context.network_start, StorageOffset { bytes: 2 });
    assert_eq!(context.mac_start, Some(StorageOffset { bytes: 0 }));
    assert_eq!(environment.linear(), &[0; 4]);
    let mut boxed = Box::new(environment);
    let boxed_context =
        <Box<Lent> as Environment>::packet(&mut boxed, lookup).unwrap();
    assert_eq!(boxed_context.storage.bytes, &[9, 8, 7, 6]);
    assert_eq!(boxed_context.identity, Identity { value: 17 });
    assert!(
        boxed
            .packet(Lookup {
                address: ContextAddress { value: 0x1_1234 }
            })
            .is_none()
    );

    let fragment_bytes = [0xaa, 0xbb];
    let fragments = [Fragment {
        offset: StorageOffset { bytes: 4 },
        storage: Storage {
            address: StorageAddress {
                value: 0x2_3456_0000,
            },
            bytes: &fragment_bytes,
        },
    }];
    let context = Context {
        identity: Identity { value: 18 },
        address: ContextAddress {
            value: 0x2_ffff_1234,
        },
        storage: Storage {
            address: StorageAddress {
                value: 0x7fff_1234_0000,
            },
            bytes: &[9, 8, 7, 6],
        },
        data_start: StorageOffset { bytes: 1 },
        network_start: StorageOffset { bytes: 2 },
        mac_start: None,
        fragments: &fragments,
    };
    let end = Pointer {
        context: context.identity,
        address: StorageAddress {
            value: context.storage.address.value
                + u64::try_from(context.storage.bytes.len()).unwrap(),
        },
    };
    assert_eq!(end.address.value, 0x7fff_1234_0004);
    assert_ne!(end.context, Identity { value: 17 });
    assert_eq!(context.fragments[0].storage.bytes, &[0xaa, 0xbb]);
    assert_eq!(context.fragments[0].storage.address.value, 0x2_3456_0000);
    assert_eq!(context.mac_start, None);
}

#[test]
fn portable_packet_range_keeps_the_full_unsigned_length() {
    for length in [0u32, 14, 0x8000_0000, u32::MAX] {
        let mut operands = vec![31, 17, 29];
        operands.extend_from_slice(&length.to_le_bytes());
        let stream = InstructionStream::try_encoded(&[InstructionRecord {
            advance: 9,
            opcode: Opcode::PacketDataRange,
            operand_offset: 2,
            operands,
        }])
        .unwrap();
        let program = decode(&[RawFunction {
            approximate_dot: None,
            architecture: None,
            attributes: Attributes::NONE,
            code: stream.bytes().to_vec(),
            code_size: stream.code_size(),
            name: "packet_range".into(),
            params: vec![],
            record: 7,
            returns: vec![],
            start: 16,
        }])
        .unwrap();
        let instruction = &program.body_of(7).unwrap().1[0];
        let fields = program.fields(instruction).unwrap();
        let OpCode::PacketDataRange(operands) = decoded(&fields).unwrap()
        else {
            panic!("portable decoding changed the range opcode");
        };
        assert_eq!(operands.answer.register, Register::R31);
        assert_eq!(operands.start.register, Register::R17);
        assert_eq!(operands.end.register, Register::R29);
        assert_eq!(operands.length, length);
    }
}
