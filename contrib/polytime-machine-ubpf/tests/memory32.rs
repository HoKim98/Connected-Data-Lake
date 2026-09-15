//! Narrow guest addresses, disjoint stack windows, and full-width stored
//! values.
use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Finishing, Labeled, Selecting};
use polytime_machine_ebpf::Insn;
use polytime_machine_ubpf::{Environment, Selected, Stack, UbpfMachine};
const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}
const REGISTERS: [Register; 10] = [
    Register::R0,
    Register::R1,
    Register::R2,
    Register::R3,
    Register::R4,
    Register::R5,
    Register::R6,
    Register::R7,
    Register::R8,
    Register::R9,
];
struct Installing<'a> {
    program: &'a [OpCode<'a>],
    selected: bool,
}
fn install(
    machine: &mut UbpfMachine<'_, 10, 32, 2>,
    installing: Installing<'_>,
) {
    if installing.selected {
        let mut selected = [Selected::default(); 32];
        let mut count = 0;
        for opcode in installing.program {
            count += machine
                .select(Selecting {
                    opcode,
                    into: &mut selected[count..],
                })
                .unwrap();
        }
        let mut bytes = [0; 256];
        let length = machine
            .finish(Finishing {
                emits: &selected[..count],
                into: &mut bytes,
            })
            .unwrap();
        let words: Vec<_> = bytes[..length]
            .chunks_exact(8)
            .map(|b| Insn {
                opcode: b[0],
                registers: b[1],
                offset: i16::from_le_bytes(b[2..4].try_into().unwrap()),
                immediate: i32::from_le_bytes(b[4..8].try_into().unwrap()),
            })
            .collect();
        machine.adopt(0, &words).unwrap();
    } else {
        machine.open(0).unwrap();
        for (index, opcode) in installing.program.iter().enumerate() {
            machine.emit_label(Labeled { step: index as u32 }).unwrap();
            machine.emit(opcode).unwrap();
        }
        machine.close().unwrap();
    }
}

#[test]
#[allow(non_snake_case)]
fn XLoad8U32O32_all_channels_ignore_upper_address_bits_and_keep_values() {
    for selected in [false, true] {
        for value in REGISTERS {
            for base in REGISTERS {
                for (base_value, displacement) in [
                    (10_u64, -2_i32),
                    (0xffff_ffff_0000_000a, -2),
                    (0x8000_0000_8000_0008, i32::MIN),
                ] {
                    let mut memory = [0xa5; 64];
                    let expected_memory = memory;
                    let program = [
                        OpCode::XLoad8U32O32(operands::XLoad8U32O32 {
                            value: integer(value),
                            base: integer(base),
                            displacement,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut registers =
                        core::array::from_fn::<_, 10, _>(|index| {
                            0xfedc_ba98_7654_3210_u64.rotate_right(index as u32)
                        });
                    registers[base.number() as usize] = base_value;
                    machine.registers().copy_from_slice(&registers);
                    registers[value.number() as usize] =
                        u64::from_le_bytes([0xa5; 8]) & ((1_u64 << 8) - 1);
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), registers);
                    assert_eq!(machine.linear(), expected_memory);
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XLoad8S32O32_all_channels_ignore_upper_address_bits_and_keep_values() {
    for selected in [false, true] {
        for value in REGISTERS {
            for base in REGISTERS {
                for (base_value, displacement) in [
                    (10_u64, -2_i32),
                    (0xffff_ffff_0000_000a, -2),
                    (0x8000_0000_8000_0008, i32::MIN),
                ] {
                    let mut memory = [0xa5; 64];
                    let expected_memory = memory;
                    let program = [
                        OpCode::XLoad8S32O32(operands::XLoad8S32O32 {
                            value: integer(value),
                            base: integer(base),
                            displacement,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut registers =
                        core::array::from_fn::<_, 10, _>(|index| {
                            0xfedc_ba98_7654_3210_u64.rotate_right(index as u32)
                        });
                    registers[base.number() as usize] = base_value;
                    machine.registers().copy_from_slice(&registers);
                    registers[value.number() as usize] =
                        0xa5a5_u16 as u8 as i8 as i32 as u32 as u64;
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), registers);
                    assert_eq!(machine.linear(), expected_memory);
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XLoad16LeU32O32_all_channels_ignore_upper_address_bits_and_keep_values() {
    for selected in [false, true] {
        for value in REGISTERS {
            for base in REGISTERS {
                for (base_value, displacement) in [
                    (10_u64, -2_i32),
                    (0xffff_ffff_0000_000a, -2),
                    (0x8000_0000_8000_0008, i32::MIN),
                ] {
                    let mut memory = [0xa5; 64];
                    let expected_memory = memory;
                    let program = [
                        OpCode::XLoad16LeU32O32(operands::XLoad16LeU32O32 {
                            value: integer(value),
                            base: integer(base),
                            displacement,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut registers =
                        core::array::from_fn::<_, 10, _>(|index| {
                            0xfedc_ba98_7654_3210_u64.rotate_right(index as u32)
                        });
                    registers[base.number() as usize] = base_value;
                    machine.registers().copy_from_slice(&registers);
                    registers[value.number() as usize] =
                        u64::from_le_bytes([0xa5; 8]) & ((1_u64 << 16) - 1);
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), registers);
                    assert_eq!(machine.linear(), expected_memory);
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XLoad16LeS32O32_all_channels_ignore_upper_address_bits_and_keep_values() {
    for selected in [false, true] {
        for value in REGISTERS {
            for base in REGISTERS {
                for (base_value, displacement) in [
                    (10_u64, -2_i32),
                    (0xffff_ffff_0000_000a, -2),
                    (0x8000_0000_8000_0008, i32::MIN),
                ] {
                    let mut memory = [0xa5; 64];
                    let expected_memory = memory;
                    let program = [
                        OpCode::XLoad16LeS32O32(operands::XLoad16LeS32O32 {
                            value: integer(value),
                            base: integer(base),
                            displacement,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut registers =
                        core::array::from_fn::<_, 10, _>(|index| {
                            0xfedc_ba98_7654_3210_u64.rotate_right(index as u32)
                        });
                    registers[base.number() as usize] = base_value;
                    machine.registers().copy_from_slice(&registers);
                    registers[value.number() as usize] =
                        0xa5a5_u16 as u16 as i16 as i32 as u32 as u64;
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), registers);
                    assert_eq!(machine.linear(), expected_memory);
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XLoad32LeO32_all_channels_ignore_upper_address_bits_and_keep_values() {
    for selected in [false, true] {
        for value in REGISTERS {
            for base in REGISTERS {
                for (base_value, displacement) in [
                    (10_u64, -2_i32),
                    (0xffff_ffff_0000_000a, -2),
                    (0x8000_0000_8000_0008, i32::MIN),
                ] {
                    let mut memory = [0xa5; 64];
                    let expected_memory = memory;
                    let program = [
                        OpCode::XLoad32LeO32(operands::XLoad32LeO32 {
                            value: integer(value),
                            base: integer(base),
                            displacement,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut registers =
                        core::array::from_fn::<_, 10, _>(|index| {
                            0xfedc_ba98_7654_3210_u64.rotate_right(index as u32)
                        });
                    registers[base.number() as usize] = base_value;
                    machine.registers().copy_from_slice(&registers);
                    registers[value.number() as usize] =
                        u64::from_le_bytes([0xa5; 8]) & ((1_u64 << 32) - 1);
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), registers);
                    assert_eq!(machine.linear(), expected_memory);
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XLoad64LeO32_all_channels_ignore_upper_address_bits_and_keep_values() {
    for selected in [false, true] {
        for value in REGISTERS {
            for base in REGISTERS {
                for (base_value, displacement) in [
                    (10_u64, -2_i32),
                    (0xffff_ffff_0000_000a, -2),
                    (0x8000_0000_8000_0008, i32::MIN),
                ] {
                    let mut memory = [0xa5; 64];
                    let expected_memory = memory;
                    let program = [
                        OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
                            value: integer(value),
                            base: integer(base),
                            displacement,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut registers =
                        core::array::from_fn::<_, 10, _>(|index| {
                            0xfedc_ba98_7654_3210_u64.rotate_right(index as u32)
                        });
                    registers[base.number() as usize] = base_value;
                    machine.registers().copy_from_slice(&registers);
                    registers[value.number() as usize] =
                        u64::from_le_bytes([0xa5; 8]);
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), registers);
                    assert_eq!(machine.linear(), expected_memory);
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XStore8O32_all_channels_ignore_upper_address_bits_and_keep_values() {
    for selected in [false, true] {
        for value in REGISTERS {
            for base in REGISTERS {
                for (base_value, displacement) in [
                    (10_u64, -2_i32),
                    (0xffff_ffff_0000_000a, -2),
                    (0x8000_0000_8000_0008, i32::MIN),
                ] {
                    let mut memory = [0xa5; 64];
                    let mut expected_memory = memory;
                    let program = [
                        OpCode::XStore8O32(operands::XStore8O32 {
                            value: integer(value),
                            base: integer(base),
                            displacement,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut registers =
                        core::array::from_fn::<_, 10, _>(|index| {
                            0xfedc_ba98_7654_3210_u64.rotate_right(index as u32)
                        });
                    registers[base.number() as usize] = base_value;
                    machine.registers().copy_from_slice(&registers);
                    expected_memory[8..8 + 1].copy_from_slice(
                        &registers[value.number() as usize].to_le_bytes()[..1],
                    );
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), registers);
                    assert_eq!(machine.linear(), expected_memory);
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XStore16LeO32_all_channels_ignore_upper_address_bits_and_keep_values() {
    for selected in [false, true] {
        for value in REGISTERS {
            for base in REGISTERS {
                for (base_value, displacement) in [
                    (10_u64, -2_i32),
                    (0xffff_ffff_0000_000a, -2),
                    (0x8000_0000_8000_0008, i32::MIN),
                ] {
                    let mut memory = [0xa5; 64];
                    let mut expected_memory = memory;
                    let program = [
                        OpCode::XStore16LeO32(operands::XStore16LeO32 {
                            value: integer(value),
                            base: integer(base),
                            displacement,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut registers =
                        core::array::from_fn::<_, 10, _>(|index| {
                            0xfedc_ba98_7654_3210_u64.rotate_right(index as u32)
                        });
                    registers[base.number() as usize] = base_value;
                    machine.registers().copy_from_slice(&registers);
                    expected_memory[8..8 + 2].copy_from_slice(
                        &registers[value.number() as usize].to_le_bytes()[..2],
                    );
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), registers);
                    assert_eq!(machine.linear(), expected_memory);
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XStore32LeO32_all_channels_ignore_upper_address_bits_and_keep_values() {
    for selected in [false, true] {
        for value in REGISTERS {
            for base in REGISTERS {
                for (base_value, displacement) in [
                    (10_u64, -2_i32),
                    (0xffff_ffff_0000_000a, -2),
                    (0x8000_0000_8000_0008, i32::MIN),
                ] {
                    let mut memory = [0xa5; 64];
                    let mut expected_memory = memory;
                    let program = [
                        OpCode::XStore32LeO32(operands::XStore32LeO32 {
                            value: integer(value),
                            base: integer(base),
                            displacement,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut registers =
                        core::array::from_fn::<_, 10, _>(|index| {
                            0xfedc_ba98_7654_3210_u64.rotate_right(index as u32)
                        });
                    registers[base.number() as usize] = base_value;
                    machine.registers().copy_from_slice(&registers);
                    expected_memory[8..8 + 4].copy_from_slice(
                        &registers[value.number() as usize].to_le_bytes()[..4],
                    );
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), registers);
                    assert_eq!(machine.linear(), expected_memory);
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XStore64LeO32_all_channels_ignore_upper_address_bits_and_keep_values() {
    for selected in [false, true] {
        for value in REGISTERS {
            for base in REGISTERS {
                for (base_value, displacement) in [
                    (10_u64, -2_i32),
                    (0xffff_ffff_0000_000a, -2),
                    (0x8000_0000_8000_0008, i32::MIN),
                ] {
                    let mut memory = [0xa5; 64];
                    let mut expected_memory = memory;
                    let program = [
                        OpCode::XStore64LeO32(operands::XStore64LeO32 {
                            value: integer(value),
                            base: integer(base),
                            displacement,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut registers =
                        core::array::from_fn::<_, 10, _>(|index| {
                            0xfedc_ba98_7654_3210_u64.rotate_right(index as u32)
                        });
                    registers[base.number() as usize] = base_value;
                    machine.registers().copy_from_slice(&registers);
                    expected_memory[8..8 + 8].copy_from_slice(
                        &registers[value.number() as usize].to_le_bytes()[..8],
                    );
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), registers);
                    assert_eq!(machine.linear(), expected_memory);
                }
            }
        }
    }
}

#[test]
fn disjoint_stack_uses_declared_guest_addresses_without_lending_the_gap() {
    let mut linear = [7; 8];
    let mut stack = [0; 128];
    let program = [
        OpCode::PushFrameSave(operands::PushFrameSave {
            extent: core::num::NonZeroU32::new(16),
            preserved: 0,
        }),
        OpCode::XmovFp(operands::XmovFp {
            into: integer(Register::R9),
        }),
        OpCode::XStore64LeO32(operands::XStore64LeO32 {
            value: integer(Register::R8),
            base: integer(Register::R9),
            displacement: 0,
        }),
        OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
            value: integer(Register::R0),
            base: integer(Register::R9),
            displacement: 0,
        }),
        OpCode::PopFrameRestore(operands::PopFrameRestore {
            extent: core::num::NonZeroU32::new(16),
            preserved: 0,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let mut machine =
        UbpfMachine::<10, 32, 2>::new(&mut linear, Default::default());
    machine
        .bind_stack(Stack {
            address: 0xffff_0000,
            bytes: &mut stack,
        })
        .unwrap();
    install(
        &mut machine,
        Installing {
            program: &program,
            selected: false,
        },
    );
    machine.registers()[8] = 0xfeed_face_1234_5678;
    machine.enter(0).unwrap();
    assert_eq!(machine.registers()[0], 0xfeed_face_1234_5678);
    assert_eq!(machine.registers()[9], 0xffff_0070);
    assert_eq!(machine.linear(), [7; 8]);
}
#[test]
fn guest_memory_window_gaps_overflows_and_overlap_are_refused() {
    for base in [8, 32, 0xff00 - 1, 0xff00 + 64] {
        let mut linear = [0; 8];
        let mut stack = [0; 64];
        let mut machine =
            UbpfMachine::<10, 32, 2>::new(&mut linear, Default::default());
        machine
            .bind_stack(Stack {
                address: 0xff00,
                bytes: &mut stack,
            })
            .unwrap();
        install(
            &mut machine,
            Installing {
                program: &[
                    OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
                        value: integer(Register::R0),
                        base: integer(Register::R9),
                        displacement: 0,
                    }),
                    OpCode::Ret(operands::Ret {}),
                ],
                selected: true,
            },
        );
        machine.registers()[9] = base;
        assert!(machine.enter(0).is_err());
    }
    let mut linear = [0; 8];
    let mut stack = [0; 64];
    let mut machine =
        UbpfMachine::<10, 32, 2>::new(&mut linear, Default::default());
    assert!(
        machine
            .bind_stack(Stack {
                address: 7,
                bytes: &mut stack
            })
            .is_err()
    );
    let mut another = [0; 64];
    assert!(
        machine
            .bind_stack(Stack {
                address: u64::MAX,
                bytes: &mut another
            })
            .is_err()
    );
}

#[test]
fn stack_pointer_spills_preserve_packet_proofs_and_partial_writes_erase_them() {
    use polytime_core::packet::{
        Context, ContextAddress, Identity, Storage, StorageAddress,
        StorageOffset,
    };
    use polytime_machine_ubpf::Packets;
    let packet = [0x81];
    for packet_address in [0x7654_3210_8000_0000_u64, 0x10000] {
        let contexts = [Context {
            identity: Identity { value: 1 },
            address: ContextAddress {
                value: 0x8123_4567_89ab_cdef,
            },
            storage: Storage {
                address: StorageAddress {
                    value: packet_address,
                },
                bytes: &packet,
            },
            data_start: StorageOffset { bytes: 0 },
            mac_start: None,
            network_start: StorageOffset { bytes: 0 },
            fragments: &[],
        }];
        for selected in [false, true] {
            for partial_write in [false, true] {
                for narrow_load in [false, true] {
                    let mut linear = [0; 16];
                    let mut stack = [0; 128];
                    let mut program = vec![
                        OpCode::PacketDataStart(operands::PacketDataStart {
                            answer: integer(Register::R1),
                            context: integer(Register::R0),
                        }),
                        OpCode::PacketDataEnd(operands::PacketDataEnd {
                            answer: integer(Register::R2),
                            context: integer(Register::R0),
                        }),
                        OpCode::PacketDataRange(operands::PacketDataRange {
                            answer: integer(Register::R3),
                            start: integer(Register::R1),
                            end: integer(Register::R2),
                            length: 1,
                        }),
                        OpCode::XStore64LeO32(operands::XStore64LeO32 {
                            value: integer(Register::R1),
                            base: integer(Register::R4),
                            displacement: 0,
                        }),
                    ];
                    if partial_write {
                        program.push(OpCode::XStore8O32(
                            operands::XStore8O32 {
                                value: integer(Register::R6),
                                base: integer(Register::R4),
                                displacement: 7,
                            },
                        ));
                    }
                    program.push(OpCode::XLoad64LeO32(
                        operands::XLoad64LeO32 {
                            value: integer(Register::R5),
                            base: integer(Register::R4),
                            displacement: 0,
                        },
                    ));
                    program.push(if narrow_load {
                        OpCode::XLoad8U32O32(operands::XLoad8U32O32 {
                            value: integer(Register::R0),
                            base: integer(Register::R5),
                            displacement: 0,
                        })
                    } else {
                        OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
                            value: integer(Register::R0),
                            base: integer(Register::R5),
                            displacement: 0,
                        })
                    });
                    program.push(OpCode::Ret(operands::Ret {}));
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut linear,
                        Default::default(),
                    );
                    machine
                        .bind_stack(Stack {
                            address: 0xffff_0000,
                            bytes: &mut stack,
                        })
                        .unwrap();
                    machine
                        .bind_packets(Packets {
                            contexts: &contexts,
                        })
                        .unwrap();
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    machine.registers()[0] = contexts[0].address.value;
                    machine.registers()[4] = 0xface_1234_ffff_0010;
                    machine.registers()[6] = packet_address >> 56; // Preserve the numerical pointer while invalidating its full-width tag.
                    let result = machine.enter(0);
                    if partial_write
                        || (narrow_load && packet_address > u64::from(u32::MAX))
                    {
                        assert!(result.is_err());
                    } else {
                        result.unwrap();
                        assert_eq!(machine.registers()[0], 0x81);
                    }
                }
            }
        }
    }
}

#[test]
fn null_checked_byte_stores_test_the_low_base_before_displacement() {
    for selected in [false, true] {
        for base in [0_u64, 8, 0xffff_ffff_0000_0000, 0xffff_ffff_0000_0008] {
            let null = base & u64::from(u32::MAX) == 0;
            let mut memory = [0xa5; 64];
            let mut machine =
                UbpfMachine::<10, 32, 2>::new(&mut memory, Default::default());
            let program = [
                OpCode::XStore8Z(operands::XStore8Z {
                    value: integer(Register::R2),
                    base: integer(Register::R1),
                    displacement: if null { 8 } else { -8 },
                }),
                OpCode::Ret(operands::Ret {}),
            ];
            install(
                &mut machine,
                Installing {
                    program: &program,
                    selected,
                },
            );
            machine.registers()[1] = base;
            machine.registers()[2] = 0x1234_5678_9abc_def0;
            let status = machine.enter(0).unwrap();
            if null {
                assert_eq!(
                    status,
                    polytime_machine_ebpf::consts::REFUSED_STATUS
                );
                assert_eq!(machine.linear(), [0xa5; 64]);
            } else {
                assert_eq!(status, 0);
                assert_eq!(machine.linear()[0], 0xf0);
                assert_eq!(&machine.linear()[1..], &[0xa5; 63]);
            }
        }
    }
}
