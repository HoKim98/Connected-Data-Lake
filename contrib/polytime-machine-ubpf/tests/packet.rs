//! Independent packet context, native instruction and Linux skb ABI checks.

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::{
    machine::{Emitter, Finishing, Selecting},
    packet::{
        Context, ContextAddress, Fragment, Identity, Storage, StorageAddress,
        StorageOffset,
    },
};
use polytime_machine_ebpf::Insn;
use polytime_machine_ubpf::{
    Environment, Packets, Selected, UbpfMachine, UbpfMachineOptions,
};

const CONTEXT: ContextAddress = ContextAddress {
    value: 0x8123_4567_89ab_cdef,
};
const ADDRESS: StorageAddress = StorageAddress {
    value: 0x7654_3210_8000_0000,
};
const PACKET: Context<'static> = Context {
    identity: Identity { value: 73 },
    address: CONTEXT,
    storage: Storage {
        address: ADDRESS,
        bytes: &[0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18],
    },
    data_start: StorageOffset { bytes: 6 },
    network_start: StorageOffset { bytes: 8 },
    mac_start: Some(StorageOffset { bytes: 2 }),
    fragments: &[
        Fragment {
            offset: StorageOffset { bytes: 8 },
            storage: Storage {
                address: StorageAddress {
                    value: 0x5_0000_0000,
                },
                bytes: &[0x29],
            },
        },
        Fragment {
            offset: StorageOffset { bytes: 9 },
            storage: Storage {
                address: StorageAddress {
                    value: 0x6_0000_0000,
                },
                bytes: &[0x3a, 0x4b, 0x5c],
            },
        },
    ],
};

const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

struct Reading {
    opcode: OpCode<'static>,
    expected: u64,
}

fn readings(displacement: i32) -> [Reading; 18] {
    [
        Reading {
            opcode: OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
                answer: integer(Register::R0),
                context: integer(Register::R6),
                displacement,
            }),
            expected: 0xf6,
        },
        Reading {
            opcode: OpCode::PacketDataLoad16BeAbs(
                operands::PacketDataLoad16BeAbs {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    displacement,
                },
            ),
            expected: 0xf607,
        },
        Reading {
            opcode: OpCode::PacketDataLoad32BeAbs(
                operands::PacketDataLoad32BeAbs {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    displacement,
                },
            ),
            expected: 0xf6071829,
        },
        Reading {
            opcode: OpCode::PacketDataLoad8Ind(operands::PacketDataLoad8Ind {
                answer: integer(Register::R0),
                context: integer(Register::R6),
                offset: integer(Register::R5),
            }),
            expected: 0xf6,
        },
        Reading {
            opcode: OpCode::PacketDataLoad16BeInd(
                operands::PacketDataLoad16BeInd {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    offset: integer(Register::R5),
                },
            ),
            expected: 0xf607,
        },
        Reading {
            opcode: OpCode::PacketDataLoad32BeInd(
                operands::PacketDataLoad32BeInd {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    offset: integer(Register::R5),
                },
            ),
            expected: 0xf6071829,
        },
        Reading {
            opcode: OpCode::PacketMacLoad8Abs(operands::PacketMacLoad8Abs {
                answer: integer(Register::R0),
                context: integer(Register::R6),
                displacement,
            }),
            expected: 0xb2,
        },
        Reading {
            opcode: OpCode::PacketMacLoad16BeAbs(
                operands::PacketMacLoad16BeAbs {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    displacement,
                },
            ),
            expected: 0xb2c3,
        },
        Reading {
            opcode: OpCode::PacketMacLoad32BeAbs(
                operands::PacketMacLoad32BeAbs {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    displacement,
                },
            ),
            expected: 0xb2c3d4e5,
        },
        Reading {
            opcode: OpCode::PacketMacLoad8Ind(operands::PacketMacLoad8Ind {
                answer: integer(Register::R0),
                context: integer(Register::R6),
                offset: integer(Register::R5),
            }),
            expected: 0xb2,
        },
        Reading {
            opcode: OpCode::PacketMacLoad16BeInd(
                operands::PacketMacLoad16BeInd {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    offset: integer(Register::R5),
                },
            ),
            expected: 0xb2c3,
        },
        Reading {
            opcode: OpCode::PacketMacLoad32BeInd(
                operands::PacketMacLoad32BeInd {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    offset: integer(Register::R5),
                },
            ),
            expected: 0xb2c3d4e5,
        },
        Reading {
            opcode: OpCode::PacketNetworkLoad8Abs(
                operands::PacketNetworkLoad8Abs {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    displacement,
                },
            ),
            expected: 0x18,
        },
        Reading {
            opcode: OpCode::PacketNetworkLoad16BeAbs(
                operands::PacketNetworkLoad16BeAbs {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    displacement,
                },
            ),
            expected: 0x1829,
        },
        Reading {
            opcode: OpCode::PacketNetworkLoad32BeAbs(
                operands::PacketNetworkLoad32BeAbs {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    displacement,
                },
            ),
            expected: 0x18293a4b,
        },
        Reading {
            opcode: OpCode::PacketNetworkLoad8Ind(
                operands::PacketNetworkLoad8Ind {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    offset: integer(Register::R5),
                },
            ),
            expected: 0x18,
        },
        Reading {
            opcode: OpCode::PacketNetworkLoad16BeInd(
                operands::PacketNetworkLoad16BeInd {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    offset: integer(Register::R5),
                },
            ),
            expected: 0x1829,
        },
        Reading {
            opcode: OpCode::PacketNetworkLoad32BeInd(
                operands::PacketNetworkLoad32BeInd {
                    answer: integer(Register::R0),
                    context: integer(Register::R6),
                    offset: integer(Register::R5),
                },
            ),
            expected: 0x18293a4b,
        },
    ]
}

#[test]
fn every_native_packet_load_preserves_full_width_context_and_crosses_fragments()
{
    for reading in readings(-1) {
        for serialized in [false, true] {
            let mut memory = [0; 2048];
            let contexts = [PACKET];
            let mut machine = UbpfMachine::<10, 128, 8>::new(
                &mut memory,
                UbpfMachineOptions {
                    frame_bytes: 128,
                    ..UbpfMachineOptions::default()
                },
            );
            machine
                .bind_packets(Packets {
                    contexts: &contexts,
                })
                .unwrap();
            if serialized {
                let mut selected = [Selected::default(); 2];
                machine
                    .select(Selecting {
                        opcode: &reading.opcode,
                        into: &mut selected[..1],
                    })
                    .unwrap();
                machine
                    .select(Selecting {
                        opcode: &OpCode::Ret(operands::Ret {}),
                        into: &mut selected[1..],
                    })
                    .unwrap();
                let mut bytes = [0; 128];
                let length = machine
                    .finish(Finishing {
                        emits: &selected,
                        into: &mut bytes,
                    })
                    .unwrap();
                let words: Vec<_> = bytes[..length]
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .copied()
                    .map(Insn::from_bytes)
                    .collect();
                machine.adopt(0, &words).unwrap();
            } else {
                machine.open(0).unwrap();
                machine.emit(&reading.opcode).unwrap();
                machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
                machine.close().unwrap();
            }
            machine.registers()[5] = u64::MAX;
            machine.registers()[6] = CONTEXT.value;
            machine.registers()[7] = 0xaabb_ccdd_eeff_0011;
            machine.registers()[8] = 0x1122_3344_5566_7788;
            machine.registers()[9] = 0xffee_ddcc_bbaa_9988;
            machine.enter(0).unwrap();
            assert_eq!(
                machine.registers()[0],
                reading.expected,
                "{:?}, serialized {serialized}",
                reading.opcode
            );
            assert_eq!(
                &machine.registers()[6..10],
                &[
                    CONTEXT.value,
                    0xaabb_ccdd_eeff_0011,
                    0x1122_3344_5566_7788,
                    0xffee_ddcc_bbaa_9988
                ]
            );
        }
    }
}

#[test]
fn packet_failure_terminates_all_calls_and_keeps_only_preceding_memory_effects()
{
    for reading in readings(i32::MIN) {
        let mut memory = [0; 2048];
        let contexts = [PACKET];
        let mut machine = UbpfMachine::<10, 128, 8>::new(
            &mut memory,
            UbpfMachineOptions {
                frame_bytes: 128,
                ..UbpfMachineOptions::default()
            },
        );
        machine
            .bind_packets(Packets {
                contexts: &contexts,
            })
            .unwrap();
        for record in [0, 1] {
            machine.open(record).unwrap();
            machine
                .emit(&OpCode::Call(operands::Call { record: record + 1 }))
                .unwrap();
            machine
                .emit(&OpCode::XStore8O64(operands::XStore8O64 {
                    value: integer(Register::R8),
                    base: integer(Register::R9),
                    displacement: record as i32,
                }))
                .unwrap();
            machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
            machine.close().unwrap();
        }
        machine.open(2).unwrap();
        machine
            .emit(&OpCode::XStore8O64(operands::XStore8O64 {
                value: integer(Register::R7),
                base: integer(Register::R9),
                displacement: 2,
            }))
            .unwrap();
        machine.emit(&reading.opcode).unwrap();
        machine
            .emit(&OpCode::XStore8O64(operands::XStore8O64 {
                value: integer(Register::R8),
                base: integer(Register::R9),
                displacement: 3,
            }))
            .unwrap();
        machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        machine.close().unwrap();
        machine.registers()[5] = i64::MIN as u64;
        machine.registers()[6] = CONTEXT.value;
        machine.registers()[7] = 42;
        machine.registers()[8] = 99;
        assert_eq!(machine.enter(0).unwrap(), 0, "{:?}", reading.opcode);
        assert_eq!(machine.registers()[0], 0);
        assert_eq!(&machine.linear()[..4], &[0, 0, 42, 0]);
    }
}

#[test]
fn boundaries_keep_full_addresses_through_moves_memory_and_argument_calls() {
    let mut memory = [0; 2048];
    let contexts = [PACKET];
    let mut machine = UbpfMachine::<10, 128, 8>::new(
        &mut memory,
        UbpfMachineOptions {
            frame_bytes: 128,
            ..UbpfMachineOptions::default()
        },
    );
    machine
        .bind_packets(Packets {
            contexts: &contexts,
        })
        .unwrap();
    machine.open(0).unwrap();
    machine
        .emit(&OpCode::PacketDataStart(operands::PacketDataStart {
            answer: integer(Register::R3),
            context: integer(Register::R6),
        }))
        .unwrap();
    machine
        .emit(&OpCode::PacketDataEnd(operands::PacketDataEnd {
            answer: integer(Register::R4),
            context: integer(Register::R6),
        }))
        .unwrap();
    machine
        .emit(&OpCode::Xmov(operands::Xmov {
            into: integer(Register::R7),
            from: integer(Register::R3),
        }))
        .unwrap();
    machine
        .emit(&OpCode::PacketDataRange(operands::PacketDataRange {
            answer: integer(Register::R0),
            start: integer(Register::R3),
            end: integer(Register::R4),
            length: 1,
        }))
        .unwrap();
    machine
        .emit(&OpCode::Call2(operands::Call2 {
            argument0: integer(Register::R7),
            argument1: integer(Register::R4),
            record: 1,
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    machine.open(1).unwrap();
    machine
        .emit(&OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
            value: integer(Register::R0),
            base: integer(Register::R0),
            displacement: 0,
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    machine.registers()[6] = CONTEXT.value;
    assert_eq!(machine.enter(0).unwrap(), 7);
    assert_eq!(machine.registers()[1], ADDRESS.value + 8);
    assert_eq!(machine.registers()[7], ADDRESS.value + 6);
}

#[test]
fn native_packet_context_is_never_inferred_from_linear_memory() {
    let mut memory = [0xff; 2048];
    let mut machine = UbpfMachine::<10, 128, 8>::new(
        &mut memory,
        UbpfMachineOptions::default(),
    );
    machine.open(0).unwrap();
    machine.emit(&readings(0)[0].opcode).unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    assert!(machine.enter(0).is_err());
    let malformed = [Context {
        data_start: StorageOffset { bytes: 9 },
        ..PACKET
    }];
    assert!(
        machine
            .bind_packets(Packets {
                contexts: &malformed
            })
            .is_err()
    );
}

#[test]
fn absent_mac_and_fragment_gaps_are_packet_termination() {
    let cases = [
        Context {
            mac_start: None,
            ..PACKET
        },
        Context {
            fragments: &[],
            network_start: StorageOffset { bytes: 8 },
            ..PACKET
        },
    ];
    for (context, opcode) in cases
        .into_iter()
        .zip([readings(0)[6].opcode, readings(0)[17].opcode])
    {
        let mut memory = [0; 1024];
        let contexts = [context];
        let mut machine = UbpfMachine::<10, 32, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        );
        machine
            .bind_packets(Packets {
                contexts: &contexts,
            })
            .unwrap();
        machine.open(0).unwrap();
        machine.emit(&opcode).unwrap();
        machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        machine.close().unwrap();
        machine.registers()[6] = CONTEXT.value;
        assert_eq!(machine.enter(0).unwrap(), 0);
    }
}

#[test]
fn serialized_branches_count_native_packet_words() {
    let mut memory = [0; 1024];
    let contexts = [PACKET];
    let machine = UbpfMachine::<10, 128, 8>::new(
        &mut memory,
        UbpfMachineOptions::default(),
    );
    let opcodes = [
        OpCode::Jump(operands::Jump { target: 2 }),
        readings(i32::MIN)[0].opcode,
        readings(-1)[0].opcode,
        OpCode::Ret(operands::Ret {}),
    ];
    let mut selected = [Selected::default(); 4];
    for (opcode, selected) in opcodes.iter().zip(selected.iter_mut()) {
        machine
            .select(Selecting {
                opcode,
                into: std::slice::from_mut(selected),
            })
            .unwrap();
    }
    let mut bytes = [0; 128];
    let length = machine
        .finish(Finishing {
            emits: &selected,
            into: &mut bytes,
        })
        .unwrap();
    let words: Vec<_> = bytes[..length]
        .as_chunks::<8>()
        .0
        .iter()
        .copied()
        .map(Insn::from_bytes)
        .collect();
    drop(machine);
    let mut machine = UbpfMachine::<10, 128, 8>::new(
        &mut memory,
        UbpfMachineOptions::default(),
    );
    machine
        .bind_packets(Packets {
            contexts: &contexts,
        })
        .unwrap();
    machine.adopt(0, &words).unwrap();
    machine.registers()[6] = CONTEXT.value;
    assert_eq!(machine.enter(0).unwrap(), 0xf6);
}

#[test]
fn adopted_linux_abs_and_ind_normalize_signed_32_bit_offsets() {
    for (opcode, expected) in [
        (0x30, 0x07),
        (0x28, 0x0718),
        (0x20, 0x0718293a),
        (0x50, 0x07),
        (0x48, 0x0718),
        (0x40, 0x0718293a),
    ] {
        for (source, immediate, origin_expected) in [
            (0, 0, expected),
            (0x1_0000_0001, -1, expected),
            (
                0,
                -0x10_0000,
                match expected {
                    7 => 0x29,
                    0x0718 => 0x293a,
                    _ => 0x293a4b5c,
                },
            ),
            (
                0,
                -0x20_0000,
                match expected {
                    7 => 0xc3,
                    0x0718 => 0xc3d4,
                    _ => 0xc3d4e5f6,
                },
            ),
        ] {
            if source != 0 && opcode < 0x40 {
                continue;
            }
            let mut memory = [0; 1024];
            let contexts = [PACKET];
            let mut machine = UbpfMachine::<10, 32, 8>::new(
                &mut memory,
                UbpfMachineOptions::default(),
            );
            machine
                .bind_packets(Packets {
                    contexts: &contexts,
                })
                .unwrap();
            machine
                .adopt(
                    0,
                    &[
                        Insn {
                            opcode,
                            registers: if opcode >= 0x40 { 0x50 } else { 0 },
                            offset: 0,
                            immediate,
                        },
                        Insn {
                            opcode: 0x95,
                            registers: 0,
                            offset: 0,
                            immediate: 0,
                        },
                    ],
                )
                .unwrap();
            machine.registers()[5] = source;
            machine.registers()[6] = CONTEXT.value;
            machine.registers()[7] = 0x8877_6655_4433_2211;
            assert_eq!(machine.enter(0).unwrap(), origin_expected);
            assert_eq!(machine.registers()[7], 0x8877_6655_4433_2211);
        }
    }
}

#[test]
fn call_arguments_are_parallel_copies_for_every_arity() {
    let calls = [
        OpCode::Call1(operands::Call1 {
            argument0: integer(Register::R3),
            record: 1,
        }),
        OpCode::Call2(operands::Call2 {
            argument0: integer(Register::R1),
            argument1: integer(Register::R0),
            record: 1,
        }),
        OpCode::Call3(operands::Call3 {
            argument0: integer(Register::R2),
            argument1: integer(Register::R0),
            argument2: integer(Register::R1),
            record: 1,
        }),
        OpCode::Call4(operands::Call4 {
            argument0: integer(Register::R3),
            argument1: integer(Register::R2),
            argument2: integer(Register::R1),
            argument3: integer(Register::R0),
            record: 1,
        }),
    ];
    for (call, expected) in calls.into_iter().zip([
        [40, 20, 30, 40],
        [20, 10, 30, 40],
        [30, 10, 20, 40],
        [40, 30, 20, 10],
    ]) {
        let mut memory = [0; 2048];
        let mut machine = UbpfMachine::<10, 128, 8>::new(
            &mut memory,
            UbpfMachineOptions {
                frame_bytes: 128,
                ..UbpfMachineOptions::default()
            },
        );
        machine.open(0).unwrap();
        machine.emit(&call).unwrap();
        machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        machine.close().unwrap();
        machine.open(1).unwrap();
        machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        machine.close().unwrap();
        machine.registers()[..4].copy_from_slice(&[10, 20, 30, 40]);
        machine.enter(0).unwrap();
        assert_eq!(&machine.registers()[..4], &expected);
    }
}

#[test]
fn indirect_offsets_above_u32_reach_their_actual_fragment() {
    let contexts = [Context {
        storage: Storage {
            address: ADDRESS,
            bytes: &[0x11],
        },
        data_start: StorageOffset { bytes: 0 },
        mac_start: Some(StorageOffset { bytes: 0 }),
        network_start: StorageOffset { bytes: 0 },
        fragments: &[Fragment {
            offset: StorageOffset {
                bytes: 0x1_0000_0000,
            },
            storage: Storage {
                address: StorageAddress {
                    value: 0x8_0000_0000,
                },
                bytes: &[0x80, 0xab, 0xcd, 0xef],
            },
        }],
        ..PACKET
    }];
    for index in [3, 4, 5, 9, 10, 11, 15, 16, 17] {
        let mut memory = [0; 1024];
        let mut machine = UbpfMachine::<10, 32, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        );
        machine
            .bind_packets(Packets {
                contexts: &contexts,
            })
            .unwrap();
        machine.open(0).unwrap();
        machine.emit(&readings(0)[index].opcode).unwrap();
        machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        machine.close().unwrap();
        machine.registers()[5] = 0x1_0000_0000;
        machine.registers()[6] = CONTEXT.value;
        machine.enter(0).unwrap();
        assert_eq!(
            machine.registers()[0],
            [0x80, 0x80ab, 0x80abcdef][index % 3]
        );
    }
}

#[test]
fn logical_offset_overflow_terminates_and_allocation_overflow_is_rejected() {
    let contexts = [Context {
        network_start: StorageOffset { bytes: u64::MAX },
        fragments: &[Fragment {
            offset: StorageOffset { bytes: u64::MAX },
            storage: Storage {
                address: StorageAddress { value: 1 },
                bytes: &[],
            },
        }],
        ..PACKET
    }];
    let mut memory = [0; 1024];
    let mut machine = UbpfMachine::<10, 32, 8>::new(
        &mut memory,
        UbpfMachineOptions::default(),
    );
    machine
        .bind_packets(Packets {
            contexts: &contexts,
        })
        .unwrap();
    machine.open(0).unwrap();
    machine.emit(&readings(1)[12].opcode).unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    machine.registers()[6] = CONTEXT.value;
    assert_eq!(machine.enter(0).unwrap(), 0);
    let overflowing = [Context {
        storage: Storage {
            address: StorageAddress {
                value: u64::MAX - 1,
            },
            bytes: &[1, 2],
        },
        data_start: StorageOffset { bytes: 0 },
        network_start: StorageOffset { bytes: 0 },
        mac_start: None,
        fragments: &[],
        ..PACKET
    }];
    assert!(
        machine
            .bind_packets(Packets {
                contexts: &overflowing
            })
            .is_err()
    );
}

#[test]
fn a_boundary_cannot_read_a_fragment_or_alias_low_guest_memory() {
    for storage_address in [ADDRESS, StorageAddress { value: 0 }] {
        let contexts = [Context {
            storage: Storage {
                address: storage_address,
                ..PACKET.storage
            },
            ..PACKET
        }];
        let mut memory = [0xee; 1024];
        let mut machine = UbpfMachine::<10, 32, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        );
        machine
            .bind_packets(Packets {
                contexts: &contexts,
            })
            .unwrap();
        machine.open(0).unwrap();
        machine
            .emit(&OpCode::PacketDataEnd(operands::PacketDataEnd {
                answer: integer(Register::R0),
                context: integer(Register::R6),
            }))
            .unwrap();
        machine
            .emit(&OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
                value: integer(Register::R0),
                base: integer(Register::R0),
                displacement: 0,
            }))
            .unwrap();
        machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        machine.close().unwrap();
        machine.registers()[6] = CONTEXT.value;
        assert!(machine.enter(0).is_err());
    }
}

#[test]
fn raw_packet_failure_exits_nested_functions_without_resuming_callers() {
    for opcode in [0x30, 0x28, 0x20, 0x50, 0x48, 0x40] {
        let contexts = [PACKET];
        let mut memory = [0; 2048];
        let mut machine = UbpfMachine::<10, 64, 8>::new(
            &mut memory,
            UbpfMachineOptions {
                frame_bytes: 128,
                ..UbpfMachineOptions::default()
            },
        );
        machine
            .bind_packets(Packets {
                contexts: &contexts,
            })
            .unwrap();
        machine
            .adopt(
                0,
                &[
                    Insn {
                        opcode: 0x85,
                        registers: 0x10,
                        offset: 0,
                        immediate: 2,
                    },
                    Insn {
                        opcode: 0x72,
                        registers: 9,
                        offset: 0,
                        immediate: 99,
                    },
                    Insn {
                        opcode: 0x95,
                        registers: 0,
                        offset: 0,
                        immediate: 0,
                    },
                    Insn {
                        opcode: 0x85,
                        registers: 0x10,
                        offset: 0,
                        immediate: 2,
                    },
                    Insn {
                        opcode: 0x72,
                        registers: 9,
                        offset: 1,
                        immediate: 99,
                    },
                    Insn {
                        opcode: 0x95,
                        registers: 0,
                        offset: 0,
                        immediate: 0,
                    },
                    Insn {
                        opcode: 0x72,
                        registers: 9,
                        offset: 2,
                        immediate: 42,
                    },
                    Insn {
                        opcode,
                        registers: if opcode >= 0x40 { 0x50 } else { 0 },
                        offset: 0,
                        immediate: i32::MIN,
                    },
                    Insn {
                        opcode: 0x72,
                        registers: 9,
                        offset: 3,
                        immediate: 99,
                    },
                    Insn {
                        opcode: 0x95,
                        registers: 0,
                        offset: 0,
                        immediate: 0,
                    },
                ],
            )
            .unwrap();
        machine.registers()[6] = CONTEXT.value;
        assert_eq!(machine.enter(0).unwrap(), 0);
        assert_eq!(&machine.linear()[..4], &[0, 0, 42, 0]);
    }
}

#[test]
fn matching_boundary_difference_is_scalar_and_headroom_has_no_prefix_proof() {
    for displacement in [false, true] {
        let contexts = [PACKET];
        let mut memory = [0; 1024];
        let mut machine = UbpfMachine::<6, 64, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        );
        machine
            .bind_packets(Packets {
                contexts: &contexts,
            })
            .unwrap();
        machine.open(0).unwrap();
        machine
            .emit(&OpCode::PacketDataStart(operands::PacketDataStart {
                answer: integer(Register::R1),
                context: integer(Register::R4),
            }))
            .unwrap();
        machine
            .emit(&OpCode::PacketDataEnd(operands::PacketDataEnd {
                answer: integer(Register::R2),
                context: integer(Register::R4),
            }))
            .unwrap();
        if displacement {
            machine
                .emit(&OpCode::Xadd64(operands::Xadd64 {
                    into: integer(Register::R0),
                    lhs: integer(Register::R1),
                    rhs: integer(Register::R3),
                }))
                .unwrap();
            machine
                .emit(&OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
                    value: integer(Register::R0),
                    base: integer(Register::R0),
                    displacement: 0,
                }))
                .unwrap();
        } else {
            machine
                .emit(&OpCode::Xsub64(operands::Xsub64 {
                    into: integer(Register::R0),
                    lhs: integer(Register::R2),
                    rhs: integer(Register::R1),
                }))
                .unwrap();
        }
        machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        machine.close().unwrap();
        machine.registers()[3] = u64::MAX;
        machine.registers()[4] = CONTEXT.value;
        if displacement {
            assert!(machine.enter(0).is_err());
        } else {
            assert_eq!(machine.enter(0).unwrap(), 2);
        }
    }
}
