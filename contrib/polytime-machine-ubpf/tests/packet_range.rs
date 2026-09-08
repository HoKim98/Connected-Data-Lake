//! Native userspace prefix words retain original packet pointer proofs.

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::{
    machine::{Emitter, Finishing, Labeled, Selecting},
    packet::{
        Context, ContextAddress, Fragment, Identity, Storage, StorageAddress,
        StorageOffset,
    },
};
use polytime_machine_ebpf::Insn;
use polytime_machine_ubpf::{
    Environment, Packets, Selected, UbpfMachine, UbpfMachineOptions,
    run::{Shape, shape},
};

const CONTEXT: ContextAddress = ContextAddress {
    value: 0x8123_4567_89ab_cdef,
};
const HEADER: [u8; 24] = [0xa5; 24];
const PACKET: Context<'static> = Context {
    identity: Identity { value: 73 },
    address: CONTEXT,
    storage: Storage {
        address: StorageAddress {
            value: 0x7654_3210_8000_0000,
        },
        bytes: &HEADER,
    },
    data_start: StorageOffset { bytes: 8 },
    network_start: StorageOffset { bytes: 8 },
    mac_start: Some(StorageOffset { bytes: 0 }),
    fragments: &[Fragment {
        offset: StorageOffset { bytes: 24 },
        storage: Storage {
            address: StorageAddress {
                value: 0x9000_0000_0000,
            },
            bytes: &[0xff; 32],
        },
    }],
};

const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}
const START: OpCode<'static> =
    OpCode::PacketDataStart(operands::PacketDataStart {
        answer: integer(Register::R1),
        context: integer(Register::R6),
    });
const END: OpCode<'static> = OpCode::PacketDataEnd(operands::PacketDataEnd {
    answer: integer(Register::R2),
    context: integer(Register::R6),
});
const RET: OpCode<'static> = OpCode::Ret(operands::Ret {});
const READ: OpCode<'static> = OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
    value: integer(Register::R0),
    base: integer(Register::R1),
    displacement: 0,
});
const RANGE: OpCode<'static> =
    OpCode::PacketDataRange(operands::PacketDataRange {
        answer: integer(Register::R0),
        start: integer(Register::R1),
        end: integer(Register::R2),
        length: 16,
    });

#[test]
fn unsigned_prefixes_are_canonical_and_alias_safe_at_full_width_addresses() {
    for bytes in [0, 1, 13, 14, 15, 16] {
        for length in [0, 1, 14, 16, 17, i32::MAX as u32, 0x8000_0000, u32::MAX]
        {
            for answer in [Register::R0, Register::R1, Register::R2] {
                for address in [
                    0,
                    PACKET.storage.address.value,
                    u64::MAX - (8 + bytes) as u64,
                ] {
                    let contexts = [Context {
                        storage: Storage {
                            address: StorageAddress { value: address },
                            bytes: &HEADER[..8 + bytes],
                        },
                        fragments: &[],
                        ..PACKET
                    }];
                    let mut memory = [0; 2048];
                    let mut machine = UbpfMachine::<10, 64, 8>::new(
                        &mut memory,
                        UbpfMachineOptions::default(),
                    );
                    machine
                        .bind_packets(Packets {
                            contexts: &contexts,
                        })
                        .unwrap();
                    machine.open(0).unwrap();
                    machine.emit(&START).unwrap();
                    machine.emit(&END).unwrap();
                    machine
                        .emit(&OpCode::PacketDataRange(
                            operands::PacketDataRange {
                                answer: integer(answer),
                                start: integer(Register::R1),
                                end: integer(Register::R2),
                                length,
                            },
                        ))
                        .unwrap();
                    machine.emit(&RET).unwrap();
                    machine.close().unwrap();
                    machine.registers()[0] = u64::MAX;
                    machine.registers()[6] = CONTEXT.value;
                    machine.enter(0).unwrap();
                    assert_eq!(
                        machine.registers()[answer.number() as usize],
                        u64::from(u64::from(length) <= bytes as u64),
                        "bytes={bytes} prefix={length} answer={answer:?} address={address:x}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_false_predicate_continues_and_never_includes_fragments_or_headroom() {
    let contexts = [PACKET];
    for length in [17, 24, u32::MAX] {
        let mut memory = [0; 2048];
        let mut machine = UbpfMachine::<10, 64, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        );
        machine
            .bind_packets(Packets {
                contexts: &contexts,
            })
            .unwrap();
        machine.open(0).unwrap();
        for opcode in [
            START,
            END,
            OpCode::PacketDataRange(operands::PacketDataRange {
                answer: integer(Register::R0),
                start: integer(Register::R1),
                end: integer(Register::R2),
                length,
            }),
            OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value: integer(Register::R0),
                base: integer(Register::R9),
                displacement: 0,
            }),
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 1,
            }),
            RET,
        ] {
            machine.emit(&opcode).unwrap();
        }
        machine.close().unwrap();
        machine.registers()[6] = CONTEXT.value;
        assert_eq!(machine.enter(0).unwrap(), 1);
        assert_eq!(&machine.linear()[..8], &[0; 8]);
    }
}

#[test]
fn forged_mixed_and_narrowed_boundaries_never_grant_a_proof() {
    let contexts = [
        PACKET,
        Context {
            identity: Identity { value: 74 },
            address: ContextAddress {
                value: CONTEXT.value - 1,
            },
            ..PACKET
        },
    ];
    for mode in 0..4 {
        let mut memory = [0; 2048];
        let mut machine = UbpfMachine::<10, 64, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        );
        machine
            .bind_packets(Packets {
                contexts: &contexts,
            })
            .unwrap();
        machine.open(0).unwrap();
        if mode != 0 {
            machine.emit(&START).unwrap();
        }
        machine.emit(&END).unwrap();
        if mode == 1 {
            machine
                .emit(&OpCode::PacketDataEnd(operands::PacketDataEnd {
                    answer: integer(Register::R2),
                    context: integer(Register::R7),
                }))
                .unwrap();
        }
        if mode == 2 {
            machine
                .emit(&OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R1),
                    immediate: (PACKET.storage.address.value + 8) as i64,
                }))
                .unwrap();
        }
        if mode == 3 {
            machine
                .emit(&OpCode::XStore32LeO64(operands::XStore32LeO64 {
                    value: integer(Register::R1),
                    base: integer(Register::R9),
                    displacement: 0,
                }))
                .unwrap();
            machine
                .emit(&OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                    value: integer(Register::R1),
                    base: integer(Register::R9),
                    displacement: 0,
                }))
                .unwrap();
        }
        machine.emit(&RANGE).unwrap();
        machine.emit(&RET).unwrap();
        machine.close().unwrap();
        machine.registers()[1] = PACKET.storage.address.value + 8;
        machine.registers()[6] = CONTEXT.value;
        machine.registers()[7] = CONTEXT.value - 1;
        assert!(machine.enter(0).is_err(), "forgery {mode}");
    }
}

#[test]
fn full_pointer_spills_keep_the_original_proof_before_and_after_checking() {
    let contexts = [PACKET];
    for check_before_spill in [false, true] {
        let mut memory = [0; 2048];
        let mut machine = UbpfMachine::<10, 64, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        );
        machine
            .bind_packets(Packets {
                contexts: &contexts,
            })
            .unwrap();
        machine.open(0).unwrap();
        machine.emit(&START).unwrap();
        machine.emit(&END).unwrap();
        if check_before_spill {
            machine.emit(&RANGE).unwrap();
        }
        machine
            .emit(&OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value: integer(Register::R1),
                base: integer(Register::R9),
                displacement: 3,
            }))
            .unwrap();
        if !check_before_spill {
            machine.emit(&RANGE).unwrap();
        }
        machine
            .emit(&OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R1),
                immediate: 0,
            }))
            .unwrap();
        machine
            .emit(&OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                value: integer(Register::R1),
                base: integer(Register::R9),
                displacement: 3,
            }))
            .unwrap();
        machine.emit(&READ).unwrap();
        machine.emit(&RET).unwrap();
        machine.close().unwrap();
        machine.registers()[6] = CONTEXT.value;
        assert_eq!(machine.enter(0).unwrap(), 0xa5);
    }
}

#[test]
fn reloaded_or_overwritten_pointers_and_forced_booleans_have_no_proof() {
    let contexts = [PACKET];
    for mode in 0..5 {
        let mut memory = [0; 2048];
        let mut machine = UbpfMachine::<10, 64, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        );
        machine
            .bind_packets(Packets {
                contexts: &contexts,
            })
            .unwrap();
        machine.open(0).unwrap();
        machine.emit(&START).unwrap();
        machine.emit(&END).unwrap();
        if mode != 4 {
            machine
                .emit(&OpCode::PacketDataRange(operands::PacketDataRange {
                    answer: integer(Register::R0),
                    start: integer(Register::R1),
                    end: integer(Register::R2),
                    length: if mode == 2 { 17 } else { 16 },
                }))
                .unwrap();
        }
        if mode == 0 {
            machine.emit(&START).unwrap();
        }
        if mode == 1 {
            machine
                .emit(&OpCode::XStore64LeO64(operands::XStore64LeO64 {
                    value: integer(Register::R1),
                    base: integer(Register::R9),
                    displacement: 0,
                }))
                .unwrap();
            machine
                .emit(&OpCode::XStore8O64(operands::XStore8O64 {
                    value: integer(Register::R1),
                    base: integer(Register::R9),
                    displacement: 0,
                }))
                .unwrap();
            machine
                .emit(&OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                    value: integer(Register::R1),
                    base: integer(Register::R9),
                    displacement: 0,
                }))
                .unwrap();
        }
        if mode == 2 {
            machine
                .emit(&OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 1,
                }))
                .unwrap();
        }
        machine
            .emit(&OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
                value: integer(Register::R0),
                base: integer(Register::R1),
                displacement: if mode == 3 { 16 } else { 0 },
            }))
            .unwrap();
        machine.emit(&RET).unwrap();
        machine.close().unwrap();
        machine.registers()[6] = CONTEXT.value;
        assert!(machine.enter(0).is_err(), "invalid proof {mode}");
    }
}

#[test]
fn a_callee_check_updates_preserved_originals_and_caller_spills() {
    let contexts = [PACKET];
    let mut memory = [0; 2048];
    let mut machine = UbpfMachine::<10, 128, 8>::new(
        &mut memory,
        UbpfMachineOptions {
            frame_bytes: 128,
            ..Default::default()
        },
    );
    machine
        .bind_packets(Packets {
            contexts: &contexts,
        })
        .unwrap();
    machine.open(0).unwrap();
    machine.emit(&START).unwrap();
    machine.emit(&END).unwrap();
    machine
        .emit(&OpCode::Xmov(operands::Xmov {
            into: integer(Register::R7),
            from: integer(Register::R1),
        }))
        .unwrap();
    machine
        .emit(&OpCode::XStore64LeO64(operands::XStore64LeO64 {
            value: integer(Register::R1),
            base: integer(Register::R9),
            displacement: 0,
        }))
        .unwrap();
    machine
        .emit(&OpCode::Call2(operands::Call2 {
            argument0: integer(Register::R1),
            argument1: integer(Register::R2),
            record: 1,
        }))
        .unwrap();
    machine
        .emit(&OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
            value: integer(Register::R0),
            base: integer(Register::R7),
            displacement: 0,
        }))
        .unwrap();
    machine
        .emit(&OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
            value: integer(Register::R1),
            base: integer(Register::R9),
            displacement: 0,
        }))
        .unwrap();
    machine.emit(&READ).unwrap();
    machine.emit(&RET).unwrap();
    machine.close().unwrap();
    machine.open(1).unwrap();
    machine
        .emit(&OpCode::PacketDataRange(operands::PacketDataRange {
            answer: integer(Register::R2),
            start: integer(Register::R0),
            end: integer(Register::R1),
            length: 16,
        }))
        .unwrap();
    machine
        .emit(&OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R7),
            immediate: 0,
        }))
        .unwrap();
    machine.emit(&RET).unwrap();
    machine.close().unwrap();
    machine.registers()[6] = CONTEXT.value;
    assert_eq!(machine.enter(0).unwrap(), 0xa5);
}

#[test]
fn pointer_and_boolean_argument_cycles_preserve_true_and_false_paths() {
    for length in [13, 14, 16] {
        let contexts = [Context {
            storage: Storage {
                bytes: &HEADER[..8 + length],
                ..PACKET.storage
            },
            fragments: &[],
            ..PACKET
        }];
        let mut memory = [0; 2048];
        let mut machine = UbpfMachine::<10, 128, 8>::new(
            &mut memory,
            UbpfMachineOptions {
                frame_bytes: 128,
                ..Default::default()
            },
        );
        machine
            .bind_packets(Packets {
                contexts: &contexts,
            })
            .unwrap();
        machine.open(0).unwrap();
        machine.emit(&START).unwrap();
        machine.emit(&END).unwrap();
        machine
            .emit(&OpCode::PacketDataRange(operands::PacketDataRange {
                answer: integer(Register::R0),
                start: integer(Register::R1),
                end: integer(Register::R2),
                length: 14,
            }))
            .unwrap();
        machine
            .emit(&OpCode::Call2(operands::Call2 {
                argument0: integer(Register::R1),
                argument1: integer(Register::R0),
                record: 1,
            }))
            .unwrap();
        machine.emit(&RET).unwrap();
        machine.close().unwrap();
        machine.open(1).unwrap();
        machine
            .emit(&OpCode::Xmov(operands::Xmov {
                into: integer(Register::R2),
                from: integer(Register::R0),
            }))
            .unwrap();
        machine
            .emit(&OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 1,
            }))
            .unwrap();
        machine
            .emit(&OpCode::BrIfNot(operands::BrIfNot {
                condition: integer(Register::R1),
                target: 4,
            }))
            .unwrap();
        machine
            .emit(&OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
                value: integer(Register::R0),
                base: integer(Register::R2),
                displacement: 13,
            }))
            .unwrap();
        machine.emit_label(Labeled { step: 4 }).unwrap();
        machine.emit(&RET).unwrap();
        machine.close().unwrap();
        machine.registers()[6] = CONTEXT.value;
        assert_eq!(
            machine.enter(0).unwrap(),
            if length < 14 { 1 } else { 0xa5 }
        );
    }
}

#[test]
fn serialization_uses_one_native_word_and_branches_count_that_word() {
    let opcodes = [
        START,
        END,
        OpCode::Jump(operands::Jump { target: 4 }),
        OpCode::PacketDataRange(operands::PacketDataRange {
            answer: integer(Register::R0),
            start: integer(Register::R1),
            end: integer(Register::R2),
            length: u32::MAX,
        }),
        RANGE,
        RET,
    ];
    let contexts = [PACKET];
    let mut memory = [0; 2048];
    let mut machine = UbpfMachine::<10, 64, 8>::new(
        &mut memory,
        UbpfMachineOptions::default(),
    );
    let mut selected = [Selected::default(); 6];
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
    assert_eq!(length, 48);
    let words: Vec<_> = bytes[..length]
        .as_chunks::<8>()
        .0
        .iter()
        .copied()
        .map(Insn::from_bytes)
        .collect();
    assert_eq!(
        words[3],
        Insn {
            opcode: 0xe8,
            registers: 0x10,
            offset: 0x1502,
            immediate: -1
        }
    );
    assert_eq!(shape(words[3]).unwrap(), Shape::PacketDataRange);
    machine.adopt(0, &words).unwrap();
    machine
        .bind_packets(Packets {
            contexts: &contexts,
        })
        .unwrap();
    machine.registers()[6] = CONTEXT.value;
    assert_eq!(machine.enter(0).unwrap(), 1);
}

#[test]
fn native_range_words_are_strictly_separate_from_linux_encodings() {
    let valid = Insn {
        opcode: 0xe8,
        registers: 0x10,
        offset: 0x1502,
        immediate: -1,
    };
    for malformed in [
        Insn { offset: 0, ..valid },
        Insn {
            offset: 0x1512,
            ..valid
        },
        Insn {
            offset: 0x150a,
            ..valid
        },
        Insn {
            registers: 0x1a,
            ..valid
        },
        Insn {
            registers: 0xa0,
            ..valid
        },
        Insn {
            opcode: 0xf8,
            offset: 5396,
            ..valid
        },
    ] {
        assert!(shape(malformed).is_err(), "{malformed:?}");
        let mut memory = [0; 2048];
        let mut machine = UbpfMachine::<10, 64, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        );
        assert!(
            machine
                .adopt(
                    0,
                    &[
                        malformed,
                        Insn {
                            opcode: 0x95,
                            registers: 0,
                            offset: 0,
                            immediate: 0
                        }
                    ]
                )
                .is_err()
        );
    }
    assert_eq!(shape(valid).unwrap(), Shape::PacketDataRange);
}

#[test]
fn reversed_boundaries_are_false_without_ending_the_invocation() {
    let contexts = [PACKET];
    let mut memory = [0; 2048];
    let mut machine = UbpfMachine::<10, 64, 8>::new(
        &mut memory,
        UbpfMachineOptions::default(),
    );
    machine
        .bind_packets(Packets {
            contexts: &contexts,
        })
        .unwrap();
    machine.open(0).unwrap();
    machine.emit(&START).unwrap();
    machine.emit(&END).unwrap();
    machine
        .emit(&OpCode::PacketDataRange(operands::PacketDataRange {
            answer: integer(Register::R3),
            start: integer(Register::R2),
            end: integer(Register::R1),
            length: 0,
        }))
        .unwrap();
    machine
        .emit(&OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 99,
        }))
        .unwrap();
    machine.emit(&RET).unwrap();
    machine.close().unwrap();
    machine.registers()[6] = CONTEXT.value;
    assert_eq!(machine.enter(0).unwrap(), 99);
    assert_eq!(machine.registers()[3], 0);
}
