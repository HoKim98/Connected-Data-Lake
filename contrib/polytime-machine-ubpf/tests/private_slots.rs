//! Private value snapshots are independent of guest addresses and invocations.

use polyasm_format::{
    bank::IntegerFile,
    executable::Opcode,
    operands::{self, OpCode},
    register::{Banked, Register},
    spill::Slot,
};
use polytime_core::{
    machine::{Emitter, Finishing, Labeled, Selecting},
    packet::{
        Context, ContextAddress, Identity, Storage, StorageAddress,
        StorageOffset,
    },
};
use polytime_machine_ebpf::Insn;
use polytime_machine_ubpf::{
    Environment, Packets, Selected, UbpfMachine, UbpfMachineOptions, run::shape,
};

const RET: OpCode<'static> = OpCode::Ret(operands::Ret {});
const VALUE: u64 = 0xfedc_ba98_7654_3210;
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
const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

#[test]
fn every_register_alias_preserves_all_bits_and_sparse_u16_slot_identities() {
    for source in REGISTERS {
        for answer in REGISTERS {
            for index in [0, 1, 255, 256, 32768, u16::MAX] {
                let mut memory = [0xa5; 128];
                let mut machine = UbpfMachine::<10, 64, 8>::new(
                    &mut memory,
                    UbpfMachineOptions::default(),
                );
                machine.open(0).unwrap();
                for opcode in [
                    OpCode::Xconst64(operands::Xconst64 {
                        into: integer(source),
                        immediate: VALUE as i64,
                    }),
                    OpCode::XSpill64(operands::XSpill64 {
                        slot: Slot { index },
                        value: integer(source),
                    }),
                    OpCode::Xconst64(operands::Xconst64 {
                        into: integer(source),
                        immediate: 0,
                    }),
                    OpCode::XRestore64(operands::XRestore64 {
                        answer: integer(answer),
                        slot: Slot { index },
                    }),
                    RET,
                ] {
                    machine.emit(&opcode).unwrap();
                }
                machine.close().unwrap();
                machine.enter(0).unwrap();
                assert_eq!(
                    machine.registers()[answer.number() as usize],
                    VALUE
                );
                assert_eq!(machine.linear(), &[0xa5; 128]);
            }
        }
    }
}

#[test]
fn replaced_slots_and_distinct_high_identities_do_not_alias() {
    let mut memory = [0; 128];
    let mut machine = UbpfMachine::<10, 64, 8>::new(
        &mut memory,
        UbpfMachineOptions::default(),
    );
    machine.open(0).unwrap();
    for opcode in [
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 7,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 0 },
            value: integer(Register::R0),
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: VALUE as i64,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 65535 },
            value: integer(Register::R0),
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 31,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 0 },
            value: integer(Register::R0),
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R1),
            slot: Slot { index: 0 },
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot: Slot { index: 65535 },
        }),
        RET,
    ] {
        machine.emit(&opcode).unwrap();
    }
    machine.close().unwrap();
    machine.enter(0).unwrap();
    assert_eq!(machine.registers()[0], VALUE);
    assert_eq!(machine.registers()[1], 31);
}

#[test]
fn selection_and_adopted_words_preserve_private_fields_and_branch_positions() {
    let mut memory = [0; 128];
    let mut machine = UbpfMachine::<10, 64, 8>::new(
        &mut memory,
        UbpfMachineOptions::default(),
    );
    let opcodes = [
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R9),
            immediate: VALUE as i64,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 65535 },
            value: integer(Register::R9),
        }),
        OpCode::Jump(operands::Jump { target: 4 }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 65535 },
            value: integer(Register::R0),
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot: Slot { index: 65535 },
        }),
        RET,
    ];
    let mut selected = [Selected::default(); 6];
    for (slot, opcode) in selected.iter_mut().zip(&opcodes) {
        assert_eq!(
            machine
                .select(Selecting {
                    opcode,
                    into: core::slice::from_mut(slot)
                })
                .unwrap(),
            1
        );
    }
    let mut bytes = [0; 128];
    let length = machine
        .finish(Finishing {
            emits: &selected,
            into: &mut bytes,
        })
        .unwrap();
    let words: Vec<Insn> = bytes[..length]
        .chunks_exact(8)
        .map(|word| Insn {
            opcode: word[0],
            registers: word[1],
            offset: i16::from_le_bytes([word[2], word[3]]),
            immediate: i32::from_le_bytes(word[4..8].try_into().unwrap()),
        })
        .collect();
    machine.adopt(0, &words).unwrap();
    machine.enter(0).unwrap();
    assert_eq!(machine.registers()[0], VALUE);
    assert!(
        words
            .iter()
            .any(|word| word.offset == Opcode::XSpill64.tag() as i16
                && word.immediate == 65535)
    );
}

#[test]
fn undefined_paths_repeated_entries_and_fresh_callees_are_refused() {
    for mode in 0..3 {
        let mut memory = [0; 4096];
        let mut machine = UbpfMachine::<10, 64, 8>::new(
            &mut memory,
            UbpfMachineOptions {
                frame_bytes: 128,
                ..Default::default()
            },
        );
        machine.open(0).unwrap();
        let program = [
            OpCode::BrIf(operands::BrIf {
                condition: integer(Register::R1),
                target: 2,
            }),
            OpCode::XSpill64(operands::XSpill64 {
                slot: Slot { index: 4 },
                value: integer(Register::R0),
            }),
            if mode == 2 {
                OpCode::Call(operands::Call { record: 1 })
            } else {
                OpCode::XRestore64(operands::XRestore64 {
                    answer: integer(Register::R0),
                    slot: Slot { index: 4 },
                })
            },
            RET,
        ];
        for (step, opcode) in program.iter().enumerate() {
            machine.emit_label(Labeled { step: step as u32 }).unwrap();
            machine.emit(opcode).unwrap();
        }
        machine.close().unwrap();
        if mode == 2 {
            machine.open(1).unwrap();
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    answer: integer(Register::R0),
                    slot: Slot { index: 4 },
                }))
                .unwrap();
            machine.emit(&RET).unwrap();
            machine.close().unwrap();
        }
        if mode == 1 {
            assert_eq!(machine.enter(0).unwrap(), 0);
        }
        machine.registers()[1] = u64::from(mode != 2);
        assert!(machine.enter(0).is_err(), "mode {mode}");
    }
}

#[test]
fn recursive_calls_keep_their_own_values_and_restore_caller_slots() {
    let mut memory = [0; 4096];
    let mut machine = UbpfMachine::<10, 64, 8>::new(
        &mut memory,
        UbpfMachineOptions {
            frame_bytes: 16,
            ..Default::default()
        },
    );
    machine.open(0).unwrap();
    let opcodes = [
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 65535 },
            value: integer(Register::R0),
        }),
        OpCode::BrIfNot(operands::BrIfNot {
            condition: integer(Register::R0),
            target: 4,
        }),
        OpCode::Xsub64U8(operands::Xsub64U8 {
            into: integer(Register::R0),
            from: integer(Register::R0),
            immediate: 1,
        }),
        OpCode::Call(operands::Call { record: 0 }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot: Slot { index: 65535 },
        }),
        RET,
    ];
    for (step, opcode) in opcodes.iter().enumerate() {
        machine.emit_label(Labeled { step: step as u32 }).unwrap();
        machine.emit(opcode).unwrap();
    }
    machine.close().unwrap();
    for depth in [0, 1, 3, 8] {
        machine.registers()[0] = depth;
        machine.registers()[1] = 1;
        assert_eq!(machine.enter(0).unwrap(), depth as u32);
    }
    machine.registers()[0] = 9;
    assert!(machine.enter(0).is_err());
    machine.registers()[0] = 3;
    assert_eq!(machine.enter(0).unwrap(), 3);
}

#[test]
fn malformed_private_words_cannot_write_frame_pointers_or_alias_linux_memory() {
    let valid = [
        Insn {
            opcode: 0xd8,
            registers: 0x90,
            offset: Opcode::XSpill64.tag() as i16,
            immediate: 65535,
        },
        Insn {
            opcode: 0xc8,
            registers: 9,
            offset: Opcode::XRestore64.tag() as i16,
            immediate: 65535,
        },
    ];
    for word in valid {
        assert!(shape(word).is_ok());
        for malformed in [
            Insn { offset: 0, ..word },
            Insn {
                offset: word.offset + 1,
                ..word
            },
            Insn {
                immediate: -1,
                ..word
            },
            Insn {
                immediate: 65536,
                ..word
            },
            Insn {
                registers: 0xaa,
                ..word
            },
            Insn {
                registers: 0xff,
                ..word
            },
        ] {
            assert!(shape(malformed).is_err(), "{malformed:?}");
        }
    }
}

const HEADER: [u8; 16] = [0xa5; 16];
const CONTEXT: ContextAddress = ContextAddress {
    value: 0x8123_4567_89ab_cdef,
};
const PACKET: Context<'static> = Context {
    identity: Identity { value: 71 },
    address: CONTEXT,
    storage: Storage {
        address: StorageAddress {
            value: 0x8765_4321_0000_0000,
        },
        bytes: &HEADER,
    },
    data_start: StorageOffset { bytes: 0 },
    network_start: StorageOffset { bytes: 0 },
    mac_start: None,
    fragments: &[],
};
const START: OpCode<'static> =
    OpCode::PacketDataStart(operands::PacketDataStart {
        answer: integer(Register::R1),
        context: integer(Register::R6),
    });
const END: OpCode<'static> = OpCode::PacketDataEnd(operands::PacketDataEnd {
    answer: integer(Register::R2),
    context: integer(Register::R6),
});
const RANGE: OpCode<'static> =
    OpCode::PacketDataRange(operands::PacketDataRange {
        answer: integer(Register::R0),
        start: integer(Register::R1),
        end: integer(Register::R2),
        length: 14,
    });
const READ: OpCode<'static> = OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
    value: integer(Register::R0),
    base: integer(Register::R1),
    displacement: 13,
});

#[test]
fn original_boundaries_contexts_and_canonical_booleans_survive_private_storage()
{
    for length in [0, 13, 14, 16] {
        for before in [false, true] {
            let contexts = [Context {
                storage: Storage {
                    bytes: &HEADER[..length],
                    ..PACKET.storage
                },
                ..PACKET
            }];
            let mut memory = [0; 128];
            let mut machine = UbpfMachine::<10, 128, 8>::new(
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
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: Slot { index: 6 },
                    value: integer(Register::R6),
                }))
                .unwrap();
            machine
                .emit(&OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R6),
                    immediate: 0,
                }))
                .unwrap();
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    answer: integer(Register::R6),
                    slot: Slot { index: 6 },
                }))
                .unwrap();
            machine.emit(&START).unwrap();
            machine.emit(&END).unwrap();
            if before {
                machine.emit(&RANGE).unwrap();
            }
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: Slot { index: 65535 },
                    value: integer(Register::R1),
                }))
                .unwrap();
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: Slot { index: 65534 },
                    value: integer(Register::R2),
                }))
                .unwrap();
            if !before {
                machine.emit(&RANGE).unwrap();
            }
            for register in [Register::R1, Register::R2] {
                machine
                    .emit(&OpCode::Xconst64(operands::Xconst64 {
                        into: integer(register),
                        immediate: 0,
                    }))
                    .unwrap();
            }
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: Slot { index: 0 },
                    value: integer(Register::R0),
                }))
                .unwrap();
            machine
                .emit(&OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 99,
                }))
                .unwrap();
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    answer: integer(Register::R3),
                    slot: Slot { index: 0 },
                }))
                .unwrap();
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    answer: integer(Register::R1),
                    slot: Slot { index: 65535 },
                }))
                .unwrap();
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    answer: integer(Register::R2),
                    slot: Slot { index: 65534 },
                }))
                .unwrap();
            machine
                .emit(&OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 1,
                }))
                .unwrap();
            let step = 18;
            machine
                .emit(&OpCode::BrIfNot(operands::BrIfNot {
                    condition: integer(Register::R3),
                    target: step,
                }))
                .unwrap();
            machine.emit(&READ).unwrap();
            machine.emit_label(Labeled { step }).unwrap();
            machine.emit(&RET).unwrap();
            machine.close().unwrap();
            machine.registers()[6] = CONTEXT.value;
            assert_eq!(
                machine.enter(0).unwrap(),
                if length >= 14 { 0xa5 } else { 1 }
            );
            assert_eq!(machine.registers()[3], u64::from(length >= 14));
        }
    }
}

#[test]
fn reloaded_origins_overwritten_slots_and_forced_success_never_create_packet_proof()
 {
    let contexts = [PACKET];
    for mode in 0..4 {
        let mut memory = [0; 128];
        let mut machine = UbpfMachine::<10, 128, 8>::new(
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
            .emit(&OpCode::XSpill64(operands::XSpill64 {
                slot: Slot { index: 65535 },
                value: integer(Register::R1),
            }))
            .unwrap();
        if mode == 0 {
            machine.emit(&START).unwrap();
        }
        machine
            .emit(&OpCode::PacketDataRange(operands::PacketDataRange {
                answer: integer(Register::R0),
                start: integer(Register::R1),
                end: integer(Register::R2),
                length: if mode >= 2 { 17 } else { 14 },
            }))
            .unwrap();
        if mode == 1 {
            machine
                .emit(&OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R1),
                    immediate: PACKET.storage.address.value as i64,
                }))
                .unwrap();
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: Slot { index: 65535 },
                    value: integer(Register::R1),
                }))
                .unwrap();
        }
        if mode >= 2 {
            machine
                .emit(&OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 1,
                }))
                .unwrap();
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: Slot { index: 0 },
                    value: integer(Register::R0),
                }))
                .unwrap();
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    answer: integer(Register::R3),
                    slot: Slot { index: 0 },
                }))
                .unwrap();
        }
        if mode == 3 {
            machine
                .emit(&OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R1),
                    immediate: PACKET.storage.address.value as i64,
                }))
                .unwrap();
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: Slot { index: 65535 },
                    value: integer(Register::R1),
                }))
                .unwrap();
        }
        machine
            .emit(&OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R1),
                slot: Slot { index: 65535 },
            }))
            .unwrap();
        machine.emit(&READ).unwrap();
        machine.emit(&RET).unwrap();
        machine.close().unwrap();
        machine.registers()[6] = CONTEXT.value;
        assert!(machine.enter(0).is_err(), "mode {mode}");
    }
}

#[test]
fn a_callee_refines_only_the_original_pointer_identity_in_caller_private_slots()
{
    let contexts = [PACKET];
    for replacement in [false, true] {
        let mut memory = [0; 4096];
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
            .emit(&OpCode::XSpill64(operands::XSpill64 {
                slot: Slot { index: 65535 },
                value: integer(Register::R1),
            }))
            .unwrap();
        if replacement {
            machine.emit(&START).unwrap();
        }
        machine
            .emit(&OpCode::Call2(operands::Call2 {
                argument0: integer(Register::R1),
                argument1: integer(Register::R2),
                record: 1,
            }))
            .unwrap();
        machine
            .emit(&OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R1),
                slot: Slot { index: 65535 },
            }))
            .unwrap();
        machine.emit(&READ).unwrap();
        machine.emit(&RET).unwrap();
        machine.close().unwrap();
        machine.open(1).unwrap();
        machine
            .emit(&OpCode::XSpill64(operands::XSpill64 {
                slot: Slot { index: 65535 },
                value: integer(Register::R1),
            }))
            .unwrap();
        machine
            .emit(&OpCode::PacketDataRange(operands::PacketDataRange {
                answer: integer(Register::R2),
                start: integer(Register::R0),
                end: integer(Register::R1),
                length: 14,
            }))
            .unwrap();
        machine
            .emit(&OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 0,
            }))
            .unwrap();
        machine.emit(&RET).unwrap();
        machine.close().unwrap();
        machine.registers()[6] = CONTEXT.value;
        if replacement {
            assert!(machine.enter(0).is_err());
        } else {
            assert_eq!(machine.enter(0).unwrap(), 0xa5);
        }
    }
}

#[test]
fn host_memory_writes_cannot_alias_private_storage_and_abort_discards_it() {
    for abort in [false, true] {
        let mut memory = [0xaa; 128];
        let mut machine = UbpfMachine::<10, 64, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        );
        machine.serve_helpers(|calling| {
            calling.memory.fill(0);
            Ok(0)
        });
        if abort {
            machine.unwind_on_zero(7).unwrap();
        }
        let words = [
            Insn {
                opcode: 0xd8,
                registers: 0,
                offset: Opcode::XSpill64.tag() as i16,
                immediate: 65535,
            },
            Insn {
                opcode: 0x85,
                registers: 0,
                offset: 0,
                immediate: 7,
            },
            Insn {
                opcode: 0xc8,
                registers: 0,
                offset: Opcode::XRestore64.tag() as i16,
                immediate: 65535,
            },
            Insn {
                opcode: 0x95,
                registers: 0,
                offset: 0,
                immediate: 0,
            },
        ];
        machine.adopt(0, &words).unwrap();
        machine.adopt(1, &words[2..]).unwrap();
        machine.registers()[0] = VALUE;
        assert_eq!(
            machine.enter(0).unwrap(),
            if abort { 0 } else { VALUE as u32 }
        );
        if !abort {
            assert_eq!(machine.registers()[0], VALUE);
        }
        assert_eq!(machine.linear(), &[0; 128]);
        assert!(machine.enter(1).is_err());
    }
}

#[test]
fn guest_frame_operations_and_loops_leave_invocation_slot_lifetime_unchanged() {
    let mut memory = [0; 256];
    let mut machine = UbpfMachine::<10, 128, 8>::new(
        &mut memory,
        UbpfMachineOptions::default(),
    );
    let ops = [
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: VALUE as i64,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 65535 },
            value: integer(Register::R0),
        }),
        OpCode::PushFrame(operands::PushFrame {}),
        OpCode::PopFrame(operands::PopFrame {}),
        OpCode::PushFrameSave(operands::PushFrameSave {
            extent: core::num::NonZeroU32::new(16),
            preserved: 0,
        }),
        OpCode::PopFrameRestore(operands::PopFrameRestore {
            extent: core::num::NonZeroU32::new(16),
            preserved: 0,
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 0,
        }),
        OpCode::Xsub64U8(operands::Xsub64U8 {
            into: integer(Register::R1),
            from: integer(Register::R1),
            immediate: 1,
        }),
        OpCode::BrIf(operands::BrIf {
            condition: integer(Register::R1),
            target: 7,
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot: Slot { index: 65535 },
        }),
        RET,
    ];
    machine.open(0).unwrap();
    for (step, opcode) in ops.iter().enumerate() {
        machine.emit_label(Labeled { step: step as u32 }).unwrap();
        machine.emit(opcode).unwrap();
    }
    machine.close().unwrap();
    machine.registers()[1] = 7;
    machine.enter(0).unwrap();
    assert_eq!(machine.registers()[0], VALUE);
}

#[test]
fn recursive_private_capacity_is_refused_before_guest_side_effects() {
    let mut memory = [0xaa; 128];
    let mut machine = UbpfMachine::<10, 8, 8>::new(
        &mut memory,
        UbpfMachineOptions {
            frame_bytes: 0,
            ..Default::default()
        },
    );
    machine.open(0).unwrap();
    for opcode in [
        OpCode::XStore8O64(operands::XStore8O64 {
            value: integer(Register::R0),
            base: integer(Register::R1),
            displacement: 0,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 0 },
            value: integer(Register::R0),
        }),
        OpCode::Call(operands::Call { record: 0 }),
        RET,
    ] {
        machine.emit(&opcode).unwrap();
    }
    machine.close().unwrap();
    assert!(machine.enter(0).is_err());
    assert_eq!(machine.retired(), 0);
    assert_eq!(machine.linear(), &[0xaa; 128]);
}

#[test]
fn overlapping_call_arguments_keep_full_width_values_and_caller_private_storage()
 {
    let values = [
        0x1111_1111_2222_2222_u64,
        0x3333_3333_4444_4444,
        0x5555_5555_6666_6666,
        0x7777_7777_8888_8888,
    ];
    let arguments = [Register::R0, Register::R1, Register::R2, Register::R3];
    for count in 1..=4 {
        for permutation in 0..4_usize.pow(count) {
            let mut selectors = [Register::R0; 4];
            let mut encoded = permutation;
            for selector in &mut selectors[..count as usize] {
                *selector = arguments[encoded % 4];
                encoded /= 4;
            }
            let mut memory = [0; 1024];
            let mut machine = UbpfMachine::<10, 128, 8>::new(
                &mut memory,
                UbpfMachineOptions {
                    frame_bytes: 128,
                    ..Default::default()
                },
            );
            machine.open(0).unwrap();
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: Slot { index: 65535 },
                    value: integer(Register::R8),
                }))
                .unwrap();
            let call = match count {
                1 => OpCode::Call1(operands::Call1 {
                    argument0: integer(selectors[0]),
                    record: 1,
                }),
                2 => OpCode::Call2(operands::Call2 {
                    argument0: integer(selectors[0]),
                    argument1: integer(selectors[1]),
                    record: 1,
                }),
                3 => OpCode::Call3(operands::Call3 {
                    argument0: integer(selectors[0]),
                    argument1: integer(selectors[1]),
                    argument2: integer(selectors[2]),
                    record: 1,
                }),
                4 => OpCode::Call4(operands::Call4 {
                    argument0: integer(selectors[0]),
                    argument1: integer(selectors[1]),
                    argument2: integer(selectors[2]),
                    argument3: integer(selectors[3]),
                    record: 1,
                }),
                _ => unreachable!(),
            };
            machine.emit(&call).unwrap();
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    answer: integer(Register::R9),
                    slot: Slot { index: 65535 },
                }))
                .unwrap();
            machine.emit(&RET).unwrap();
            machine.close().unwrap();
            machine.open(1).unwrap();
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: Slot { index: 65535 },
                    value: integer(Register::R0),
                }))
                .unwrap();
            for position in 0..count as usize {
                machine
                    .emit(&OpCode::XStore64LeO64(operands::XStore64LeO64 {
                        value: integer(arguments[position]),
                        base: integer(Register::R5),
                        displacement: (position * 8) as i32,
                    }))
                    .unwrap();
            }
            machine
                .emit(&OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 0,
                }))
                .unwrap();
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    answer: integer(Register::R0),
                    slot: Slot { index: 65535 },
                }))
                .unwrap();
            machine.emit(&RET).unwrap();
            machine.close().unwrap();
            machine.registers()[..4].copy_from_slice(&values);
            machine.registers()[8] = VALUE;
            machine.enter(0).unwrap();
            assert_eq!(machine.registers()[9], VALUE);
            assert_eq!(
                machine.registers()[0],
                values[selectors[0].number() as usize]
            );
            for position in 0..count as usize {
                assert_eq!(
                    u64::from_le_bytes(
                        machine.linear()[position * 8..position * 8 + 8]
                            .try_into()
                            .unwrap()
                    ),
                    values[selectors[position].number() as usize]
                );
            }
        }
    }
}

#[test]
fn restored_original_start_and_end_can_authorize_only_their_own_context() {
    for mixed in [false, true] {
        let other_address = ContextAddress {
            value: CONTEXT.value + 1,
        };
        let contexts = [
            PACKET,
            Context {
                identity: Identity { value: 72 },
                address: other_address,
                ..PACKET
            },
        ];
        let mut memory = [0; 256];
        let mut machine = UbpfMachine::<10, 128, 8>::new(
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
        if mixed {
            machine
                .emit(&OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R6),
                    immediate: other_address.value as i64,
                }))
                .unwrap();
        }
        machine.emit(&END).unwrap();
        for (register, index) in [(Register::R1, 1), (Register::R2, 65535)] {
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: Slot { index },
                    value: integer(register),
                }))
                .unwrap();
            machine
                .emit(&OpCode::Xconst64(operands::Xconst64 {
                    into: integer(register),
                    immediate: 0,
                }))
                .unwrap();
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    answer: integer(register),
                    slot: Slot { index },
                }))
                .unwrap();
        }
        machine.emit(&RANGE).unwrap();
        machine.emit(&READ).unwrap();
        machine.emit(&RET).unwrap();
        machine.close().unwrap();
        machine.registers()[6] = CONTEXT.value;
        if mixed {
            assert!(machine.enter(0).is_err());
        } else {
            assert_eq!(machine.enter(0).unwrap(), 0xa5);
        }
    }
}
