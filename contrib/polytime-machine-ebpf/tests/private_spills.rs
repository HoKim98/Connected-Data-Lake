//! Private native storage admitted and executed by the Linux verifier.
#![cfg(target_os = "linux")]

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Finishing, Labeled, Selecting};
use polytime_machine_ebpf::{BpfMachine, BpfMachineOptions, Insn};
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    process::Command,
};

type Machine = BpfMachine<9, 512>;

const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn emitted(rows: &[OpCode<'_>]) -> Vec<Insn> {
    let mut machine = Machine::new(BpfMachineOptions::default());
    machine.open(0).unwrap();
    for (step, opcode) in rows.iter().enumerate() {
        machine.emit_label(Labeled { step: step as u32 }).unwrap();
        machine
            .emit(opcode)
            .unwrap_or_else(|error| panic!("{opcode:?}: {error:?}"));
    }
    machine.close().unwrap();
    machine.instructions().to_vec()
}

fn selected(rows: &[OpCode<'_>]) -> Vec<Insn> {
    let machine = Machine::new(BpfMachineOptions::default());
    let mut selection = vec![Default::default(); rows.len()];
    for (row, slot) in rows.iter().zip(&mut selection) {
        machine
            .select(Selecting {
                into: std::slice::from_mut(slot),
                opcode: row,
            })
            .unwrap();
    }
    let mut bytes = vec![0_u8; 4096];
    let written = machine
        .finish(Finishing {
            emits: &selection,
            into: &mut bytes,
        })
        .unwrap();
    bytes[..written]
        .chunks_exact(8)
        .map(|word| Insn::from_bytes(word.try_into().unwrap()))
        .collect()
}

#[derive(Copy, Clone)]
enum ProgramType {
    SocketFilter = 1,
    Xdp = 6,
}

struct Loading<'a> {
    words: &'a [Insn],
    program_type: ProgramType,
}

fn load(loading: Loading<'_>) -> Result<OwnedFd, String> {
    // These machine fixtures lend the context in guest X1. The kernel
    // supplies native R1 (guest X0), so initialize that named input first.
    let mut words = vec![Insn {
        opcode: 0xbf,
        registers: 0x12,
        offset: 0,
        immediate: 0,
    }];
    words.extend_from_slice(loading.words);
    let loading = Loading {
        words: &words,
        program_type: loading.program_type,
    };
    let code: Vec<_> = loading.words.iter().flat_map(Insn::bytes).collect();
    let mut attribute = [0_u8; 160];
    let mut log = vec![0_u8; 1 << 20];
    attribute[0..4]
        .copy_from_slice(&(loading.program_type as u32).to_ne_bytes());
    attribute[4..8]
        .copy_from_slice(&(loading.words.len() as u32).to_ne_bytes());
    attribute[8..16]
        .copy_from_slice(&(code.as_ptr().addr() as u64).to_ne_bytes());
    attribute[16..24]
        .copy_from_slice(&(c"GPL".as_ptr().addr() as u64).to_ne_bytes());
    attribute[24..28].copy_from_slice(&1_u32.to_ne_bytes());
    attribute[28..32].copy_from_slice(&(log.len() as u32).to_ne_bytes());
    attribute[32..40]
        .copy_from_slice(&(log.as_mut_ptr().addr() as u64).to_ne_bytes());
    // SAFETY: the documented BPF_PROG_LOAD attribute points into live buffers.
    let descriptor = unsafe {
        libc::syscall(libc::SYS_bpf, 5, attribute.as_ptr(), attribute.len())
    };
    if descriptor < 0 {
        let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
        return Err(format!(
            "{}: {}",
            io::Error::last_os_error(),
            String::from_utf8_lossy(&log[..end])
        ));
    }
    // SAFETY: a successful load returns a fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor as i32) })
}

struct Running<'a> {
    program: &'a OwnedFd,
    packet: &'a [u8],
    linear_bytes: Option<u32>,
}

fn run(running: Running<'_>) -> u32 {
    let mut attribute = [0_u8; 160];
    let mut output = vec![0_u8; running.packet.len() + 256];
    let mut context = [0_u8; 24];
    attribute[0..4]
        .copy_from_slice(&(running.program.as_raw_fd() as u32).to_ne_bytes());
    attribute[8..12]
        .copy_from_slice(&(running.packet.len() as u32).to_ne_bytes());
    attribute[12..16].copy_from_slice(&(output.len() as u32).to_ne_bytes());
    attribute[16..24].copy_from_slice(
        &(running.packet.as_ptr().addr() as u64).to_ne_bytes(),
    );
    attribute[24..32]
        .copy_from_slice(&(output.as_mut_ptr().addr() as u64).to_ne_bytes());
    attribute[32..36].copy_from_slice(&1_u32.to_ne_bytes());
    if let Some(linear_bytes) = running.linear_bytes {
        // xdp_md.data_end requests the contiguous part. Remaining input
        // bytes are separate fragments, never part of PacketDataRange.
        context[4..8].copy_from_slice(&linear_bytes.to_ne_bytes());
        attribute[40..44]
            .copy_from_slice(&(context.len() as u32).to_ne_bytes());
        attribute[48..56]
            .copy_from_slice(&(context.as_ptr().addr() as u64).to_ne_bytes());
    }
    // SAFETY: every input/output pointer and length names a live owned buffer.
    let status = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            10,
            attribute.as_mut_ptr(),
            attribute.len(),
        )
    };
    assert_eq!(
        status,
        0,
        "BPF_PROG_TEST_RUN: {}",
        io::Error::last_os_error()
    );
    u32::from_ne_bytes(attribute[4..8].try_into().unwrap())
}

fn privileged(name: &str) -> bool {
    const CHILD: &str = "POLYTIME_EBPF_PRIVATE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let output = Command::new("sudo")
        .args(["-n", "env"])
        .arg(format!("{CHILD}=1"))
        .arg(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed")
    );
    false
}

struct Records<'a> {
    bodies: &'a [Vec<OpCode<'static>>],
}

fn linked(records: Records<'_>) -> Vec<Insn> {
    let mut machine = Machine::default();
    for (record, body) in records.bodies.iter().enumerate() {
        machine.open(record as u32).unwrap();
        for (step, opcode) in body.iter().enumerate() {
            machine.emit_label(Labeled { step: step as u32 }).unwrap();
            machine.emit(opcode).unwrap();
        }
        machine.close().unwrap();
    }
    let mut words = machine.instructions().to_vec();
    for relocation in machine.relocations() {
        let destination = machine
            .opened()
            .iter()
            .find(|record| record.record == relocation.record)
            .unwrap();
        words[relocation.at as usize].immediate = i32::try_from(
            i64::from(destination.first) - i64::from(relocation.at) - 1,
        )
        .unwrap();
    }
    words
}

#[test]
fn all_native_register_aliases_recover_the_complete_snapshot() {
    if !privileged("all_native_register_aliases_recover_the_complete_snapshot")
    {
        return;
    }
    for value in Register::EVERY[..9].iter().copied() {
        for answer in Register::EVERY[..9].iter().copied() {
            for index in [0, u16::MAX] {
                let slot = polyasm_format::spill::Slot { index };
                let expected = Register::EVERY[..9]
                    .iter()
                    .copied()
                    .find(|register| *register != answer)
                    .unwrap();
                let rows = [
                    OpCode::Xconst64(operands::Xconst64 {
                        into: integer(value),
                        immediate: 0x7123_4567_89ab_cdef,
                    }),
                    OpCode::XSpill64(operands::XSpill64 {
                        slot,
                        value: integer(value),
                    }),
                    OpCode::Xconst64(operands::Xconst64 {
                        into: integer(value),
                        immediate: 0,
                    }),
                    OpCode::XRestore64(operands::XRestore64 {
                        answer: integer(answer),
                        slot,
                    }),
                    OpCode::Xconst64(operands::Xconst64 {
                        into: integer(expected),
                        immediate: 0x7123_4567_89ab_cdef,
                    }),
                    OpCode::Xeq64(operands::Xeq64 {
                        into: integer(Register::R0),
                        lhs: integer(answer),
                        rhs: integer(expected),
                    }),
                    OpCode::Ret(operands::Ret {}),
                ];
                let words = emitted(&rows);
                assert_eq!(selected(&rows), words);
                let program = load(Loading {
                    words: &words,
                    program_type: ProgramType::Xdp,
                })
                .unwrap();
                assert_eq!(
                    run(Running {
                        program: &program,
                        packet: &[2; 64],
                        linear_bytes: None
                    }),
                    1,
                    "{value:?}, {answer:?}, {index}"
                );
            }
        }
    }
}

fn packet_rows() -> Vec<OpCode<'static>> {
    use polyasm_format::spill::Slot;
    vec![
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 65535 },
            value: integer(Register::R1),
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R1),
            immediate: 0,
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R1),
            slot: Slot { index: 65535 },
        }),
        OpCode::PacketDataStart(operands::PacketDataStart {
            answer: integer(Register::R2),
            context: integer(Register::R1),
        }),
        OpCode::PacketDataEnd(operands::PacketDataEnd {
            answer: integer(Register::R3),
            context: integer(Register::R1),
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 18 },
            value: integer(Register::R2),
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 19 },
            value: integer(Register::R3),
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R2),
            immediate: 0,
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R3),
            immediate: 0,
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R2),
            slot: Slot { index: 18 },
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R3),
            slot: Slot { index: 19 },
        }),
        OpCode::PacketDataRange(operands::PacketDataRange {
            answer: integer(Register::R0),
            start: integer(Register::R2),
            end: integer(Register::R3),
            length: 16,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 20 },
            value: integer(Register::R0),
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 0,
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot: Slot { index: 20 },
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R2),
            slot: Slot { index: 18 },
        }),
        OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
            lhs: integer(Register::R0),
            rhs: 0,
            target: 19,
        }),
        OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
            value: integer(Register::R0),
            base: integer(Register::R2),
            displacement: 15,
        }),
        OpCode::Ret(operands::Ret {}),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 1,
        }),
        OpCode::Ret(operands::Ret {}),
    ]
}

#[test]
fn context_boundaries_and_boolean_spills_retain_actual_verifier_proof() {
    if !privileged(
        "context_boundaries_and_boolean_spills_retain_actual_verifier_proof",
    ) {
        return;
    }
    let rows = packet_rows();
    let words = emitted(&rows);
    assert_eq!(words, selected(&rows));
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::Xdp,
    })
    .unwrap();
    for length in [14, 15, 16, 64] {
        assert_eq!(
            run(Running {
                program: &program,
                packet: &vec![2; length],
                linear_bytes: None
            }),
            if length < 16 { 1 } else { 2 }
        );
    }
    assert_eq!(
        run(Running {
            program: &program,
            packet: &[2; 64],
            linear_bytes: Some(15)
        }),
        1
    );
    for prefix in [0, 1, 14, 16, 65535] {
        let mut rows = packet_rows()[..16].to_vec();
        rows[11] = OpCode::PacketDataRange(operands::PacketDataRange {
            answer: integer(Register::R0),
            start: integer(Register::R2),
            end: integer(Register::R3),
            length: prefix,
        });
        rows.push(OpCode::Ret(operands::Ret {}));
        let words = emitted(&rows);
        assert_eq!(selected(&rows), words);
        let program = load(Loading {
            words: &words,
            program_type: ProgramType::Xdp,
        })
        .unwrap();
        for contiguous in [0, 1, 13, 14, 15, 16, 64] {
            assert_eq!(
                run(Running {
                    program: &program,
                    packet: &[2; 64],
                    linear_bytes: Some(contiguous)
                }),
                u32::from(prefix <= contiguous)
            );
        }
    }
}

#[test]
fn stored_scalar_or_reloaded_boundary_cannot_acquire_packet_proof() {
    if !privileged(
        "stored_scalar_or_reloaded_boundary_cannot_acquire_packet_proof",
    ) {
        return;
    }
    for scenario in 0..5 {
        let mut rows = packet_rows();
        match scenario {
            0 => {
                rows[12] = OpCode::XSpill64(operands::XSpill64 {
                    slot: polyasm_format::spill::Slot { index: 20 },
                    value: integer(Register::R1),
                })
            }
            1 => {
                rows[14] = OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 1,
                })
            }
            2 => {
                rows[15] = OpCode::PacketDataStart(operands::PacketDataStart {
                    answer: integer(Register::R2),
                    context: integer(Register::R1),
                })
            }
            3 => {
                rows[16] = OpCode::BrIfXneq64I8(operands::BrIfXneq64I8 {
                    lhs: integer(Register::R0),
                    rhs: 0,
                    target: 19,
                })
            }
            4 => {
                rows[11] = OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 1,
                })
            }
            _ => unreachable!(),
        }
        let words = emitted(&rows);
        assert!(
            load(Loading {
                words: &words,
                program_type: ProgramType::Xdp
            })
            .is_err(),
            "scenario {scenario}"
        );
    }
    let words = emitted(&packet_rows());
    for opcode in [0x63, 0x6b, 0x73] {
        let mut damaged = words.clone();
        let spill = damaged
            .iter_mut()
            .find(|word| word.opcode == 0x7b && word.source() == 3)
            .unwrap();
        spill.opcode = opcode;
        assert!(
            load(Loading {
                words: &damaged,
                program_type: ProgramType::Xdp
            })
            .is_err()
        );
    }
    let mut damaged = words;
    damaged
        .iter_mut()
        .find(|word| word.opcode == 0x7b && word.source() == 3)
        .unwrap()
        .offset += 1;
    assert!(
        load(Loading {
            words: &damaged,
            program_type: ProgramType::Xdp
        })
        .is_err()
    );
}

#[test]
fn private_slots_require_definite_initialization_at_joins_and_loops() {
    let slot = polyasm_format::spill::Slot { index: u16::MAX };
    let alternatives = [
        vec![
            OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R0),
                slot,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
        vec![
            OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
                lhs: integer(Register::R0),
                rhs: 0,
                target: 2,
            }),
            OpCode::XSpill64(operands::XSpill64 {
                slot,
                value: integer(Register::R0),
            }),
            OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R0),
                slot,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
        vec![
            OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R0),
                slot,
            }),
            OpCode::XSpill64(operands::XSpill64 {
                slot,
                value: integer(Register::R0),
            }),
            OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
                lhs: integer(Register::R0),
                rhs: 0,
                target: 0,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    ];
    for rows in alternatives {
        let mut machine = Machine::default();
        machine.open(0).unwrap();
        for (step, row) in rows.iter().enumerate() {
            machine.emit_label(Labeled { step: step as u32 }).unwrap();
            machine.emit(row).unwrap();
        }
        assert!(machine.close().is_err());
    }
}

#[test]
fn private_capacity_counts_distinct_identities_and_the_complete_frame_peak() {
    if !privileged(
        "private_capacity_counts_distinct_identities_and_the_complete_frame_peak",
    ) {
        return;
    }
    for (frame_bytes, count, accepted) in [
        (0, 56, true),
        (0, 57, false),
        (440, 1, true),
        (441, 1, false),
        (448, 1, false),
    ] {
        let mut machine = Machine::default();
        machine.open(0).unwrap();
        machine
            .emit(&OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 0x1_0000_0002,
            }))
            .unwrap();
        machine
            .emit(&OpCode::StackAlloc32(operands::StackAlloc32 {
                word: frame_bytes,
            }))
            .unwrap();
        machine
            .emit(&OpCode::StackFree32(operands::StackFree32 {
                word: frame_bytes,
            }))
            .unwrap();
        for identity in 0..count {
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: polyasm_format::spill::Slot {
                        index: u16::MAX - identity,
                    },
                    value: integer(Register::R0),
                }))
                .unwrap();
        }
        // Keep every identity live until all stores have completed. Dead
        // values can share a word, but this complete snapshot cannot.
        for identity in 0..count {
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    slot: polyasm_format::spill::Slot {
                        index: u16::MAX - identity,
                    },
                    answer: integer(Register::R0),
                }))
                .unwrap();
        }
        machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        assert_eq!(
            machine.close().is_ok(),
            accepted,
            "frame={frame_bytes}, count={count}"
        );
        if accepted {
            assert_eq!(
                machine.opened()[0].frame_bytes,
                frame_bytes.next_multiple_of(8) + u32::from(count) * 8
            );
            let program = load(Loading {
                words: machine.instructions(),
                program_type: ProgramType::Xdp,
            })
            .unwrap();
            assert_eq!(
                run(Running {
                    program: &program,
                    packet: &[2; 64],
                    linear_bytes: None
                }),
                2
            );
        }
    }
}

#[test]
fn nested_calls_and_guest_frame_changes_do_not_replace_caller_slots() {
    if !privileged(
        "nested_calls_and_guest_frame_changes_do_not_replace_caller_slots",
    ) {
        return;
    }
    let slot = polyasm_format::spill::Slot { index: u16::MAX };
    let mut bodies = Vec::new();
    for record in 0..3 {
        let mut rows = vec![
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 0x7654_3210_0000_0000 + i64::from(record),
            }),
            OpCode::XSpill64(operands::XSpill64 {
                slot,
                value: integer(Register::R0),
            }),
            OpCode::StackAlloc32(operands::StackAlloc32 { word: 16 }),
            OpCode::XmovFp(operands::XmovFp {
                into: integer(Register::R8),
            }),
            OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value: integer(Register::R0),
                base: integer(Register::R8),
                displacement: 0,
            }),
        ];
        if record < 2 {
            rows.push(OpCode::Call1(operands::Call1 {
                record: record + 1,
                argument0: integer(Register::R0),
            }));
        }
        rows.extend([
            OpCode::StackFree32(operands::StackFree32 { word: 16 }),
            OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R2),
                slot,
            }),
            OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                value: integer(Register::R3),
                base: integer(Register::R8),
                displacement: 0,
            }),
            OpCode::Xeq64(operands::Xeq64 {
                into: integer(Register::R0),
                lhs: integer(Register::R2),
                rhs: integer(Register::R3),
            }),
            OpCode::Ret(operands::Ret {}),
        ]);
        bodies.push(rows);
    }
    let words = linked(Records { bodies: &bodies });
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::Xdp,
    })
    .unwrap();
    assert_eq!(
        run(Running {
            program: &program,
            packet: &[2; 64],
            linear_bytes: None
        }),
        1
    );
}

#[test]
fn native_call_depth_and_combined_private_capacity_are_admitted_before_loading()
{
    if !privileged(
        "native_call_depth_and_combined_private_capacity_are_admitted_before_loading",
    ) {
        return;
    }
    let slot = polyasm_format::spill::Slot { index: 1000 };
    for (records, frame, recursive, accepted) in [
        (8, 0, false, true),
        (9, 0, false, false),
        (3, 152, false, true),
        (4, 152, false, false),
        (1, 0, true, false),
    ] {
        let mut machine = Machine::default();
        let mut admitted = true;
        for record in 0..records {
            machine.open(record).unwrap();
            machine
                .emit(&OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 0x1_0000_0002,
                }))
                .unwrap();
            machine
                .emit(&OpCode::StackAlloc32(operands::StackAlloc32 {
                    word: frame,
                }))
                .unwrap();
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot,
                    value: integer(Register::R0),
                }))
                .unwrap();
            if recursive || record + 1 < records {
                machine
                    .emit(&OpCode::Call(operands::Call {
                        record: if recursive { 0 } else { record + 1 },
                    }))
                    .unwrap();
            }
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    answer: integer(Register::R0),
                    slot,
                }))
                .unwrap();
            machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
            if machine.close().is_err() {
                admitted = false;
                break;
            }
        }
        assert_eq!(
            admitted, accepted,
            "records={records}, frame={frame}, recursive={recursive}"
        );
        // These negative fixtures deliberately inspect refused words, so
        // the independent kernel verifier also checks the same boundary.
        let mut words = machine.instructions().to_vec();
        for relocation in machine.relocations() {
            let destination = machine
                .opened()
                .iter()
                .find(|record| record.record == relocation.record)
                .unwrap();
            words[relocation.at as usize].immediate = i32::try_from(
                i64::from(destination.first) - i64::from(relocation.at) - 1,
            )
            .unwrap();
        }
        let loaded = load(Loading {
            words: &words,
            program_type: ProgramType::Xdp,
        });
        assert_eq!(
            loaded.is_ok(),
            accepted,
            "kernel records={records}, frame={frame}, recursive={recursive}: {loaded:?}"
        );
        if let Ok(program) = loaded {
            assert_eq!(
                run(Running {
                    program: &program,
                    packet: &[2; 64],
                    linear_bytes: None
                }),
                2
            );
        }
    }
}

#[test]
fn guest_accesses_cannot_name_the_private_stack_storage() {
    if !privileged("guest_accesses_cannot_name_the_private_stack_storage") {
        return;
    }
    let slot = polyasm_format::spill::Slot { index: 0 };
    let rows = [
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 42,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot,
            value: integer(Register::R0),
        }),
        OpCode::XmovFp(operands::XmovFp {
            into: integer(Register::R8),
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 7,
        }),
        OpCode::XStore64LeO64(operands::XStore64LeO64 {
            value: integer(Register::R0),
            base: integer(Register::R8),
            displacement: -8,
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let words = emitted(&rows);
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::Xdp,
    })
    .unwrap();
    assert_eq!(
        run(Running {
            program: &program,
            packet: &[2; 64],
            linear_bytes: None
        }),
        42
    );
    let mut rows = rows[..6].to_vec();
    rows.extend([
        OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
            value: integer(Register::R3),
            base: integer(Register::R8),
            displacement: -8,
        }),
        OpCode::Xadd64(operands::Xadd64 {
            into: integer(Register::R0),
            lhs: integer(Register::R0),
            rhs: integer(Register::R3),
        }),
        OpCode::Ret(operands::Ret {}),
    ]);
    let words = emitted(&rows);
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::Xdp,
    })
    .unwrap();
    assert_eq!(
        run(Running {
            program: &program,
            packet: &[2; 64],
            linear_bytes: None
        }),
        49
    );
}

#[test]
fn initialized_diamonds_loops_and_slot_replacement_execute() {
    if !privileged("initialized_diamonds_loops_and_slot_replacement_execute") {
        return;
    }
    let slot = polyasm_format::spill::Slot { index: 42 };
    let rows = [
        OpCode::PacketDataStart(operands::PacketDataStart {
            answer: integer(Register::R2),
            context: integer(Register::R1),
        }),
        OpCode::PacketDataEnd(operands::PacketDataEnd {
            answer: integer(Register::R3),
            context: integer(Register::R1),
        }),
        OpCode::PacketDataRange(operands::PacketDataRange {
            answer: integer(Register::R0),
            start: integer(Register::R2),
            end: integer(Register::R3),
            length: 16,
        }),
        OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
            lhs: integer(Register::R0),
            rhs: 0,
            target: 6,
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 2,
        }),
        OpCode::Jump(operands::Jump { target: 7 }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 1,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot,
            value: integer(Register::R0),
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R4),
            immediate: 4,
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot,
            value: integer(Register::R0),
        }),
        OpCode::Xsub64U8(operands::Xsub64U8 {
            into: integer(Register::R4),
            from: integer(Register::R4),
            immediate: 1,
        }),
        OpCode::BrIfXneq64I8(operands::BrIfXneq64I8 {
            lhs: integer(Register::R4),
            rhs: 0,
            target: 9,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let words = emitted(&rows);
    assert_eq!(selected(&rows), words);
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::Xdp,
    })
    .unwrap();
    for length in [14, 15, 16, 64] {
        assert_eq!(
            run(Running {
                program: &program,
                packet: &vec![2; length],
                linear_bytes: None
            }),
            if length < 16 { 1 } else { 2 }
        );
    }
}

#[test]
fn a_callee_cannot_reach_below_the_callers_guest_object_into_private_slots() {
    let slot = polyasm_format::spill::Slot { index: 0 };
    let caller = vec![
        OpCode::StackAlloc32(operands::StackAlloc32 { word: 8 }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 42,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot,
            value: integer(Register::R0),
        }),
        OpCode::XmovFp(operands::XmovFp {
            into: integer(Register::R8),
        }),
        OpCode::Call1(operands::Call1 {
            record: 1,
            argument0: integer(Register::R8),
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let callee = vec![
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R1),
            immediate: 7,
        }),
        OpCode::XStore64LeO64(operands::XStore64LeO64 {
            value: integer(Register::R1),
            base: integer(Register::R0),
            displacement: -16,
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 0,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    for order in [false, true] {
        let mut machine = Machine::default();
        let mut refused = false;
        let records = if order {
            [(1, &callee), (0, &caller)]
        } else {
            [(0, &caller), (1, &callee)]
        };
        for (record, rows) in records {
            machine.open(record).unwrap();
            for row in rows {
                machine.emit(row).unwrap();
            }
            if machine.close().is_err() {
                refused = true;
                break;
            }
        }
        assert!(refused, "record order {order}");
    }
}

#[test]
fn a_new_record_never_inherits_an_initialized_slot() {
    let slot = polyasm_format::spill::Slot { index: 0 };
    let mut machine = Machine::default();
    machine.open(0).unwrap();
    machine
        .emit(&OpCode::XSpill64(operands::XSpill64 {
            slot,
            value: integer(Register::R0),
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    machine.open(1).unwrap();
    machine
        .emit(&OpCode::XRestore64(operands::XRestore64 {
            slot,
            answer: integer(Register::R0),
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    assert!(machine.close().is_err());
}

#[test]
fn forgetting_a_program_clears_its_private_storage_admission_state() {
    let slot = polyasm_format::spill::Slot { index: 0 };
    let mut machine = Machine::default();
    machine.open(0).unwrap();
    machine
        .emit(&OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 42,
        }))
        .unwrap();
    machine
        .emit(&OpCode::XSpill64(operands::XSpill64 {
            slot,
            value: integer(Register::R0),
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    machine.forget();
    machine.open(0).unwrap();
    machine
        .emit(&OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 42,
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    assert_eq!(machine.opened()[0].frame_bytes, 0);
    assert_eq!(
        machine.instructions(),
        emitted(&[
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 42
            }),
            OpCode::Ret(operands::Ret {}),
        ])
    );
}

#[test]
fn skb_scratch_and_whole_invocation_packet_abort_preserve_private_storage() {
    if !privileged(
        "skb_scratch_and_whole_invocation_packet_abort_preserve_private_storage",
    ) {
        return;
    }
    let slot = polyasm_format::spill::Slot { index: 65535 };
    for displacement in [0, 128] {
        let rows = [
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 42,
            }),
            OpCode::XSpill64(operands::XSpill64 {
                slot,
                value: integer(Register::R0),
            }),
            OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
                answer: integer(Register::R0),
                context: integer(Register::R1),
                displacement,
            }),
            OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R0),
                slot,
            }),
            OpCode::Ret(operands::Ret {}),
        ];
        let words = emitted(&rows);
        assert_eq!(selected(&rows), words);
        let program = load(Loading {
            words: &words,
            program_type: ProgramType::SocketFilter,
        })
        .unwrap();
        assert_eq!(
            run(Running {
                program: &program,
                packet: &[2; 64],
                linear_bytes: None
            }),
            if displacement == 0 { 42 } else { 0 }
        );
    }
}

#[test]
fn private_packet_proof_survives_nested_argument_placement_and_returns() {
    if !privileged(
        "private_packet_proof_survives_nested_argument_placement_and_returns",
    ) {
        return;
    }
    use polyasm_format::spill::Slot;
    let mut caller = packet_rows()[..16].to_vec();
    caller.extend([
        OpCode::Call2(operands::Call2 {
            record: 1,
            argument0: integer(Register::R2),
            argument1: integer(Register::R0),
        }),
        OpCode::Ret(operands::Ret {}),
    ]);
    let callee = vec![
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 18 },
            value: integer(Register::R0),
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: 20 },
            value: integer(Register::R1),
        }),
        OpCode::Call1(operands::Call1 {
            record: 2,
            argument0: integer(Register::R1),
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R2),
            slot: Slot { index: 18 },
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot: Slot { index: 20 },
        }),
        OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
            lhs: integer(Register::R0),
            rhs: 0,
            target: 8,
        }),
        OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
            value: integer(Register::R0),
            base: integer(Register::R2),
            displacement: 15,
        }),
        OpCode::Ret(operands::Ret {}),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 1,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let leaf = vec![
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 0,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let words = linked(Records {
        bodies: &[caller, callee, leaf],
    });
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::Xdp,
    })
    .unwrap();
    for length in [14, 15, 16, 64] {
        assert_eq!(
            run(Running {
                program: &program,
                packet: &vec![2; length],
                linear_bytes: None
            }),
            if length < 16 { 1 } else { 2 }
        );
    }
}

#[test]
fn caller_owned_window_and_private_slots_are_disjoint() {
    if !privileged("caller_owned_window_and_private_slots_are_disjoint") {
        return;
    }
    let caller = vec![
        OpCode::PushFrameSave(operands::PushFrameSave {
            extent: core::num::NonZeroU32::new(16),
            preserved: 0,
        }),
        OpCode::XmovFp(operands::XmovFp {
            into: integer(Register::R8),
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: polyasm_format::spill::Slot { index: 23 },
            value: integer(Register::R8),
        }),
        OpCode::Call2(operands::Call2 {
            argument0: integer(Register::R8),
            argument1: integer(Register::R1),
            record: 1,
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R8),
            slot: polyasm_format::spill::Slot { index: 23 },
        }),
        OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
            value: integer(Register::R2),
            base: integer(Register::R8),
            displacement: 0,
        }),
        OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
            value: integer(Register::R3),
            base: integer(Register::R8),
            displacement: 8,
        }),
        OpCode::PacketDataRange(operands::PacketDataRange {
            answer: integer(Register::R0),
            start: integer(Register::R2),
            end: integer(Register::R3),
            length: 16,
        }),
        OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
            lhs: integer(Register::R0),
            rhs: 0,
            target: 12,
        }),
        OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
            value: integer(Register::R0),
            base: integer(Register::R2),
            displacement: 15,
        }),
        OpCode::PopFrameRestore(operands::PopFrameRestore {
            extent: core::num::NonZeroU32::new(16),
            preserved: 0,
        }),
        OpCode::Ret(operands::Ret {}),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 1,
        }),
        OpCode::PopFrameRestore(operands::PopFrameRestore {
            extent: core::num::NonZeroU32::new(16),
            preserved: 0,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let callee = vec![
        OpCode::XSpill64(operands::XSpill64 {
            slot: polyasm_format::spill::Slot { index: 23 },
            value: integer(Register::R0),
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 0,
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot: polyasm_format::spill::Slot { index: 23 },
        }),
        OpCode::PacketDataStart(operands::PacketDataStart {
            answer: integer(Register::R2),
            context: integer(Register::R1),
        }),
        OpCode::PacketDataEnd(operands::PacketDataEnd {
            answer: integer(Register::R3),
            context: integer(Register::R1),
        }),
        OpCode::XStore64LeO64(operands::XStore64LeO64 {
            value: integer(Register::R2),
            base: integer(Register::R0),
            displacement: 0,
        }),
        OpCode::XStore64LeO64(operands::XStore64LeO64 {
            value: integer(Register::R3),
            base: integer(Register::R0),
            displacement: 8,
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 0,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let words = linked(Records {
        bodies: &[caller, callee],
    });
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::Xdp,
    })
    .unwrap();
    for length in [14, 15, 16, 64] {
        assert_eq!(
            run(Running {
                program: &program,
                packet: &vec![2; length],
                linear_bytes: None
            }),
            if length < 16 { 1 } else { 2 }
        );
    }
}

#[test]
fn conditional_moves_preserve_all_input_aliases_and_condition_widths() {
    if !privileged(
        "conditional_moves_preserve_all_input_aliases_and_condition_widths",
    ) {
        return;
    }
    let values = [0_u64, 1, 1_u64 << 32, 0x7123_4567_89ab_cdef];
    for wide in [false, true] {
        for into in 0..4 {
            for condition in 0..4 {
                for when_true in 0..4 {
                    for when_false in 0..4 {
                        for rotation in 0..4 {
                            let value =
                                |index: usize| values[(index + rotation) % 4];
                            let active = if wide {
                                value(condition) != 0
                            } else {
                                value(condition) as u32 != 0
                            };
                            let expected = value(if active {
                                when_true
                            } else {
                                when_false
                            });
                            let register =
                                |index: usize| integer(Register::EVERY[index]);
                            let mut rows = (0..4)
                                .map(|index| {
                                    OpCode::Xconst64(operands::Xconst64 {
                                        into: register(index),
                                        immediate: value(index) as i64,
                                    })
                                })
                                .collect::<Vec<_>>();
                            rows.push(if wide {
                                OpCode::XSelect64(operands::XSelect64 {
                                    into: register(into),
                                    condition: register(condition),
                                    if_true: register(when_true),
                                    if_false: register(when_false),
                                })
                            } else {
                                OpCode::XSelect32(operands::XSelect32 {
                                    into: register(into),
                                    condition: register(condition),
                                    if_true: register(when_true),
                                    if_false: register(when_false),
                                })
                            });
                            rows.extend([
                                OpCode::Xconst64(operands::Xconst64 {
                                    into: integer(Register::R8),
                                    immediate: expected as i64,
                                }),
                                OpCode::Xeq64(operands::Xeq64 {
                                    into: integer(Register::R0),
                                    lhs: register(into),
                                    rhs: integer(Register::R8),
                                }),
                                OpCode::Ret(operands::Ret {}),
                            ]);
                            let words = emitted(&rows);
                            assert_eq!(selected(&rows), words);
                            let program = load(Loading {
                                words: &words,
                                program_type: ProgramType::Xdp,
                            })
                            .unwrap();
                            assert_eq!(
                                run(Running {
                                    program: &program,
                                    packet: &[2; 64],
                                    linear_bytes: None,
                                }),
                                1,
                                "wide={wide}, into={into}, condition={condition}, true={when_true}, false={when_false}, rotation={rotation}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn dead_private_values_share_a_word_below_the_guest_frame() {
    if !privileged("dead_private_values_share_a_word_below_the_guest_frame") {
        return;
    }
    let mut rows = vec![
        OpCode::StackAlloc32(operands::StackAlloc32 { word: 440 }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 0,
        }),
    ];
    for index in 0..8 {
        let slot = polyasm_format::spill::Slot { index };
        rows.extend([
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R1),
                immediate: 0x1_0000_0000 + i64::from(index) + 1,
            }),
            OpCode::XSpill64(operands::XSpill64 {
                value: integer(Register::R1),
                slot,
            }),
            OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R2),
                slot,
            }),
            OpCode::Xadd64(operands::Xadd64 {
                into: integer(Register::R0),
                lhs: integer(Register::R0),
                rhs: integer(Register::R2),
            }),
        ]);
    }
    rows.push(OpCode::Ret(operands::Ret {}));
    let words = emitted(&rows);
    assert_eq!(selected(&rows), words);
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::Xdp,
    })
    .unwrap();
    assert_eq!(
        run(Running {
            program: &program,
            packet: &[2; 64],
            linear_bytes: None,
        }),
        36
    );

    let mut machine = Machine::default();
    machine.open(0).unwrap();
    machine.emit(&rows[0]).unwrap();
    machine.emit(&rows[2]).unwrap();
    for index in 0..8 {
        machine
            .emit(&OpCode::XSpill64(operands::XSpill64 {
                value: integer(Register::R1),
                slot: polyasm_format::spill::Slot { index },
            }))
            .unwrap();
    }
    for index in 0..8 {
        machine
            .emit(&OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R2),
                slot: polyasm_format::spill::Slot { index },
            }))
            .unwrap();
    }
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    assert!(
        machine.close().is_err(),
        "eight overlapping values require eight words"
    );
}

#[test]
fn relocated_data_addresses_keep_their_private_snapshot() {
    if !privileged("relocated_data_addresses_keep_their_private_snapshot") {
        return;
    }
    let mut attribute = [0_u8; 160];
    attribute[..4].copy_from_slice(&2_u32.to_ne_bytes());
    attribute[4..8].copy_from_slice(&4_u32.to_ne_bytes());
    attribute[8..12].copy_from_slice(&8_u32.to_ne_bytes());
    attribute[12..16].copy_from_slice(&1_u32.to_ne_bytes());
    // SAFETY: the fixed attribute buffer describes one owned array value.
    let descriptor = unsafe {
        libc::syscall(libc::SYS_bpf, 0, attribute.as_ptr(), attribute.len())
    };
    assert!(descriptor >= 0, "{}", io::Error::last_os_error());
    // SAFETY: MAP_CREATE returned this new descriptor to the test.
    let map = unsafe { OwnedFd::from_raw_fd(descriptor as i32) };
    for symbolic in [false, true] {
        let mut machine = Machine::default();
        machine.open(0).unwrap();
        let address = if symbolic {
            OpCode::DataAddress(operands::DataAddress {
                into: integer(Register::R0),
                target_index: 0,
                target_offset: 0,
            })
        } else {
            OpCode::Xpcadd(operands::Xpcadd {
                into: integer(Register::R0),
                address: 0,
            })
        };
        let slot = polyasm_format::spill::Slot { index: u16::MAX };
        for opcode in [
            address,
            OpCode::XSpill64(operands::XSpill64 {
                value: integer(Register::R0),
                slot,
            }),
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 0,
            }),
            OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R0),
                slot,
            }),
            OpCode::XLoad32LeO64(operands::XLoad32LeO64 {
                value: integer(Register::R0),
                base: integer(Register::R0),
                displacement: 0,
            }),
            OpCode::Ret(operands::Ret {}),
        ] {
            machine.emit(&opcode).unwrap();
        }
        machine.close().unwrap();
        if symbolic {
            machine
                .bind_data(polytime_machine_ebpf::DataBinding {
                    target_index: 0,
                    base_offset: 0,
                })
                .unwrap();
        }
        let mut words = machine.instructions().to_vec();
        let site = machine.data_relocations()[0].at as usize;
        words[site].registers |= 2 << 4;
        words[site].immediate = map.as_raw_fd();
        let program = load(Loading {
            words: &words,
            program_type: ProgramType::Xdp,
        })
        .unwrap();
        for value in [42_u64, 100] {
            let key = 0_u32;
            let mut update = [0_u8; 160];
            update[..4]
                .copy_from_slice(&(map.as_raw_fd() as u32).to_ne_bytes());
            update[8..16].copy_from_slice(
                &(std::ptr::from_ref(&key).addr() as u64).to_ne_bytes(),
            );
            update[16..24].copy_from_slice(
                &(std::ptr::from_ref(&value).addr() as u64).to_ne_bytes(),
            );
            // SAFETY: key and value live through this synchronous update.
            let status = unsafe {
                libc::syscall(libc::SYS_bpf, 2, update.as_ptr(), update.len())
            };
            assert_eq!(status, 0, "{}", io::Error::last_os_error());
            assert_eq!(
                run(Running {
                    program: &program,
                    packet: &[0; 64],
                    linear_bytes: None
                }),
                value as u32
            );
        }
    }
}
