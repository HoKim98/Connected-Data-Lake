//! Packet range proofs retained by actual emitted Linux XDP programs.
#![cfg(target_os = "linux")]

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Finishing, Labeled, Selecting};
use polytime_machine_ebpf::{BpfMachine, BpfMachineOptions, Environment, Insn};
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
    const CHILD: &str = "POLYTIME_EBPF_PACKET_CHILD";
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

#[derive(Copy, Clone, Debug)]
enum Passage {
    Direct,
    Moved,
    Spilled,
    WindowSpilled,
    Nullable,
    Called,
}

struct Proof {
    answer: Register,
    passage: Passage,
}

fn proven(proof: Proof) -> Vec<Insn> {
    // The copy survives an answer that aliases either boundary. Spills use
    // native 64-bit stack slots, preserving the kernel's pointer type.
    let mut body = vec![
        OpCode::PacketDataStart(operands::PacketDataStart {
            answer: integer(Register::R2),
            context: integer(Register::R1),
        }),
        OpCode::PacketDataEnd(operands::PacketDataEnd {
            answer: integer(Register::R3),
            context: integer(Register::R1),
        }),
        OpCode::Xmov(operands::Xmov {
            into: integer(Register::R6),
            from: integer(Register::R2),
        }),
    ];
    if matches!(proof.passage, Passage::WindowSpilled) {
        body.extend([
            OpCode::XmovFp(operands::XmovFp {
                into: integer(Register::R8),
            }),
            OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value: integer(Register::R2),
                base: integer(Register::R8),
                displacement: -16,
            }),
            OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value: integer(Register::R3),
                base: integer(Register::R8),
                displacement: -24,
            }),
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R2),
                immediate: 0,
            }),
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R3),
                immediate: 0,
            }),
            OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                value: integer(Register::R2),
                base: integer(Register::R8),
                displacement: -16,
            }),
            OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                value: integer(Register::R3),
                base: integer(Register::R8),
                displacement: -24,
            }),
        ]);
    }
    body.push(OpCode::PacketDataRange(operands::PacketDataRange {
        answer: integer(proof.answer),
        start: integer(Register::R2),
        end: integer(Register::R3),
        length: 16,
    }));
    let mut predicate = proof.answer;
    match proof.passage {
        Passage::Moved => {
            body.push(OpCode::Xmov(operands::Xmov {
                into: integer(Register::R5),
                from: integer(predicate),
            }));
            predicate = Register::R5;
        }
        Passage::Spilled | Passage::WindowSpilled => {
            body.extend([
                OpCode::XmovFp(operands::XmovFp {
                    into: integer(Register::R8),
                }),
                OpCode::XStore64LeO64(operands::XStore64LeO64 {
                    value: integer(predicate),
                    base: integer(Register::R8),
                    displacement: -8,
                }),
                OpCode::XStore64LeO64(operands::XStore64LeO64 {
                    value: integer(Register::R6),
                    base: integer(Register::R8),
                    displacement: -16,
                }),
                OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                    value: integer(Register::R5),
                    base: integer(Register::R8),
                    displacement: -8,
                }),
                OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                    value: integer(Register::R6),
                    base: integer(Register::R8),
                    displacement: -16,
                }),
            ]);
            predicate = Register::R5;
        }
        Passage::Nullable => {
            body.extend([
                OpCode::BrIfXneq64I8(operands::BrIfXneq64I8 {
                    lhs: integer(predicate),
                    rhs: 0,
                    target: body.len() as u32 + 2,
                }),
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R6),
                    immediate: 0,
                }),
            ]);
            predicate = Register::R6;
        }
        Passage::Direct | Passage::Called => {}
    }
    let mut callee = Vec::new();
    let (destination, pointer, condition) =
        if matches!(proof.passage, Passage::Called) {
            body.extend([
                OpCode::Xmov(operands::Xmov {
                    into: integer(Register::R1),
                    from: integer(Register::R6),
                }),
                OpCode::Xmov(operands::Xmov {
                    into: integer(Register::R2),
                    from: integer(predicate),
                }),
                OpCode::Call(operands::Call { record: 1 }),
                OpCode::Ret(operands::Ret {}),
            ]);
            (&mut callee, Register::R1, Register::R2)
        } else {
            (&mut body, Register::R6, predicate)
        };
    let branch = destination.len();
    destination.extend([
        OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
            lhs: integer(condition),
            rhs: 0,
            target: branch as u32 + 3,
        }),
        OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
            value: integer(Register::R0),
            base: integer(pointer),
            displacement: 15,
        }),
        OpCode::Ret(operands::Ret {}),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 1,
        }),
        OpCode::Ret(operands::Ret {}),
    ]);
    if callee.is_empty() {
        let words = emitted(&body);
        assert_eq!(selected(&body), words);
        words
    } else {
        linked(Records {
            bodies: &[body, callee],
        })
    }
}

#[test]
fn original_packet_proof_survives_aliases_moves_spills_and_calls() {
    if !privileged(
        "original_packet_proof_survives_aliases_moves_spills_and_calls",
    ) {
        return;
    }
    for passage in [
        Passage::Direct,
        Passage::Moved,
        Passage::Spilled,
        Passage::WindowSpilled,
        Passage::Nullable,
        Passage::Called,
    ] {
        for answer in [
            Register::R0,
            Register::R2,
            Register::R3,
            Register::R4,
            Register::R7,
        ] {
            let words = proven(Proof { answer, passage });
            let program = load(Loading {
                words: &words,
                program_type: ProgramType::Xdp,
            })
            .unwrap_or_else(|log| panic!("{passage:?}, {answer:?}: {log}"));
            for length in [14, 15, 16, 64] {
                let packet = vec![2; length];
                assert_eq!(
                    run(Running {
                        program: &program,
                        packet: &packet,
                        linear_bytes: None
                    }),
                    if length < 16 { 1 } else { 2 },
                    "{passage:?}, {answer:?}, {length}"
                );
            }
        }
    }
}

#[test]
fn unsigned_prefix_limits_are_refused_before_instruction_mutation() {
    assert_eq!(
        Machine::default()
            .capabilities()
            .held_registers
            .unwrap()
            .get(),
        9
    );
    for length in [65536, i32::MAX as u32, 1_u32 << 31, u32::MAX] {
        let mut machine = Machine::default();
        machine.open(0).unwrap();
        let opcode = OpCode::PacketDataRange(operands::PacketDataRange {
            answer: integer(Register::R0),
            start: integer(Register::R2),
            end: integer(Register::R3),
            length,
        });
        assert!(machine.emit(&opcode).is_err(), "{length}");
        assert!(machine.instructions().is_empty());
        let mut selection = [Default::default()];
        machine
            .select(Selecting {
                into: &mut selection,
                opcode: &opcode,
            })
            .unwrap();
        let mut bytes = [0; 256];
        assert!(
            machine
                .finish(Finishing {
                    emits: &selection,
                    into: &mut bytes
                })
                .is_err()
        );
        assert!(bytes.iter().all(|byte| *byte == 0));
    }
    let mut machine = BpfMachine::<10, 32>::default();
    assert!(machine.open(0).is_err());
    assert!(
        machine
            .emit(&OpCode::PacketDataRange(operands::PacketDataRange {
                answer: integer(Register::R0),
                start: integer(Register::R2),
                end: integer(Register::R3),
                length: 16,
            }))
            .is_err()
    );
}

#[test]
fn empty_and_fragmented_windows_write_canonical_whole_register_answers() {
    if !privileged(
        "empty_and_fragmented_windows_write_canonical_whole_register_answers",
    ) {
        return;
    }
    for length in [0, 1, 14, 16, 65535] {
        let rows = [
            OpCode::PacketDataStart(operands::PacketDataStart {
                answer: integer(Register::R2),
                context: integer(Register::R1),
            }),
            OpCode::PacketDataEnd(operands::PacketDataEnd {
                answer: integer(Register::R3),
                context: integer(Register::R1),
            }),
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R4),
                immediate: -1,
            }),
            OpCode::PacketDataRange(operands::PacketDataRange {
                answer: integer(Register::R4),
                start: integer(Register::R2),
                end: integer(Register::R3),
                length,
            }),
            OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
                lhs: integer(Register::R4),
                rhs: 0,
                target: 9,
            }),
            OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
                lhs: integer(Register::R4),
                rhs: 1,
                target: 11,
            }),
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 3,
            }),
            OpCode::Ret(operands::Ret {}),
            OpCode::Nop(operands::Nop {}),
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 0,
            }),
            OpCode::Ret(operands::Ret {}),
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 1,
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
        for linear_bytes in [0, 1, 13, 14, 15, 16, 64] {
            assert_eq!(
                run(Running {
                    program: &program,
                    packet: &[2; 64],
                    linear_bytes: Some(linear_bytes)
                }),
                u32::from(length <= linear_bytes),
                "prefix={length}, linear={linear_bytes}"
            );
        }
    }
}

#[derive(Copy, Clone, Debug)]
enum InvalidProof {
    ReloadedPointer,
    FalseBranch,
    ReplacedPredicate,
    NullStart,
    ScalarStart,
    ScalarEnd,
    WrongEndType,
    WrongContext,
    NullContext,
}

#[test]
fn forged_missing_and_non_dominating_packet_proofs_are_rejected() {
    if !privileged(
        "forged_missing_and_non_dominating_packet_proofs_are_rejected",
    ) {
        return;
    }
    for invalid in [
        InvalidProof::ReloadedPointer,
        InvalidProof::FalseBranch,
        InvalidProof::ReplacedPredicate,
        InvalidProof::NullStart,
        InvalidProof::ScalarStart,
        InvalidProof::ScalarEnd,
        InvalidProof::WrongEndType,
        InvalidProof::WrongContext,
        InvalidProof::NullContext,
    ] {
        let mut body = vec![
            OpCode::PacketDataStart(operands::PacketDataStart {
                answer: integer(Register::R2),
                context: integer(Register::R1),
            }),
            OpCode::PacketDataEnd(operands::PacketDataEnd {
                answer: integer(Register::R3),
                context: integer(Register::R1),
            }),
        ];
        match invalid {
            InvalidProof::NullStart => {
                body[0] = OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R2),
                    immediate: 0,
                })
            }
            InvalidProof::ScalarStart => {
                body[0] = OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R2),
                    immediate: 0x1_0000_0000,
                })
            }
            InvalidProof::ScalarEnd => {
                body[1] = OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R3),
                    immediate: -1,
                })
            }
            InvalidProof::WrongEndType => {
                body[1] = OpCode::PacketDataStart(operands::PacketDataStart {
                    answer: integer(Register::R3),
                    context: integer(Register::R1),
                })
            }
            InvalidProof::WrongContext => {
                body[1] = OpCode::PacketDataEnd(operands::PacketDataEnd {
                    answer: integer(Register::R3),
                    context: integer(Register::R2),
                })
            }
            InvalidProof::NullContext => body.insert(
                0,
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R1),
                    immediate: 0,
                }),
            ),
            InvalidProof::ReloadedPointer
            | InvalidProof::FalseBranch
            | InvalidProof::ReplacedPredicate => {}
        }
        body.push(OpCode::PacketDataRange(operands::PacketDataRange {
            answer: integer(Register::R4),
            start: integer(Register::R2),
            end: integer(Register::R3),
            length: 16,
        }));
        match invalid {
            InvalidProof::ReloadedPointer => {
                body.push(OpCode::PacketDataStart(operands::PacketDataStart {
                    answer: integer(Register::R2),
                    context: integer(Register::R1),
                }))
            }
            InvalidProof::ReplacedPredicate => {
                body.push(OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R4),
                    immediate: 1,
                }))
            }
            _ => {}
        }
        let target = body.len() as u32 + 3;
        body.push(if matches!(invalid, InvalidProof::FalseBranch) {
            OpCode::BrIfXneq64I8(operands::BrIfXneq64I8 {
                lhs: integer(Register::R4),
                rhs: 0,
                target,
            })
        } else {
            OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
                lhs: integer(Register::R4),
                rhs: 0,
                target,
            })
        });
        body.extend([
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
        ]);
        let words = emitted(&body);
        assert_eq!(selected(&body), words);
        assert!(
            load(Loading {
                words: &words,
                program_type: ProgramType::Xdp
            })
            .is_err(),
            "{invalid:?}"
        );
    }
}

#[test]
fn callee_returns_original_window_through_the_callers_typed_stack() {
    if !privileged(
        "callee_returns_original_window_through_the_callers_typed_stack",
    ) {
        return;
    }
    let caller = vec![
        OpCode::Xmov(operands::Xmov {
            into: integer(Register::R2),
            from: integer(Register::R1),
        }),
        OpCode::XmovFp(operands::XmovFp {
            into: integer(Register::R8),
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R5),
            immediate: -16,
        }),
        OpCode::Xadd64(operands::Xadd64 {
            into: integer(Register::R1),
            lhs: integer(Register::R8),
            rhs: integer(Register::R5),
        }),
        OpCode::Call(operands::Call { record: 1 }),
        OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
            value: integer(Register::R2),
            base: integer(Register::R8),
            displacement: -16,
        }),
        OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
            value: integer(Register::R3),
            base: integer(Register::R8),
            displacement: -8,
        }),
        OpCode::PacketDataRange(operands::PacketDataRange {
            answer: integer(Register::R4),
            start: integer(Register::R2),
            end: integer(Register::R3),
            length: 16,
        }),
        OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
            lhs: integer(Register::R4),
            rhs: 0,
            target: 11,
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
    let callee = vec![
        OpCode::PacketDataStart(operands::PacketDataStart {
            answer: integer(Register::R3),
            context: integer(Register::R2),
        }),
        OpCode::PacketDataEnd(operands::PacketDataEnd {
            answer: integer(Register::R4),
            context: integer(Register::R2),
        }),
        OpCode::XStore64LeO64(operands::XStore64LeO64 {
            value: integer(Register::R3),
            base: integer(Register::R1),
            displacement: 0,
        }),
        OpCode::XStore64LeO64(operands::XStore64LeO64 {
            value: integer(Register::R4),
            base: integer(Register::R1),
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

struct Arguments<'a> {
    sources: &'a [Register],
    record: u32,
}

fn called(arguments: Arguments<'_>) -> OpCode<'static> {
    let Arguments { sources, record } = arguments;
    match sources {
        [argument0] => OpCode::Call1(operands::Call1 {
            argument0: integer(*argument0),
            record,
        }),
        [argument0, argument1] => OpCode::Call2(operands::Call2 {
            argument0: integer(*argument0),
            argument1: integer(*argument1),
            record,
        }),
        [argument0, argument1, argument2] => OpCode::Call3(operands::Call3 {
            argument0: integer(*argument0),
            argument1: integer(*argument1),
            argument2: integer(*argument2),
            record,
        }),
        [argument0, argument1, argument2, argument3] => {
            OpCode::Call4(operands::Call4 {
                argument0: integer(*argument0),
                argument1: integer(*argument1),
                argument2: integer(*argument2),
                argument3: integer(*argument3),
                record,
            })
        }
        _ => panic!("a placed local call has one through four arguments"),
    }
}

#[test]
fn every_call_argument_alias_preserves_order_and_callee_saved_registers() {
    if !privileged(
        "every_call_argument_alias_preserves_order_and_callee_saved_registers",
    ) {
        return;
    }
    for arity in 1..=4 {
        for combination in 0..9_usize.pow(arity) {
            let mut remainder = combination;
            let sources: Vec<_> = (0..arity)
                .map(|_| {
                    let register = Register::EVERY[remainder % 9];
                    remainder /= 9;
                    register
                })
                .collect();
            let expected = sources.iter().fold(0_u32, |sum, register| {
                sum * 10 + u32::from(register.number()) + 17
            });
            let mut caller: Vec<_> = Register::EVERY[..9]
                .iter()
                .map(|register| {
                    OpCode::Xconst64(operands::Xconst64 {
                        into: integer(*register),
                        immediate: i64::from(register.number()) + 17,
                    })
                })
                .collect();
            caller.push(called(Arguments {
                sources: &sources,
                record: 1,
            }));
            for register in [Register::R6, Register::R7, Register::R8] {
                caller.push(OpCode::BrIfXneq64I8(operands::BrIfXneq64I8 {
                    lhs: integer(register),
                    rhs: register.number() + 17,
                    target: 14,
                }));
            }
            caller.extend([
                OpCode::Ret(operands::Ret {}),
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 0,
                }),
                OpCode::Ret(operands::Ret {}),
            ]);
            let mut callee = vec![
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R6),
                    immediate: -1,
                }),
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R7),
                    immediate: -1,
                }),
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R8),
                    immediate: 10,
                }),
            ];
            for argument in 1..arity {
                callee.extend([
                    OpCode::XMul64(operands::XMul64 {
                        into: integer(Register::R0),
                        lhs: integer(Register::R0),
                        rhs: integer(Register::R8),
                    }),
                    OpCode::Xadd64(operands::Xadd64 {
                        into: integer(Register::R0),
                        lhs: integer(Register::R0),
                        rhs: integer(Register::EVERY[argument as usize]),
                    }),
                ]);
            }
            callee.push(OpCode::Ret(operands::Ret {}));
            let words = linked(Records {
                bodies: &[caller, callee],
            });
            let program = load(Loading {
                words: &words,
                program_type: ProgramType::Xdp,
            })
            .unwrap_or_else(|log| panic!("{sources:?}: {log}"));
            assert_eq!(
                run(Running {
                    program: &program,
                    packet: &[0; 64],
                    linear_bytes: None
                }),
                expected,
                "{sources:?}"
            );
        }
    }
}

#[test]
fn nested_placed_calls_retain_the_original_packet_range_proof() {
    if !privileged("nested_placed_calls_retain_the_original_packet_range_proof")
    {
        return;
    }
    let caller = vec![
        called(Arguments {
            sources: &[Register::R1],
            record: 1,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let window = vec![
        OpCode::PacketDataStart(operands::PacketDataStart {
            answer: integer(Register::R1),
            context: integer(Register::R0),
        }),
        OpCode::PacketDataEnd(operands::PacketDataEnd {
            answer: integer(Register::R0),
            context: integer(Register::R0),
        }),
        called(Arguments {
            sources: &[Register::R1, Register::R0],
            record: 2,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let checked = vec![
        OpCode::PacketDataRange(operands::PacketDataRange {
            answer: integer(Register::R2),
            start: integer(Register::R0),
            end: integer(Register::R1),
            length: 16,
        }),
        called(Arguments {
            sources: &[Register::R0, Register::R1, Register::R2],
            record: 3,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let forwarded = vec![
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R3),
            immediate: 41,
        }),
        called(Arguments {
            sources: &[Register::R0, Register::R1, Register::R2, Register::R3],
            record: 4,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let read = vec![
        OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
            lhs: integer(Register::R2),
            rhs: 0,
            target: 3,
        }),
        OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
            value: integer(Register::R0),
            base: integer(Register::R0),
            displacement: 15,
        }),
        OpCode::Ret(operands::Ret {}),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 1,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let words = linked(Records {
        bodies: &[caller, window, checked, forwarded, read],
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
fn placed_call_returns_a_window_in_the_callers_allocated_frame() {
    if !privileged(
        "placed_call_returns_a_window_in_the_callers_allocated_frame",
    ) {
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
        called(Arguments {
            sources: &[Register::R8, Register::R1],
            record: 1,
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
            target: 10,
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
fn invalid_call_placements_are_refused_before_instruction_mutation() {
    for opcode in [
        called(Arguments {
            sources: &[Register::R9],
            record: 1,
        }),
        called(Arguments {
            sources: &[Register::R0, Register::R9],
            record: 1,
        }),
        called(Arguments {
            sources: &[Register::R0, Register::R1, Register::R9],
            record: 1,
        }),
        called(Arguments {
            sources: &[Register::R0, Register::R1, Register::R2, Register::R9],
            record: 1,
        }),
    ] {
        let mut machine = Machine::default();
        machine.open(0).unwrap();
        assert!(machine.emit(&opcode).is_err());
        assert!(machine.instructions().is_empty());
        assert!(machine.relocations().is_empty());
    }
    for arity in 1..=4 {
        let opcode = called(Arguments {
            sources: &Register::EVERY[..arity],
            record: 1,
        });
        let mut machine = Machine::default();
        machine.open(0).unwrap();
        machine
            .emit(&OpCode::StackAlloc32(operands::StackAlloc32 { word: 448 }))
            .unwrap();
        assert!(machine.emit(&opcode).is_err());
        assert!(machine.instructions().is_empty());
        assert!(machine.relocations().is_empty());
    }
    let mut machine = BpfMachine::<9, 3>::default();
    machine.open(0).unwrap();
    assert!(
        machine
            .emit(&called(Arguments {
                sources: &[Register::R1],
                record: 1
            }))
            .is_err()
    );
    assert!(machine.instructions().is_empty());
    assert!(machine.relocations().is_empty());
}

#[test]
fn private_native_return_register_preserves_atomic_named_operands() {
    if !privileged(
        "private_native_return_register_preserves_atomic_named_operands",
    ) {
        return;
    }
    for width in [32, 64] {
        for into in Register::EVERY[..8].iter().copied() {
            for operand in Register::EVERY[..8].iter().copied() {
                for expected in [17, 18] {
                    let rows = [
                        OpCode::PushFrameSave(operands::PushFrameSave {
                            extent: core::num::NonZeroU32::new(16),
                            preserved: 0,
                        }),
                        OpCode::XmovFp(operands::XmovFp {
                            into: integer(Register::R8),
                        }),
                        OpCode::Xconst64(operands::Xconst64 {
                            into: integer(Register::R7),
                            immediate: 17,
                        }),
                        OpCode::XStore64LeO64(operands::XStore64LeO64 {
                            value: integer(Register::R7),
                            base: integer(Register::R8),
                            displacement: 0,
                        }),
                        OpCode::Xconst64(operands::Xconst64 {
                            into: integer(into),
                            immediate: expected,
                        }),
                        OpCode::Xconst64(operands::Xconst64 {
                            into: integer(operand),
                            immediate: 23,
                        }),
                        if width == 32 {
                            OpCode::AtomicCompareAndSwapI32Little(
                                operands::AtomicCompareAndSwapI32Little {
                                    into: integer(into),
                                    base: integer(Register::R8),
                                    operand: integer(operand),
                                    displacement: 0,
                                },
                            )
                        } else {
                            OpCode::AtomicCompareAndSwapI64Little(
                                operands::AtomicCompareAndSwapI64Little {
                                    into: integer(into),
                                    base: integer(Register::R8),
                                    operand: integer(operand),
                                    displacement: 0,
                                },
                            )
                        },
                        OpCode::BrIfXneq64I8(operands::BrIfXneq64I8 {
                            lhs: integer(into),
                            rhs: 17,
                            target: 10,
                        }),
                        OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                            value: integer(Register::R0),
                            base: integer(Register::R8),
                            displacement: 0,
                        }),
                        OpCode::Ret(operands::Ret {}),
                        OpCode::Xconst64(operands::Xconst64 {
                            into: integer(Register::R0),
                            immediate: 0,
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
                            packet: &[0; 64],
                            linear_bytes: None
                        }),
                        if expected == 17 && into != operand {
                            23
                        } else {
                            17
                        },
                        "{width}, {into:?}, {operand:?}, {expected}"
                    );
                }
            }
        }
    }
}

#[test]
fn native_kernel_helper_returns_through_the_polyasm_answer_register() {
    if !privileged(
        "native_kernel_helper_returns_through_the_polyasm_answer_register",
    ) {
        return;
    }
    let rows = [
        OpCode::CallIndirectHost(operands::CallIndirectHost { syscall: 5 }),
        OpCode::BrIfXugt64U8(operands::BrIfXugt64U8 {
            lhs: integer(Register::R0),
            rhs: 0,
            target: 4,
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 1,
        }),
        OpCode::Ret(operands::Ret {}),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 2,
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
            packet: &[0; 64],
            linear_bytes: None
        }),
        2
    );
}
