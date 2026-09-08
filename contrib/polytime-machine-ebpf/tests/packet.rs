//! Packet instructions checked against the running Linux verifier and test
//! runner.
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
    Classifier = 3,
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
    let mut context = [0_u8; 192];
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
        // __sk_buff.data_end requests the linear prefix in BPF_PROG_TEST_RUN.
        context[80..84].copy_from_slice(&linear_bytes.to_ne_bytes());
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

struct Case {
    row: OpCode<'static>,
    width: usize,
    origin: Origin,
}
#[derive(Copy, Clone)]
enum Origin {
    Data,
    Mac,
    Network,
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            row: OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
                answer: integer(Register::R0),
                context: integer(Register::R1),
                displacement: 2,
            }),
            width: 1,
            origin: Origin::Data,
        },
        Case {
            row: OpCode::PacketDataLoad8Ind(operands::PacketDataLoad8Ind {
                answer: integer(Register::R0),
                context: integer(Register::R1),
                offset: integer(Register::R2),
            }),
            width: 1,
            origin: Origin::Data,
        },
        Case {
            row: OpCode::PacketDataLoad16BeAbs(
                operands::PacketDataLoad16BeAbs {
                    answer: integer(Register::R0),
                    context: integer(Register::R1),
                    displacement: 2,
                },
            ),
            width: 2,
            origin: Origin::Data,
        },
        Case {
            row: OpCode::PacketDataLoad16BeInd(
                operands::PacketDataLoad16BeInd {
                    answer: integer(Register::R0),
                    context: integer(Register::R1),
                    offset: integer(Register::R2),
                },
            ),
            width: 2,
            origin: Origin::Data,
        },
        Case {
            row: OpCode::PacketDataLoad32BeAbs(
                operands::PacketDataLoad32BeAbs {
                    answer: integer(Register::R0),
                    context: integer(Register::R1),
                    displacement: 2,
                },
            ),
            width: 4,
            origin: Origin::Data,
        },
        Case {
            row: OpCode::PacketDataLoad32BeInd(
                operands::PacketDataLoad32BeInd {
                    answer: integer(Register::R0),
                    context: integer(Register::R1),
                    offset: integer(Register::R2),
                },
            ),
            width: 4,
            origin: Origin::Data,
        },
        Case {
            row: OpCode::PacketMacLoad8Abs(operands::PacketMacLoad8Abs {
                answer: integer(Register::R0),
                context: integer(Register::R1),
                displacement: 2,
            }),
            width: 1,
            origin: Origin::Mac,
        },
        Case {
            row: OpCode::PacketMacLoad8Ind(operands::PacketMacLoad8Ind {
                answer: integer(Register::R0),
                context: integer(Register::R1),
                offset: integer(Register::R2),
            }),
            width: 1,
            origin: Origin::Mac,
        },
        Case {
            row: OpCode::PacketMacLoad16BeAbs(operands::PacketMacLoad16BeAbs {
                answer: integer(Register::R0),
                context: integer(Register::R1),
                displacement: 2,
            }),
            width: 2,
            origin: Origin::Mac,
        },
        Case {
            row: OpCode::PacketMacLoad16BeInd(operands::PacketMacLoad16BeInd {
                answer: integer(Register::R0),
                context: integer(Register::R1),
                offset: integer(Register::R2),
            }),
            width: 2,
            origin: Origin::Mac,
        },
        Case {
            row: OpCode::PacketMacLoad32BeAbs(operands::PacketMacLoad32BeAbs {
                answer: integer(Register::R0),
                context: integer(Register::R1),
                displacement: 2,
            }),
            width: 4,
            origin: Origin::Mac,
        },
        Case {
            row: OpCode::PacketMacLoad32BeInd(operands::PacketMacLoad32BeInd {
                answer: integer(Register::R0),
                context: integer(Register::R1),
                offset: integer(Register::R2),
            }),
            width: 4,
            origin: Origin::Mac,
        },
        Case {
            row: OpCode::PacketNetworkLoad8Abs(
                operands::PacketNetworkLoad8Abs {
                    answer: integer(Register::R0),
                    context: integer(Register::R1),
                    displacement: 2,
                },
            ),
            width: 1,
            origin: Origin::Network,
        },
        Case {
            row: OpCode::PacketNetworkLoad8Ind(
                operands::PacketNetworkLoad8Ind {
                    answer: integer(Register::R0),
                    context: integer(Register::R1),
                    offset: integer(Register::R2),
                },
            ),
            width: 1,
            origin: Origin::Network,
        },
        Case {
            row: OpCode::PacketNetworkLoad16BeAbs(
                operands::PacketNetworkLoad16BeAbs {
                    answer: integer(Register::R0),
                    context: integer(Register::R1),
                    displacement: 2,
                },
            ),
            width: 2,
            origin: Origin::Network,
        },
        Case {
            row: OpCode::PacketNetworkLoad16BeInd(
                operands::PacketNetworkLoad16BeInd {
                    answer: integer(Register::R0),
                    context: integer(Register::R1),
                    offset: integer(Register::R2),
                },
            ),
            width: 2,
            origin: Origin::Network,
        },
        Case {
            row: OpCode::PacketNetworkLoad32BeAbs(
                operands::PacketNetworkLoad32BeAbs {
                    answer: integer(Register::R0),
                    context: integer(Register::R1),
                    displacement: 2,
                },
            ),
            width: 4,
            origin: Origin::Network,
        },
        Case {
            row: OpCode::PacketNetworkLoad32BeInd(
                operands::PacketNetworkLoad32BeInd {
                    answer: integer(Register::R0),
                    context: integer(Register::R1),
                    offset: integer(Register::R2),
                },
            ),
            width: 4,
            origin: Origin::Network,
        },
    ]
}

#[test]
fn all_eighteen_skb_loads_preserve_endianness_in_socket_and_tc_programs() {
    if !privileged(
        "all_eighteen_skb_loads_preserve_endianness_in_socket_and_tc_programs",
    ) {
        return;
    }
    let packet: Vec<u8> = (0..64).collect();
    for case in cases() {
        for program_type in [ProgramType::SocketFilter, ProgramType::Classifier]
        {
            let rows = [
                OpCode::Xconst32(operands::Xconst32 {
                    into: integer(Register::R2),
                    immediate: 2,
                }),
                case.row,
                OpCode::Ret(operands::Ret {}),
            ];
            let words = emitted(&rows);
            assert_eq!(selected(&rows), words);
            let program = load(Loading {
                words: &words,
                program_type,
            })
            .unwrap_or_else(|log| panic!("{:?}: {log}", case.row));
            let origin = match (case.origin, program_type) {
                (Origin::Mac, _) | (Origin::Data, ProgramType::Classifier) => 0,
                _ => 14,
            };
            let expected = packet[origin + 2..origin + 2 + case.width]
                .iter()
                .fold(0_u32, |value, byte| value << 8 | u32::from(*byte));
            assert_eq!(
                run(Running {
                    program: &program,
                    packet: &packet,
                    linear_bytes: None
                }),
                expected,
                "{:?}",
                case.row
            );
            assert!(
                load(Loading {
                    words: &words,
                    program_type: ProgramType::Xdp
                })
                .is_err(),
                "legacy skb loads must not become XDP instructions"
            );
        }
    }
}

#[test]
fn skb_load_preserves_live_caller_values_and_r7_without_reading_uninitialized_registers()
 {
    if !privileged(
        "skb_load_preserves_live_caller_values_and_r7_without_reading_uninitialized_registers",
    ) {
        return;
    }
    let rows = [
        OpCode::Xconst32(operands::Xconst32 {
            into: integer(Register::R0),
            immediate: 10,
        }),
        OpCode::Xconst32(operands::Xconst32 {
            into: integer(Register::R2),
            immediate: 20,
        }),
        OpCode::Xconst32(operands::Xconst32 {
            into: integer(Register::R7),
            immediate: 30,
        }),
        OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
            answer: integer(Register::R3),
            context: integer(Register::R1),
            displacement: 0,
        }),
        OpCode::Xadd64(operands::Xadd64 {
            into: integer(Register::R0),
            lhs: integer(Register::R0),
            rhs: integer(Register::R2),
        }),
        OpCode::Xadd64(operands::Xadd64 {
            into: integer(Register::R0),
            lhs: integer(Register::R0),
            rhs: integer(Register::R7),
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let words = emitted(&rows);
    assert_eq!(selected(&rows), words);
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::SocketFilter,
    })
    .unwrap_or_else(|log| panic!("{log}"));
    assert_eq!(
        run(Running {
            program: &program,
            packet: &[0; 64],
            linear_bytes: None
        }),
        60
    );
    // R4 and R5 are never initialized; the verifier passing proves no
    // blanket caller-save sequence tried to read either one.
}

#[test]
fn failed_skb_read_exits_the_entire_program_before_the_following_result() {
    if !privileged(
        "failed_skb_read_exits_the_entire_program_before_the_following_result",
    ) {
        return;
    }
    let rows = [
        OpCode::PacketDataLoad32BeAbs(operands::PacketDataLoad32BeAbs {
            answer: integer(Register::R2),
            context: integer(Register::R1),
            displacement: 63,
        }),
        OpCode::Xconst32(operands::Xconst32 {
            into: integer(Register::R0),
            immediate: 99,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let words = emitted(&rows);
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::SocketFilter,
    })
    .unwrap_or_else(|log| panic!("{log}"));
    assert_eq!(
        run(Running {
            program: &program,
            packet: &[0; 64],
            linear_bytes: None
        }),
        0
    );
}

#[test]
fn skb_packet_word_can_cross_the_linear_fragment_boundary() {
    if !privileged("skb_packet_word_can_cross_the_linear_fragment_boundary") {
        return;
    }
    let rows = [
        OpCode::PacketDataLoad32BeAbs(operands::PacketDataLoad32BeAbs {
            answer: integer(Register::R0),
            context: integer(Register::R1),
            displacement: 4,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let words = emitted(&rows);
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::SocketFilter,
    })
    .unwrap_or_else(|log| panic!("{log}"));
    let packet: Vec<u8> = (0..64).collect();
    assert_eq!(
        run(Running {
            program: &program,
            packet: &packet,
            linear_bytes: Some(20)
        }),
        0x12131415
    );
}

#[test]
fn fixed_origins_refuse_aliasing_or_truncated_offsets() {
    for displacement in [-1, i32::MIN] {
        let mut machine = Machine::default();
        machine.open(0).unwrap();
        assert!(
            machine
                .emit(&OpCode::PacketDataLoad8Abs(
                    operands::PacketDataLoad8Abs {
                        answer: integer(Register::R0),
                        context: integer(Register::R1),
                        displacement
                    }
                ))
                .is_err()
        );
    }
    for displacement in [-1, 0x100000, i32::MAX] {
        let mut machine = Machine::default();
        machine.open(0).unwrap();
        assert!(
            machine
                .emit(&OpCode::PacketMacLoad8Abs(operands::PacketMacLoad8Abs {
                    answer: integer(Register::R0),
                    context: integer(Register::R1),
                    displacement
                }))
                .is_err()
        );
        assert!(
            machine
                .emit(&OpCode::PacketNetworkLoad8Abs(
                    operands::PacketNetworkLoad8Abs {
                        answer: integer(Register::R0),
                        context: integer(Register::R1),
                        displacement
                    }
                ))
                .is_err()
        );
    }
    for displacement in [-1_i64, 0x100000, 0x1_0000_0000] {
        let mut machine = Machine::default();
        machine.open(0).unwrap();
        machine
            .emit(&OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R2),
                immediate: displacement,
            }))
            .unwrap();
        machine
            .emit(&OpCode::PacketNetworkLoad8Ind(
                operands::PacketNetworkLoad8Ind {
                    answer: integer(Register::R0),
                    context: integer(Register::R1),
                    offset: integer(Register::R2),
                },
            ))
            .unwrap();
        machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        assert!(machine.close().is_err());
    }
    let mut machine = Machine::default();
    machine.open(0).unwrap();
    machine
        .emit(&OpCode::PacketDataLoad8Ind(operands::PacketDataLoad8Ind {
            answer: integer(Register::R0),
            context: integer(Register::R1),
            offset: integer(Register::R2),
        }))
        .unwrap();
    assert!(
        machine.close().is_err(),
        "an unknown signed64 offset has no Linux fixed-origin proof"
    );
}

#[test]
fn xdp_boundaries_retain_kernel_packet_pointer_provenance() {
    if !privileged("xdp_boundaries_retain_kernel_packet_pointer_provenance") {
        return;
    }
    let rows = [
        OpCode::PacketDataStart(operands::PacketDataStart {
            answer: integer(Register::R2),
            context: integer(Register::R1),
        }),
        OpCode::PacketDataEnd(operands::PacketDataEnd {
            answer: integer(Register::R3),
            context: integer(Register::R1),
        }),
        OpCode::Xadd64U8(operands::Xadd64U8 {
            into: integer(Register::R4),
            from: integer(Register::R2),
            immediate: 14,
        }),
        OpCode::BrIfXugt64(operands::BrIfXugt64 {
            lhs: integer(Register::R4),
            rhs: integer(Register::R3),
            target: 6,
        }),
        OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
            value: integer(Register::R0),
            base: integer(Register::R2),
            displacement: 0,
        }),
        OpCode::Ret(operands::Ret {}),
        OpCode::Xconst32(operands::Xconst32 {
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
    .unwrap_or_else(|log| panic!("{log}"));
    let mut packet = [0_u8; 64];
    packet[0] = 2;
    assert_eq!(
        run(Running {
            program: &program,
            packet: &packet,
            linear_bytes: None
        }),
        2
    );
    // Removing the range comparison must still be refused by Linux. The
    // packet boundary opcode conveys provenance, not an invented range proof.
    let mut unguarded = words;
    *unguarded
        .iter_mut()
        .find(|instruction| instruction.opcode == 0x2d)
        .unwrap() = Insn {
        opcode: 0x05,
        registers: 0,
        offset: 0,
        immediate: 0,
    };
    assert!(
        load(Loading {
            words: &unguarded,
            program_type: ProgramType::Xdp
        })
        .is_err()
    );
}

#[test]
fn xdp_range_predicate_carries_its_verifier_proof_to_the_guarded_load() {
    if !privileged(
        "xdp_range_predicate_carries_its_verifier_proof_to_the_guarded_load",
    ) {
        return;
    }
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
            answer: integer(Register::R4),
            start: integer(Register::R2),
            end: integer(Register::R3),
            length: 65,
        }),
        OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
            lhs: integer(Register::R4),
            rhs: 0,
            target: 6,
        }),
        OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
            value: integer(Register::R0),
            base: integer(Register::R2),
            displacement: 64,
        }),
        OpCode::Ret(operands::Ret {}),
        OpCode::Xconst32(operands::Xconst32 {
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
    .unwrap_or_else(|log| panic!("{log}"));
    let mut complete = [0_u8; 80];
    complete[64] = 2;
    assert_eq!(
        run(Running {
            program: &program,
            packet: &complete,
            linear_bytes: None,
        }),
        2
    );
    assert_eq!(
        run(Running {
            program: &program,
            packet: &[0_u8; 64],
            linear_bytes: None,
        }),
        1
    );
}

#[test]
fn indirect_offset_staging_preserves_an_r0_context_and_r6_index() {
    if !privileged(
        "indirect_offset_staging_preserves_an_r0_context_and_r6_index",
    ) {
        return;
    }
    let rows = [
        OpCode::Xmov(operands::Xmov {
            into: integer(Register::R0),
            from: integer(Register::R1),
        }),
        OpCode::Xconst32(operands::Xconst32 {
            into: integer(Register::R6),
            immediate: 2,
        }),
        OpCode::PacketDataLoad16BeInd(operands::PacketDataLoad16BeInd {
            answer: integer(Register::R0),
            context: integer(Register::R0),
            offset: integer(Register::R6),
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let words = emitted(&rows);
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::SocketFilter,
    })
    .unwrap_or_else(|log| panic!("{log}"));
    let packet: Vec<u8> = (0..64).collect();
    assert_eq!(
        run(Running {
            program: &program,
            packet: &packet,
            linear_bytes: None
        }),
        0x1011
    );
}

#[test]
fn dynamic_indirect_offset_keeps_its_fixed_origin_with_a_proven_mask() {
    if !privileged(
        "dynamic_indirect_offset_keeps_its_fixed_origin_with_a_proven_mask",
    ) {
        return;
    }
    let rows = [
        OpCode::XLoad32LeO64(operands::XLoad32LeO64 {
            value: integer(Register::R2),
            base: integer(Register::R1),
            displacement: 0,
        }),
        OpCode::Xband32S8(operands::Xband32S8 {
            into: integer(Register::R2),
            from: integer(Register::R2),
            immediate: 15,
        }),
        OpCode::PacketDataLoad8Ind(operands::PacketDataLoad8Ind {
            answer: integer(Register::R0),
            context: integer(Register::R1),
            offset: integer(Register::R2),
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let words = emitted(&rows);
    assert_eq!(selected(&rows), words);
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::SocketFilter,
    })
    .unwrap_or_else(|log| panic!("{log}"));
    for length in [64, 67] {
        let packet: Vec<u8> = (0..length).collect();
        let index = ((length - 14) & 15) + 14;
        assert_eq!(
            run(Running {
                program: &program,
                packet: &packet,
                linear_bytes: None
            }),
            u32::from(index)
        );
    }
}

#[test]
fn wide_immediate_continuation_does_not_erase_a_live_r0() {
    if !privileged("wide_immediate_continuation_does_not_erase_a_live_r0") {
        return;
    }
    let rows = [
        OpCode::Xconst32(operands::Xconst32 {
            into: integer(Register::R0),
            immediate: 73,
        }),
        OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
            answer: integer(Register::R3),
            context: integer(Register::R1),
            displacement: 0,
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R2),
            immediate: 0x1234_5678_abcdef,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let words = emitted(&rows);
    let program = load(Loading {
        words: &words,
        program_type: ProgramType::SocketFilter,
    })
    .unwrap_or_else(|log| panic!("{log}"));
    assert_eq!(
        run(Running {
            program: &program,
            packet: &[0; 64],
            linear_bytes: None
        }),
        73
    );
}

#[test]
fn packet_preservation_counts_its_frame_and_refuses_overlapping_reservations() {
    let mut machine = Machine::default();
    machine.open(0).unwrap();
    machine
        .emit(&OpCode::Xconst32(operands::Xconst32 {
            into: integer(Register::R0),
            immediate: 7,
        }))
        .unwrap();
    machine
        .emit(&OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
            answer: integer(Register::R3),
            context: integer(Register::R1),
            displacement: 0,
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    // X0 occupies native R1, whose typed preservation slot is at -504.
    assert_eq!(machine.opened()[0].frame_bytes, 504);

    let mut machine = Machine::default();
    machine.open(0).unwrap();
    machine
        .emit(&OpCode::StackAlloc32(operands::StackAlloc32 { word: 512 }))
        .unwrap();
    machine
        .emit(&OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
            answer: integer(Register::R0),
            context: integer(Register::R1),
            displacement: 0,
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    assert!(machine.close().is_err());

    let machine = Machine::default();
    let rows = [
        OpCode::StackAlloc32(operands::StackAlloc32 { word: 512 }),
        OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
            answer: integer(Register::R0),
            context: integer(Register::R1),
            displacement: 0,
        }),
        OpCode::Ret(operands::Ret {}),
    ];
    let mut emits = [Default::default(); 3];
    for (row, slot) in rows.iter().zip(&mut emits) {
        machine
            .select(Selecting {
                opcode: row,
                into: std::slice::from_mut(slot),
            })
            .unwrap();
    }
    let mut bytes = [0_u8; 1024];
    assert!(
        machine
            .finish(Finishing {
                emits: &emits,
                into: &mut bytes
            })
            .is_err()
    );
}
