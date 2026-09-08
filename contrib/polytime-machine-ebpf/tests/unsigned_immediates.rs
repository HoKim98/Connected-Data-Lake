//! Full-width unsigned constants checked by Linux verifier loads and
//! executions.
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
}

struct Loading<'a> {
    words: &'a [Insn],
    program_type: ProgramType,
}

fn load(loading: Loading<'_>) -> Result<OwnedFd, String> {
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
    const CHILD: &str = "POLYTIME_EBPF_UNSIGNED_CHILD";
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

const REGISTERS: [Register; 9] = [
    Register::R0,
    Register::R1,
    Register::R2,
    Register::R3,
    Register::R4,
    Register::R5,
    Register::R6,
    Register::R7,
    Register::R8,
];
const IMMEDIATES: [u32; 4] = [0, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff];

#[derive(Copy, Clone, Debug)]
enum Comparison {
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
}

struct Comparing {
    operation: Comparison,
    lhs: Register,
    rhs: u32,
    target: u32,
}

fn comparison(comparing: Comparing) -> OpCode<'static> {
    let Comparing {
        operation,
        lhs,
        rhs,
        target,
    } = comparing;
    let lhs = integer(lhs);
    match operation {
        Comparison::Less => {
            OpCode::BrIfXult64U32(operands::BrIfXult64U32 { lhs, rhs, target })
        }
        Comparison::LessEqual => {
            OpCode::BrIfXulteq64U32(operands::BrIfXulteq64U32 {
                lhs,
                rhs,
                target,
            })
        }
        Comparison::Greater => {
            OpCode::BrIfXugt64U32(operands::BrIfXugt64U32 { lhs, rhs, target })
        }
        Comparison::GreaterEqual => {
            OpCode::BrIfXugteq64U32(operands::BrIfXugteq64U32 {
                lhs,
                rhs,
                target,
            })
        }
    }
}

struct Evaluating {
    operation: Comparison,
    lhs: u64,
    rhs: u32,
}
fn evaluate(evaluating: Evaluating) -> bool {
    let Evaluating {
        operation,
        lhs,
        rhs,
    } = evaluating;
    match operation {
        Comparison::Less => lhs < u64::from(rhs),
        Comparison::LessEqual => lhs <= u64::from(rhs),
        Comparison::Greater => lhs > u64::from(rhs),
        Comparison::GreaterEqual => lhs >= u64::from(rhs),
    }
}

struct Constant {
    register: Register,
    value: u64,
}
fn constant(constant: Constant) -> OpCode<'static> {
    OpCode::Xconst64(operands::Xconst64 {
        into: integer(constant.register),
        immediate: constant.value.cast_signed(),
    })
}

struct Checking<'a> {
    rows: &'a [OpCode<'static>],
    expected: u32,
}
fn check(checking: Checking<'_>) {
    let directed = emitted(checking.rows);
    let finished = selected(checking.rows);
    assert_eq!(
        directed, finished,
        "both public emission routes preserve the instruction and branch positions"
    );
    for words in [&directed, &finished] {
        let program = load(Loading {
            words,
            program_type: ProgramType::SocketFilter,
        })
        .unwrap();
        assert_eq!(
            run(Running {
                program: &program,
                packet: &[0; 64],
                linear_bytes: None
            }),
            checking.expected,
            "{:?}",
            checking.rows
        );
    }
}

#[test]
fn unsigned_branches_compare_all_sixty_four_bits_and_relocate_forward() {
    if !privileged(
        "unsigned_branches_compare_all_sixty_four_bits_and_relocate_forward",
    ) {
        return;
    }
    for operation in [
        Comparison::Less,
        Comparison::LessEqual,
        Comparison::Greater,
        Comparison::GreaterEqual,
    ] {
        for lhs in REGISTERS {
            for rhs in IMMEDIATES {
                for value in [
                    0,
                    1,
                    0x7fff_ffff,
                    0x8000_0000,
                    0xffff_fffe,
                    0xffff_ffff,
                    0x1_0000_0000,
                    0x1_8000_0000,
                    0x1_ffff_ffff,
                    0x8000_0000_0000_0000,
                    u64::MAX,
                ] {
                    let expected = evaluate(Evaluating {
                        operation,
                        lhs: value,
                        rhs,
                    });
                    check(Checking {
                        rows: &[
                            constant(Constant {
                                register: lhs,
                                value,
                            }),
                            comparison(Comparing {
                                operation,
                                lhs,
                                rhs,
                                target: 4,
                            }),
                            constant(Constant {
                                register: Register::R0,
                                value: 0,
                            }),
                            OpCode::Ret(operands::Ret {}),
                            constant(Constant {
                                register: Register::R0,
                                value: 1,
                            }),
                            OpCode::Ret(operands::Ret {}),
                        ],
                        expected: u32::from(expected),
                    });
                }
            }
        }
    }
}

#[test]
fn unsigned_branches_relocate_backward_and_keep_the_operand() {
    if !privileged("unsigned_branches_relocate_backward_and_keep_the_operand") {
        return;
    }
    for operation in [
        Comparison::Less,
        Comparison::LessEqual,
        Comparison::Greater,
        Comparison::GreaterEqual,
    ] {
        for lhs in REGISTERS {
            for rhs in IMMEDIATES {
                let candidates = [
                    0,
                    u64::from(rhs),
                    u64::from(rhs).saturating_sub(1),
                    u64::from(rhs) + 1,
                    u64::MAX,
                ];
                let Some(yes) = candidates.into_iter().find(|lhs| {
                    evaluate(Evaluating {
                        operation,
                        lhs: *lhs,
                        rhs,
                    })
                }) else {
                    continue;
                };
                let Some(no) = candidates.into_iter().find(|lhs| {
                    !evaluate(Evaluating {
                        operation,
                        lhs: *lhs,
                        rhs,
                    })
                }) else {
                    continue;
                };
                check(Checking {
                    rows: &[
                        constant(Constant {
                            register: lhs,
                            value: yes,
                        }),
                        OpCode::Jump(operands::Jump { target: 4 }),
                        constant(Constant {
                            register: lhs,
                            value: no,
                        }),
                        OpCode::Jump(operands::Jump { target: 5 }),
                        comparison(Comparing {
                            operation,
                            lhs,
                            rhs,
                            target: 2,
                        }),
                        comparison(Comparing {
                            operation,
                            lhs,
                            rhs,
                            target: 8,
                        }),
                        constant(Constant {
                            register: Register::R0,
                            value: 1,
                        }),
                        OpCode::Ret(operands::Ret {}),
                        constant(Constant {
                            register: Register::R0,
                            value: 0,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ],
                    expected: 1,
                });
            }
        }
    }
}

#[derive(Copy, Clone, Debug)]
enum Arithmetic {
    Add,
    Subtract,
    Accumulate,
    And,
}

#[test]
fn unsigned_arithmetic_preserves_full_width_for_every_register_alias() {
    if !privileged(
        "unsigned_arithmetic_preserves_full_width_for_every_register_alias",
    ) {
        return;
    }
    for operation in [
        Arithmetic::Add,
        Arithmetic::Subtract,
        Arithmetic::Accumulate,
        Arithmetic::And,
    ] {
        for into in REGISTERS {
            for from in REGISTERS {
                if matches!(operation, Arithmetic::Accumulate | Arithmetic::And)
                    && into != from
                {
                    continue;
                }
                for immediate in IMMEDIATES {
                    for value in [
                        0,
                        1,
                        0x7fff_ffff,
                        0xffff_ffff,
                        0x1_8000_0000,
                        0x8000_0000_ffff_ffff,
                        u64::MAX,
                    ] {
                        let expected = match operation {
                            Arithmetic::Add | Arithmetic::Accumulate => {
                                value.wrapping_add(u64::from(immediate))
                            }
                            Arithmetic::Subtract => {
                                value.wrapping_sub(u64::from(immediate))
                            }
                            Arithmetic::And => value & u64::from(immediate),
                        };
                        let opcode = match operation {
                            Arithmetic::Add => {
                                OpCode::Xadd64U32(operands::Xadd64U32 {
                                    into: integer(into),
                                    from: integer(from),
                                    immediate,
                                })
                            }
                            Arithmetic::Subtract => {
                                OpCode::Xsub64U32(operands::Xsub64U32 {
                                    into: integer(into),
                                    from: integer(from),
                                    immediate,
                                })
                            }
                            Arithmetic::Accumulate => {
                                OpCode::Xacc64U32(operands::Xacc64U32 {
                                    lhs: integer(into),
                                    rhs: immediate,
                                })
                            }
                            Arithmetic::And => {
                                OpCode::Xand64U32(operands::Xand64U32 {
                                    lhs: integer(into),
                                    rhs: immediate,
                                })
                            }
                        };
                        let reference = REGISTERS
                            .into_iter()
                            .find(|register| *register != into)
                            .unwrap();
                        check(Checking {
                            rows: &[
                                constant(Constant {
                                    register: from,
                                    value,
                                }),
                                opcode,
                                constant(Constant {
                                    register: reference,
                                    value: expected,
                                }),
                                OpCode::BrIfXeq64(operands::BrIfXeq64 {
                                    lhs: integer(into),
                                    rhs: integer(reference),
                                    target: 6,
                                }),
                                constant(Constant {
                                    register: Register::R0,
                                    value: 0,
                                }),
                                OpCode::Ret(operands::Ret {}),
                                constant(Constant {
                                    register: Register::R0,
                                    value: 1,
                                }),
                                OpCode::Ret(operands::Ret {}),
                            ],
                            expected: 1,
                        });
                    }
                }
            }
        }
    }
}
