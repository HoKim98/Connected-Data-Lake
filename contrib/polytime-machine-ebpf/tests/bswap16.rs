//! Native sixteen-bit reversal, including every input and register alias.
#![cfg(target_os = "linux")]

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Finishing, Selecting};
use polytime_machine_ebpf::{BpfMachine, BpfMachineOptions, Insn};
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    process::Command,
};

type Machine = BpfMachine<9, 256>;

const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

#[derive(Copy, Clone, Debug)]
enum Route {
    Direct,
    Selected,
}

#[derive(Copy, Clone, Debug)]
struct Reversing {
    into: Register,
    from: Register,
    byte_swap: bool,
    route: Route,
}

fn words(request: Reversing) -> Vec<Insn> {
    let options = BpfMachineOptions {
        byte_swap: request.byte_swap,
        ..BpfMachineOptions::literal()
    };
    let opcode = OpCode::Bswap16(operands::Bswap16 {
        into: integer(request.into),
        from: integer(request.from),
    });
    let mut machine = Machine::new(options);
    match request.route {
        Route::Direct => {
            machine.open(0).unwrap();
            machine.emit(&opcode).unwrap();
            machine.close().unwrap();
            machine.instructions().to_vec()
        }
        Route::Selected => {
            let mut selected = [Default::default()];
            assert_eq!(
                machine
                    .select(Selecting {
                        into: &mut selected,
                        opcode: &opcode
                    })
                    .unwrap(),
                1
            );
            // Inert carriage fields must not become a width, immediate or
            // another register of this fixed two-register instruction.
            selected[0].immediate = i64::MIN;
            selected[0].auxiliary = u32::MAX;
            selected[0].registers[2..].fill(u8::MAX);
            let mut bytes = [0_u8; 16];
            let count = machine
                .finish(Finishing {
                    emits: &selected,
                    into: &mut bytes,
                })
                .unwrap();
            assert_eq!(count, 16);
            bytes
                .chunks_exact(8)
                .map(|word| Insn::from_bytes(word.try_into().unwrap()))
                .collect()
        }
    }
}

const GUEST: [Register; 9] = [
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
const NATIVE: [Register; 10] = [
    Register::R1,
    Register::R2,
    Register::R3,
    Register::R4,
    Register::R5,
    Register::R6,
    Register::R7,
    Register::R8,
    Register::R9,
    Register::R0,
];

#[test]
fn both_routes_cover_all_native_register_pairs_without_scratch() {
    for byte_swap in [false, true] {
        for into in GUEST {
            for from in GUEST {
                let request = Reversing {
                    into,
                    from,
                    byte_swap,
                    route: Route::Direct,
                };
                let direct = words(request);
                assert_eq!(
                    direct,
                    words(Reversing {
                        route: Route::Selected,
                        ..request
                    })
                );
                assert_eq!(direct.len(), 2);
                assert_eq!(direct[0].opcode, 0xbf);
                assert_eq!(
                    direct[0].destination(),
                    NATIVE[usize::from(into.number())].number()
                );
                assert_eq!(
                    direct[0].source(),
                    NATIVE[usize::from(from.number())].number()
                );
                assert_eq!(direct[1].destination(), direct[0].destination());
                assert_eq!(direct[1].source(), 0);
                assert_eq!(direct[1].immediate, 16);
                assert_eq!(direct[1].offset, 0);
                assert_eq!(
                    direct[1].opcode,
                    if byte_swap {
                        0xd7
                    } else if cfg!(target_endian = "little") {
                        0xdc
                    } else {
                        0xd4
                    }
                );
            }
        }
    }
}

#[test]
fn invalid_registers_and_full_arenas_leave_no_partial_direct_instruction() {
    let valid = OpCode::Bswap16(operands::Bswap16 {
        into: integer(Register::R0),
        from: integer(Register::R8),
    });
    let mut unopened = Machine::default();
    assert!(unopened.emit(&valid).is_err());
    assert!(unopened.instructions().is_empty());
    for register in [Register::R10, Register::R31] {
        for source in [false, true] {
            let opcode = OpCode::Bswap16(operands::Bswap16 {
                into: integer(if source { Register::R0 } else { register }),
                from: integer(if source { register } else { Register::R0 }),
            });
            let mut machine = Machine::default();
            machine.open(0).unwrap();
            assert!(machine.emit(&opcode).is_err());
            assert!(machine.instructions().is_empty());
            let mut selected = [Default::default()];
            machine
                .select(Selecting {
                    into: &mut selected,
                    opcode: &opcode,
                })
                .unwrap();
            assert!(
                machine
                    .finish(Finishing {
                        emits: &selected,
                        into: &mut [0_u8; 16]
                    })
                    .is_err()
            );
        }
    }
    let mut short = BpfMachine::<9, 1>::default();
    short.open(0).unwrap();
    assert!(short.emit(&valid).is_err());
    assert!(short.instructions().is_empty());
    let mut narrow = BpfMachine::<8, 4>::default();
    narrow.open(0).unwrap();
    assert!(narrow.emit(&valid).is_err());
    assert!(narrow.instructions().is_empty());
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
    const CHILD: &str = "POLYTIME_EBPF_BSWAP16_CHILD";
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

struct Constant {
    into: Register,
    value: u64,
}
fn constant(request: Constant) -> [Insn; 2] {
    [
        Insn {
            opcode: 0x18,
            registers: request.into.number(),
            offset: 0,
            immediate: request.value as i32,
        },
        Insn {
            opcode: 0,
            registers: 0,
            offset: 0,
            immediate: (request.value >> 32) as i32,
        },
    ]
}

// The harness snapshots every native channel before and after the emitted
// pair. Only its declared destination may change. Full-width comparisons
// run before the kernel return ABI narrows the result to u32.
fn program(request: Reversing) -> Vec<Insn> {
    let mut program = vec![
        Insn {
            opcode: 0x61,
            registers: 0x12,
            offset: 0,
            immediate: 0,
        },
        Insn {
            opcode: 0x61,
            registers: 0x13,
            offset: 4,
            immediate: 0,
        },
        Insn {
            opcode: 0xbf,
            registers: 0x24,
            offset: 0,
            immediate: 0,
        },
        Insn {
            opcode: 0x07,
            registers: 4,
            offset: 0,
            immediate: 8,
        },
        Insn {
            opcode: 0xbd,
            registers: 0x34,
            offset: 2,
            immediate: 0,
        },
        Insn {
            opcode: 0xb7,
            registers: 0,
            offset: 0,
            immediate: 65536,
        },
        Insn {
            opcode: 0x95,
            registers: 0,
            offset: 0,
            immediate: 0,
        },
        Insn {
            opcode: 0x79,
            registers: 0x20,
            offset: 0,
            immediate: 0,
        },
        Insn {
            opcode: 0x7b,
            registers: 0x0a,
            offset: -168,
            immediate: 0,
        },
    ];
    for register in REGISTERS {
        program.extend(constant(Constant {
            into: register,
            value: 0xa1b2_c3d4_e5f6_0000 | u64::from(register.number()),
        }));
    }
    let into = NATIVE[usize::from(request.into.number())];
    let from = NATIVE[usize::from(request.from.number())];
    program.push(Insn {
        opcode: 0x79,
        registers: from.number() | 0xa0,
        offset: -168,
        immediate: 0,
    });
    for register in REGISTERS {
        program.push(Insn {
            opcode: 0x7b,
            registers: 10 | (register.number() << 4),
            offset: -8 * (i16::from(register.number()) + 1),
            immediate: 0,
        });
    }
    program.extend(words(request));
    for register in REGISTERS {
        program.push(Insn {
            opcode: 0x7b,
            registers: 10 | (register.number() << 4),
            offset: -88 - 8 * i16::from(register.number()),
            immediate: 0,
        });
    }
    for register in REGISTERS {
        if register == into {
            continue;
        }
        program.extend([
            Insn {
                opcode: 0x79,
                registers: 0xa0,
                offset: -8 * (i16::from(register.number()) + 1),
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: 0xa1,
                offset: -88 - 8 * i16::from(register.number()),
                immediate: 0,
            },
            Insn {
                opcode: 0x1d,
                registers: 0x10,
                offset: 2,
                immediate: 0,
            },
            Insn {
                opcode: 0xb7,
                registers: 0,
                offset: 0,
                immediate: 65536,
            },
            Insn {
                opcode: 0x95,
                registers: 0,
                offset: 0,
                immediate: 0,
            },
        ]);
    }
    program.extend([
        Insn {
            opcode: 0x79,
            registers: 0xa0,
            offset: -88 - 8 * i16::from(into.number()),
            immediate: 0,
        },
        Insn {
            opcode: 0xb5,
            registers: 0,
            offset: 1,
            immediate: 65535,
        },
        Insn {
            opcode: 0xb7,
            registers: 0,
            offset: 0,
            immediate: 65536,
        },
        Insn {
            opcode: 0x95,
            registers: 0,
            offset: 0,
            immediate: 0,
        },
    ]);
    program
}

const POISON: [u64; 4] = [0, 1 << 16, 1 << 63, 0xffff_ffff_ffff_0000];

#[test]
fn linux_executes_all_register_pairs_with_full_width_preservation() {
    if !privileged(
        "linux_executes_all_register_pairs_with_full_width_preservation",
    ) {
        return;
    }
    let mut executed = 0;
    for byte_swap in [false, true] {
        for route in [Route::Direct, Route::Selected] {
            for into in GUEST {
                for from in GUEST {
                    let request = Reversing {
                        into,
                        from,
                        byte_swap,
                        route,
                    };
                    let program = load(Loading {
                        words: &program(request),
                        program_type: ProgramType::Xdp,
                    })
                    .unwrap_or_else(|error| panic!("{request:?}: {error}"));
                    for low in [
                        0_u16, 1, 0x0080, 0x00ff, 0x0100, 0x1234, 0x8000,
                        0xffff,
                    ] {
                        for poison in POISON {
                            let mut packet = [0_u8; 64];
                            packet[..8].copy_from_slice(
                                &(poison | u64::from(low)).to_le_bytes(),
                            );
                            assert_eq!(
                                run(Running {
                                    program: &program,
                                    packet: &packet,
                                    linear_bytes: None
                                }),
                                u32::from(low.swap_bytes()),
                                "{request:?} {poison:x} {low:x}"
                            );
                            executed += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(executed, 10368);
}

#[test]
fn linux_executes_every_sixteen_bit_value_with_aliases_and_upper_poison() {
    if !privileged(
        "linux_executes_every_sixteen_bit_value_with_aliases_and_upper_poison",
    ) {
        return;
    }
    let mut executed = 0;
    for byte_swap in [false, true] {
        for route in [Route::Direct, Route::Selected] {
            for from in [Register::R8, Register::R3] {
                let request = Reversing {
                    into: Register::R8,
                    from,
                    byte_swap,
                    route,
                };
                let program = load(Loading {
                    words: &program(request),
                    program_type: ProgramType::Xdp,
                })
                .unwrap_or_else(|error| panic!("{request:?}: {error}"));
                for low in 0..=u16::MAX {
                    for poison in POISON {
                        let mut packet = [0_u8; 64];
                        packet[..8].copy_from_slice(
                            &(poison | u64::from(low)).to_le_bytes(),
                        );
                        assert_eq!(
                            run(Running {
                                program: &program,
                                packet: &packet,
                                linear_bytes: None
                            }),
                            u32::from(low.swap_bytes()),
                            "{request:?} {poison:x} {low:x}"
                        );
                        executed += 1;
                    }
                }
            }
        }
    }
    assert_eq!(executed, 2097152);
}

#[test]
fn selected_private_storage_preserves_the_narrow_reversal_result() {
    if !privileged(
        "selected_private_storage_preserves_the_narrow_reversal_result",
    ) {
        return;
    }
    let slot = polyasm_format::spill::Slot { index: u16::MAX };
    for byte_swap in [false, true] {
        let rows = [
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R3),
                immediate: 0xffff_ffff_ffff_1234_u64 as i64,
            }),
            OpCode::Bswap16(operands::Bswap16 {
                into: integer(Register::R4),
                from: integer(Register::R3),
            }),
            OpCode::XSpill64(operands::XSpill64 {
                value: integer(Register::R4),
                slot,
            }),
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R4),
                immediate: -1,
            }),
            OpCode::XRestore64(operands::XRestore64 {
                answer: integer(Register::R0),
                slot,
            }),
            OpCode::Ret(operands::Ret {}),
        ];
        let machine = Machine::new(BpfMachineOptions {
            byte_swap,
            ..BpfMachineOptions::default()
        });
        let mut selected = vec![Default::default(); rows.len()];
        for (row, selection) in rows.iter().zip(&mut selected) {
            machine
                .select(Selecting {
                    into: std::slice::from_mut(selection),
                    opcode: row,
                })
                .unwrap();
        }
        let mut bytes = [0_u8; 2048];
        let count = machine
            .finish(Finishing {
                emits: &selected,
                into: &mut bytes,
            })
            .unwrap();
        let words: Vec<_> = bytes[..count]
            .chunks_exact(8)
            .map(|word| Insn::from_bytes(word.try_into().unwrap()))
            .collect();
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
            0x3412
        );
    }
}

#[test]
fn selected_branches_count_both_native_byte_reversal_words() {
    if !privileged("selected_branches_count_both_native_byte_reversal_words") {
        return;
    }
    for byte_swap in [false, true] {
        let rows = [
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R3),
                immediate: 0xffff_ffff_ffff_1234_u64 as i64,
            }),
            OpCode::BrIfNot(operands::BrIfNot {
                condition: integer(Register::R2),
                target: 3,
            }),
            OpCode::Bswap16(operands::Bswap16 {
                into: integer(Register::R3),
                from: integer(Register::R3),
            }),
            OpCode::Bswap16(operands::Bswap16 {
                into: integer(Register::R0),
                from: integer(Register::R3),
            }),
            OpCode::Ret(operands::Ret {}),
        ];
        let machine = Machine::new(BpfMachineOptions {
            byte_swap,
            ..BpfMachineOptions::default()
        });
        let mut selected = vec![Default::default(); rows.len()];
        for (row, selection) in rows.iter().zip(&mut selected) {
            machine
                .select(Selecting {
                    into: std::slice::from_mut(selection),
                    opcode: row,
                })
                .unwrap();
        }
        let mut bytes = [0_u8; 2048];
        let count = machine
            .finish(Finishing {
                emits: &selected,
                into: &mut bytes,
            })
            .unwrap();
        let mut words: Vec<_> = bytes[..count]
            .chunks_exact(8)
            .map(|word| Insn::from_bytes(word.try_into().unwrap()))
            .collect();
        // The XDP receive queue is a verifier-provided scalar. The test
        // runner initializes it to zero, while the verifier admits both
        // branch edges rather than rejecting statically unreachable words.
        words.insert(
            0,
            Insn {
                opcode: 0x61,
                registers: 0x13,
                offset: 16,
                immediate: 0,
            },
        );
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
            0x3412
        );
    }
}
