//! Native execution of private storage, including cross-architecture ELFs.

use crate::executable::{Architecture as Cpu, Build};
use alloc::{format, vec, vec::Vec};
use polyasm_format::{
    Container, Header, encode_container,
    executable::{
        CallingConvention, DefinedFunction, Function, Image, InstructionRecord,
        InstructionStream, Linkage, Opcode, OperandSite, Relocation,
        RelocationKind, RelocationTarget, encode,
    },
    register::Register,
    spill::Slot,
};
use polytime_machine_qemu::{Architecture, Limits, User};
use std::{
    ffi::CString,
    os::unix::ffi::OsStrExt,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

mod bswap;
mod function_address;
mod indexed_float;
mod loop_residence;

const VALUE: u64 = 0xfedc_ba98_7654_322a;
const SLOT: Slot = Slot { index: 0xffff };
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Row {
    opcode: Opcode,
    registers: Vec<Register>,
    suffix: Vec<u8>,
    branch: Option<usize>,
    call: Option<u32>,
}

impl Row {
    fn returning() -> Self {
        Self {
            opcode: Opcode::Ret,
            registers: vec![],
            suffix: vec![],
            branch: None,
            call: None,
        }
    }
}

struct Constant {
    register: Register,
    value: u64,
}
fn constant(row: Constant) -> Row {
    Row {
        opcode: Opcode::Xconst64,
        registers: vec![row.register],
        suffix: row.value.to_le_bytes().to_vec(),
        ..Row::returning()
    }
}
struct Spilling {
    value: Register,
    slot: Slot,
}
fn spill(row: Spilling) -> Row {
    Row {
        opcode: Opcode::XSpill64,
        registers: vec![row.value],
        suffix: row.slot.index.to_le_bytes().to_vec(),
        ..Row::returning()
    }
}
struct Restoring {
    answer: Register,
    slot: Slot,
}
fn restore(row: Restoring) -> Row {
    Row {
        opcode: Opcode::XRestore64,
        registers: vec![row.answer],
        suffix: row.slot.index.to_le_bytes().to_vec(),
        ..Row::returning()
    }
}
struct Branching {
    condition: Register,
    target: usize,
}
fn branch(row: Branching) -> Row {
    Row {
        opcode: Opcode::BrIfNot,
        registers: vec![row.condition],
        suffix: vec![0; 4],
        branch: Some(row.target),
        ..Row::returning()
    }
}
fn call(record: u32) -> Row {
    Row {
        opcode: Opcode::Call,
        suffix: vec![0; 4],
        call: Some(record),
        ..Row::returning()
    }
}
fn image(records: Vec<Vec<Row>>) -> Vec<u8> {
    let mut image = Image::empty(Some(0));
    for (ordinal, rows) in records.into_iter().enumerate() {
        let encoded = rows.iter().map(|row| {
            if row.opcode.operand_layout() == polyasm_format::executable::OperandLayout::AddressOffsetStore {
                let mut operands = vec![row.registers[1].number()];
                operands.extend_from_slice(&row.suffix);
                operands.push(row.registers[0].number());
                return operands;
            }
            let mut operands = if row.opcode.operand_layout() == polyasm_format::executable::OperandLayout::PackedRegisters {
                (u16::from(row.registers[0].number()) | (u16::from(row.registers[1].number()) << 5)
                    | (u16::from(row.registers[2].number()) << 10)).to_le_bytes().to_vec()
            } else { row.registers.iter().map(|register| register.number()).collect::<Vec<_>>() };
            operands.extend_from_slice(&row.suffix);
            operands
        }).collect::<Vec<_>>();
        let mut pc = 0_u32;
        let starts: Vec<_> = encoded
            .iter()
            .map(|operands| {
                let start = pc;
                pc += (2 + operands.len()) as u32;
                start
            })
            .collect();
        let instructions: Vec<_> = rows
            .iter()
            .enumerate()
            .map(|(index, row)| {
                let mut operands = encoded[index].clone();
                if let Some(target) = row.branch {
                    let displacement = (i64::from(starts[target])
                        - i64::from(starts[index]))
                        as i32;
                    operands[row.registers.len()..]
                        .copy_from_slice(&displacement.to_le_bytes());
                }
                InstructionRecord {
                    advance: (2 + operands.len()) as u16,
                    opcode: row.opcode,
                    operand_offset: 2,
                    operands,
                }
            })
            .collect();
        let stream = InstructionStream::try_encoded(&instructions).unwrap();
        let relocations = rows
            .iter()
            .enumerate()
            .filter_map(|(index, row)| {
                row.call.map(|target| Relocation {
                    addend: 0,
                    kind: if row.opcode == Opcode::FunctionAddress {
                        RelocationKind::Absolute32
                    } else {
                        RelocationKind::PcRelative32
                    },
                    name: format!("record-{target:04}"),
                    offset: stream
                        .operand_wire_offset(OperandSite {
                            instruction: index,
                            operand: row.registers.len(),
                        })
                        .unwrap(),
                    place_offset: starts[index],
                    target: RelocationTarget::Function,
                    target_index: target,
                    target_offset: 0,
                })
            })
            .collect();
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: format!("record-{ordinal:04}"),
            params: vec![],
            returns: vec![],
            stream,
            relocations,
        }));
    }
    let section = encode(&image).unwrap();
    let bytes = encode_container(Container {
        domain: &[],
        header: Header {
            entry: Some(0),
            function_count: image.functions().len() as u32,
            memory_bytes: 256,
            source_count: 0,
        },
        sections: &[section],
    })
    .unwrap();
    bytes
}

struct Running<'a> {
    records: Vec<Vec<Row>>,
    expected: Option<u8>,
    name: &'a str,
}

fn run(running: Running<'_>) {
    let input = image(running.records);
    for (cpu, architecture) in [
        (Cpu::X86_64, Architecture::X86_64),
        (Cpu::Aarch64, Architecture::Aarch64),
        (Cpu::Riscv64, Architecture::Riscv64),
    ] {
        let bytes = Build {
            container: &input,
            architecture: cpu,
            entry: None,
        }
        .build()
        .unwrap();
        assert_eq!(bytes[7], 3, "{cpu:?} ELF must declare the Linux ABI");
        let path = std::env::temp_dir().join(format!(
            "polytime-host-private-{}-{}-{:?}.elf",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            cpu
        ));
        std::fs::write(&path, &bytes).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let image = CString::new(path.as_os_str().as_bytes()).unwrap();
        let output = User {
            architecture,
            executable: None,
            image: &image,
            arguments: &[],
            environment: &[],
            input: &[],
            sysroot: None,
            cpu: None,
            limits: Limits {
                timeout: Duration::from_secs(30),
                output_bytes: 1024 * 1024,
            },
        }
        .command()
        .run()
        .unwrap();
        if cpu == Cpu::X86_64 {
            let native = std::process::Command::new(&path).output().unwrap();
            if let Some(expected) = running.expected {
                assert_eq!(
                    native.status.code(),
                    Some(i32::from(expected)),
                    "{} native x86_64: {native:?}",
                    running.name
                );
            } else {
                use std::os::unix::process::ExitStatusExt;
                assert!(
                    matches!(native.status.signal(), Some(4 | 5)),
                    "{} native trap: {native:?}",
                    running.name
                );
            }
        }
        let status = output.status;
        if let Some(expected) = running.expected {
            assert_eq!(
                status,
                polytime_machine_qemu::Status::Exited(expected),
                "{} {cpu:?}: {output:?}",
                running.name
            );
        } else {
            assert!(
                matches!(
                    status,
                    polytime_machine_qemu::Status::Signaled(4 | 5)
                        | polytime_machine_qemu::Status::Exited(132 | 133)
                ),
                "{} {cpu:?}: expected native trap, received {output:?}",
                running.name
            );
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn private_snapshots_execute_all_1024_register_aliases_on_three_cpus() {
    let mut rows = vec![];
    for source in Register::EVERY {
        for answer in Register::EVERY {
            let expected = if answer == Register::R31 {
                Register::R29
            } else {
                Register::R31
            };
            rows.extend([
                constant(Constant {
                    register: source,
                    value: VALUE,
                }),
                spill(Spilling {
                    value: source,
                    slot: SLOT,
                }),
                constant(Constant {
                    register: source,
                    value: !VALUE,
                }),
                restore(Restoring { answer, slot: SLOT }),
                constant(Constant {
                    register: expected,
                    value: VALUE,
                }),
                Row {
                    opcode: Opcode::Xeq64,
                    registers: vec![Register::R0, answer, expected],
                    ..Row::returning()
                },
                Row {
                    opcode: Opcode::BrIf,
                    ..branch(Branching {
                        condition: Register::R0,
                        target: rows.len() + 9,
                    })
                },
                constant(Constant {
                    register: Register::R0,
                    value: 99,
                }),
                Row::returning(),
            ]);
        }
    }
    rows.extend([
        constant(Constant {
            register: Register::R0,
            value: 42,
        }),
        Row::returning(),
    ]);
    run(Running {
        records: vec![rows],
        expected: Some(42),
        name: "all full-width aliases",
    });
}

#[test]
fn caller_private_values_survive_nested_calls_and_distinct_full_width_ids() {
    run(Running {
        records: vec![
            vec![
                constant(Constant {
                    register: Register::R0,
                    value: VALUE,
                }),
                spill(Spilling {
                    value: Register::R0,
                    slot: SLOT,
                }),
                call(1),
                restore(Restoring {
                    answer: Register::R0,
                    slot: SLOT,
                }),
                constant(Constant {
                    register: Register::R31,
                    value: VALUE,
                }),
                Row {
                    opcode: Opcode::Xeq64,
                    registers: vec![Register::R0, Register::R0, Register::R31],
                    ..Row::returning()
                },
                Row {
                    opcode: Opcode::Xadd64,
                    registers: vec![Register::R0, Register::R0, Register::R1],
                    ..Row::returning()
                },
                Row::returning(),
            ],
            vec![
                constant(Constant {
                    register: Register::R0,
                    value: 41,
                }),
                spill(Spilling {
                    value: Register::R0,
                    slot: SLOT,
                }),
                constant(Constant {
                    register: Register::R0,
                    value: 9,
                }),
                spill(Spilling {
                    value: Register::R0,
                    slot: Slot { index: 255 },
                }),
                call(2),
                restore(Restoring {
                    answer: Register::R1,
                    slot: SLOT,
                }),
                Row::returning(),
            ],
            vec![
                constant(Constant {
                    register: Register::R0,
                    value: 7,
                }),
                spill(Spilling {
                    value: Register::R0,
                    slot: SLOT,
                }),
                Row::returning(),
            ],
        ],
        expected: Some(42),
        name: "three invocation identities",
    });
}

#[test]
fn recursive_records_preserve_each_invocation_snapshot() {
    run(Running {
        records: vec![
            vec![
                constant(Constant {
                    register: Register::R0,
                    value: 10,
                }),
                call(1),
                Row::returning(),
            ],
            vec![
                spill(Spilling {
                    value: Register::R0,
                    slot: SLOT,
                }),
                branch(Branching {
                    condition: Register::R0,
                    target: 6,
                }),
                constant(Constant {
                    register: Register::R1,
                    value: 1,
                }),
                Row {
                    opcode: Opcode::Xsub64,
                    registers: vec![Register::R0, Register::R0, Register::R1],
                    ..Row::returning()
                },
                call(1),
                restore(Restoring {
                    answer: Register::R0,
                    slot: SLOT,
                }),
                Row::returning(),
            ],
        ],
        expected: Some(10),
        name: "recursive invocation snapshots",
    });
}

#[test]
fn undefined_and_previous_invocation_storage_trap_on_each_cpu() {
    run(Running {
        records: vec![vec![
            restore(Restoring {
                answer: Register::R0,
                slot: SLOT,
            }),
            Row::returning(),
        ]],
        expected: None,
        name: "undefined restore",
    });
    run(Running {
        records: vec![
            vec![
                spill(Spilling {
                    value: Register::R0,
                    slot: SLOT,
                }),
                call(1),
                Row::returning(),
            ],
            vec![
                restore(Restoring {
                    answer: Register::R0,
                    slot: SLOT,
                }),
                Row::returning(),
            ],
        ],
        expected: None,
        name: "callee cannot inherit caller slot",
    });
    run(Running {
        records: vec![vec![
            constant(Constant {
                register: Register::R0,
                value: 0,
            }),
            branch(Branching {
                condition: Register::R0,
                target: 3,
            }),
            spill(Spilling {
                value: Register::R0,
                slot: SLOT,
            }),
            restore(Restoring {
                answer: Register::R0,
                slot: SLOT,
            }),
            Row::returning(),
        ]],
        expected: None,
        name: "skipped reaching spill",
    });
}

#[test]
fn full_slot_identity_space_is_dense_and_capacity_is_admitted_before_execution()
{
    let mut layout = super::Layout::default();
    for index in [0, 255, 256, 0x8000, 0xffff] {
        let offset = layout.offset(Slot { index }).unwrap();
        assert_eq!(layout.offset(Slot { index }).unwrap(), offset);
    }
    assert_eq!(layout.bytes(), 80);
    let mut rows = vec![constant(Constant {
        register: Register::R0,
        value: 42,
    })];
    for index in 0..128 {
        rows.push(spill(Spilling {
            value: Register::R0,
            slot: Slot {
                index: 0xff00 + index,
            },
        }));
    }
    rows.push(restore(Restoring {
        answer: Register::R0,
        slot: Slot { index: 0xff7f },
    }));
    rows.push(Row::returning());
    run(Running {
        records: vec![rows],
        expected: Some(42),
        name: "maximum admitted private storage",
    });
    let mut full = super::Layout::default();
    for index in 0..128 {
        full.offset(Slot { index }).unwrap();
    }
    assert!(full.offset(Slot { index: 128 }).is_err());
    let mut excessive = vec![];
    for index in 0..129 {
        excessive.push(spill(Spilling {
            value: Register::R0,
            slot: Slot { index },
        }));
    }
    excessive.push(Row::returning());
    let input = image(vec![excessive]);
    for architecture in [Cpu::X86_64, Cpu::Aarch64, Cpu::Riscv64] {
        assert!(
            Build {
                container: &input,
                architecture,
                entry: None
            }
            .build()
            .is_err()
        );
    }
}

#[test]
fn guest_memory_and_frame_operations_cannot_alias_private_slots() {
    run(Running {
        records: vec![vec![
            Row {
                opcode: Opcode::Xadd64U8,
                registers: vec![Register::R6, Register::R30],
                suffix: vec![0],
                ..Row::returning()
            },
            constant(Constant {
                register: Register::R0,
                value: VALUE,
            }),
            spill(Spilling {
                value: Register::R0,
                slot: Slot { index: 0 },
            }),
            Row {
                opcode: Opcode::PushFrame,
                ..Row::returning()
            },
            Row {
                opcode: Opcode::StackAlloc32,
                suffix: 32_u32.to_le_bytes().to_vec(),
                ..Row::returning()
            },
            constant(Constant {
                register: Register::R3,
                value: 0,
            }),
            constant(Constant {
                register: Register::R4,
                value: !VALUE,
            }),
            Row {
                opcode: Opcode::XStore64LeO32,
                registers: vec![Register::R4, Register::R3],
                suffix: 0_u32.to_le_bytes().to_vec(),
                ..Row::returning()
            },
            restore(Restoring {
                answer: Register::R2,
                slot: Slot { index: 0 },
            }),
            Row {
                opcode: Opcode::StackFree32,
                suffix: 32_u32.to_le_bytes().to_vec(),
                ..Row::returning()
            },
            Row {
                opcode: Opcode::PopFrame,
                ..Row::returning()
            },
            Row {
                opcode: Opcode::XLoad64LeO32,
                registers: vec![Register::R1, Register::R3],
                suffix: 0_u32.to_le_bytes().to_vec(),
                ..Row::returning()
            },
            constant(Constant {
                register: Register::R4,
                value: !VALUE,
            }),
            Row {
                opcode: Opcode::Xeq64,
                registers: vec![Register::R0, Register::R1, Register::R4],
                ..Row::returning()
            },
            constant(Constant {
                register: Register::R4,
                value: VALUE,
            }),
            Row {
                opcode: Opcode::Xeq64,
                registers: vec![Register::R5, Register::R2, Register::R4],
                ..Row::returning()
            },
            Row {
                opcode: Opcode::XBand64,
                registers: vec![Register::R0, Register::R0, Register::R5],
                ..Row::returning()
            },
            Row {
                opcode: Opcode::Xeq64,
                registers: vec![Register::R5, Register::R30, Register::R6],
                ..Row::returning()
            },
            Row {
                opcode: Opcode::XBand64,
                registers: vec![Register::R0, Register::R0, Register::R5],
                ..Row::returning()
            },
            Row {
                opcode: Opcode::Xadd64U8,
                registers: vec![Register::R0, Register::R0],
                suffix: vec![41],
                ..Row::returning()
            },
            Row::returning(),
        ]],
        expected: Some(42),
        name: "guest memory and frame isolation",
    });
}

#[test]
fn frame_address_tracks_reserved_guest_stack() {
    run(Running {
        records: vec![vec![
            Row {
                opcode: Opcode::PushFrame,
                ..Row::returning()
            },
            Row {
                opcode: Opcode::StackAlloc32,
                suffix: 32_u32.to_le_bytes().to_vec(),
                ..Row::returning()
            },
            Row {
                opcode: Opcode::XmovFp,
                registers: vec![Register::R1],
                ..Row::returning()
            },
            Row {
                opcode: Opcode::Xeq64,
                registers: vec![Register::R0, Register::R1, Register::R30],
                ..Row::returning()
            },
            Row {
                opcode: Opcode::StackFree32,
                suffix: 32_u32.to_le_bytes().to_vec(),
                ..Row::returning()
            },
            Row {
                opcode: Opcode::PopFrame,
                ..Row::returning()
            },
            Row {
                opcode: Opcode::Xadd64U8,
                registers: vec![Register::R0, Register::R0],
                suffix: vec![41],
                ..Row::returning()
            },
            Row::returning(),
        ]],
        expected: Some(42),
        name: "frame address after reservation",
    });
}

#[test]
fn loop_overwrites_and_repeated_restores_keep_invocation_lifetime() {
    run(Running {
        records: vec![vec![
            constant(Constant {
                register: Register::R0,
                value: 0,
            }),
            constant(Constant {
                register: Register::R1,
                value: 42,
            }),
            spill(Spilling {
                value: Register::R0,
                slot: SLOT,
            }),
            restore(Restoring {
                answer: Register::R2,
                slot: SLOT,
            }),
            Row {
                opcode: Opcode::Xadd64U8,
                registers: vec![Register::R0, Register::R2],
                suffix: vec![1],
                ..Row::returning()
            },
            Row {
                opcode: Opcode::Xsub64U8,
                registers: vec![Register::R1, Register::R1],
                suffix: vec![1],
                ..Row::returning()
            },
            Row {
                opcode: Opcode::BrIf,
                ..branch(Branching {
                    condition: Register::R1,
                    target: 2,
                })
            },
            Row::returning(),
        ]],
        expected: Some(42),
        name: "loop replacements",
    });
}

/// Two real native records connected through the machine's indirect-call ABI.
pub(crate) struct IndirectImage {
    pub(crate) bytes: Vec<u8>,
    pub(crate) callee: usize,
}

pub(crate) fn indirect_image() -> IndirectImage {
    use polyasm_format::{
        bank::IntegerFile,
        operands::{self, OpCode},
        register::Banked,
    };
    use polytime_core::{capability::Capabilities, machine::Emitter};
    let register = |register| Banked {
        register,
        file: IntegerFile,
    };
    let mut bytes = vec![0; 4096];
    let mut linear = [0; 256];
    let mut file = vec![0; crate::file::register_file_bytes() / 8];
    let mut landings = [None; 16];
    let mut transfers = [None; 16];
    let mut pending = [None; 16];
    let mut machine = crate::NativeEmitter::create(crate::NativeMachineInput {
        code: &mut bytes,
        capabilities: Capabilities::default(),
        register_file: &mut file,
        landings: &mut landings,
        linear_memory: &mut linear,
        options: crate::NativeMachineOptions::default(),
        pending_relocations: &mut pending,
        waiting_transfers: &mut transfers,
    })
    .unwrap();
    machine.open(0).unwrap();
    for opcode in [
        OpCode::Xconst64(operands::Xconst64 {
            into: register(Register::R0),
            immediate: VALUE as i64,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            value: register(Register::R0),
            slot: SLOT,
        }),
        OpCode::CallIndirect(operands::CallIndirect {
            target: register(Register::R3),
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: register(Register::R0),
            slot: SLOT,
        }),
        OpCode::Ret(operands::Ret {}),
    ] {
        machine.emit(&opcode).unwrap();
    }
    machine.close().unwrap();
    machine.open(1).unwrap();
    for opcode in [
        OpCode::Xconst64(operands::Xconst64 {
            into: register(Register::R0),
            immediate: !VALUE as i64,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            value: register(Register::R0),
            slot: SLOT,
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: register(Register::R2),
            slot: SLOT,
        }),
        OpCode::Bswap16(operands::Bswap16 {
            into: register(Register::R5),
            from: register(Register::R2),
        }),
        OpCode::Bswap16(operands::Bswap16 {
            into: register(Register::R5),
            from: register(Register::R5),
        }),
        OpCode::Ret(operands::Ret {}),
    ] {
        machine.emit(&opcode).unwrap();
    }
    machine.close().unwrap();
    let callee = machine.output().record_offset.unwrap();
    let length = machine.output().current_offset;
    drop(machine);
    bytes.truncate(length);
    IndirectImage { bytes, callee }
}

#[test]
fn private_slots_keep_the_virtual_callee_preserved_bank_contract() {
    let frame =
        polyasm_format::saved::carried(polyasm_format::saved::FrameSave {
            extent_bytes: 32,
            preserved_mask: polyasm_format::saved::naming(Register::R16)
                .unwrap(),
        })
        .unwrap()
        .to_le_bytes()
        .to_vec();
    run(Running {
        records: vec![
            vec![
                constant(Constant {
                    register: Register::R16,
                    value: VALUE,
                }),
                spill(Spilling {
                    value: Register::R16,
                    slot: SLOT,
                }),
                call(1),
                restore(Restoring {
                    answer: Register::R0,
                    slot: SLOT,
                }),
                constant(Constant {
                    register: Register::R3,
                    value: VALUE,
                }),
                Row {
                    opcode: Opcode::Xeq64,
                    registers: vec![Register::R0, Register::R0, Register::R3],
                    ..Row::returning()
                },
                Row {
                    opcode: Opcode::Xeq64,
                    registers: vec![Register::R1, Register::R16, Register::R3],
                    ..Row::returning()
                },
                Row {
                    opcode: Opcode::XBand64,
                    registers: vec![Register::R0, Register::R0, Register::R1],
                    ..Row::returning()
                },
                constant(Constant {
                    register: Register::R3,
                    value: !VALUE,
                }),
                Row {
                    opcode: Opcode::Xeq64,
                    registers: vec![Register::R1, Register::R2, Register::R3],
                    ..Row::returning()
                },
                Row {
                    opcode: Opcode::XBand64,
                    registers: vec![Register::R0, Register::R0, Register::R1],
                    ..Row::returning()
                },
                Row {
                    opcode: Opcode::Xadd64U8,
                    registers: vec![Register::R0, Register::R0],
                    suffix: vec![41],
                    ..Row::returning()
                },
                Row::returning(),
            ],
            vec![
                Row {
                    opcode: Opcode::PushFrameSave,
                    suffix: frame.clone(),
                    ..Row::returning()
                },
                constant(Constant {
                    register: Register::R16,
                    value: !VALUE,
                }),
                spill(Spilling {
                    value: Register::R16,
                    slot: SLOT,
                }),
                call(2),
                restore(Restoring {
                    answer: Register::R2,
                    slot: SLOT,
                }),
                Row {
                    opcode: Opcode::PopFrameRestore,
                    suffix: frame,
                    ..Row::returning()
                },
                Row::returning(),
            ],
            vec![
                constant(Constant {
                    register: Register::R0,
                    value: 7,
                }),
                spill(Spilling {
                    value: Register::R0,
                    slot: SLOT,
                }),
                Row::returning(),
            ],
        ],
        expected: Some(42),
        name: "private slots and preserved virtual bank",
    });
}
