//! Invocation-private values execute through the public bytecode decoder.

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
use polytime_backend_interpret::{
    Calling, Environment, InterpretBackend, InterpretOptions, Reach,
};
use polytime_backend_jit::analysis::{Bodies, ShapeOptions};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    packet::{
        Context, ContextAddress, Identity, Lookup, Storage, StorageAddress,
        StorageOffset,
    },
};

const VALUE: u64 = 0xfedc_ba98_7654_3210;
const SLOT: Slot = Slot { index: 0xffff };
const DATA: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 42];
const CONTEXT: u64 = 0x8123_4567_89ab_cdef;
const STORAGE: u64 = 0xf000_0000_8000_0000;

struct Lent {
    registers: [u64; Register::WIDTH],
    memory: [u8; 256],
    packet_bytes: usize,
}

impl Default for Lent {
    fn default() -> Self {
        let mut registers = [0; Register::WIDTH];
        registers[usize::from(Register::R6.number())] = CONTEXT;
        Self {
            registers,
            memory: [0; 256],
            packet_bytes: DATA.len(),
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: 256,
                stack_base: 128,
                stack_bytes: 128,
                max_access_bytes: 8,
                read_only_bytes: 0,
            },
            ..Default::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.memory
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        panic!("private storage cannot call a host helper")
    }

    fn packet(&mut self, lookup: Lookup) -> Option<Context<'_>> {
        (lookup.address.value == CONTEXT).then_some(Context {
            identity: Identity { value: 1 },
            address: ContextAddress { value: CONTEXT },
            storage: Storage {
                address: StorageAddress { value: STORAGE },
                bytes: &DATA[..self.packet_bytes],
            },
            data_start: StorageOffset { bytes: 0 },
            network_start: StorageOffset { bytes: 0 },
            mac_start: None,
            fragments: &[],
        })
    }
}

/// A wire fixture names registers with the ISA enum before encoding bytes.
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
fn image(records: Vec<Vec<Row>>) -> Bodies {
    let mut image = Image::empty(Some(0));
    for (ordinal, rows) in records.into_iter().enumerate() {
        let mut pc = 0_u32;
        let starts: Vec<_> = rows
            .iter()
            .map(|row| {
                let start = pc;
                pc += (2 + row.registers.len() + row.suffix.len()) as u32;
                start
            })
            .collect();
        let instructions: Vec<_> = rows
            .iter()
            .enumerate()
            .map(|(index, row)| {
                let mut operands: Vec<_> = row
                    .registers
                    .iter()
                    .map(|register| register.number())
                    .collect();
                operands.extend_from_slice(&row.suffix);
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
                    kind: RelocationKind::PcRelative32,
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
    Bodies::open(&bytes).unwrap()
}
struct Execution<'a> {
    bodies: &'a Bodies,
    environment: &'a mut Lent,
    shape: ShapeOptions,
}
fn execute(
    execution: Execution<'_>,
) -> Result<polytime_backend_interpret::Ran> {
    InterpretBackend::new(InterpretOptions {
        shape: execution.shape,
        ..Default::default()
    })
    .perform(execution.bodies, Reach::Loaded, execution.environment)
}

#[test]
fn every_register_alias_keeps_all_bits_and_does_not_touch_guest_memory() {
    for source in Register::EVERY {
        for answer in Register::EVERY {
            let bodies = image(vec![vec![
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
                    value: 0,
                }),
                restore(Restoring { answer, slot: SLOT }),
                Row::returning(),
            ]]);
            for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                let mut environment = Lent::default();
                environment.memory.fill(0xa5);
                execute(Execution {
                    bodies: &bodies,
                    environment: &mut environment,
                    shape,
                })
                .unwrap();
                assert_eq!(
                    environment.registers[usize::from(answer.number())],
                    VALUE
                );
                assert_eq!(environment.memory, [0xa5; 256]);
            }
        }
    }
}

#[test]
fn all_slot_identity_bits_and_repeated_restores_are_independent() {
    let identities = [0, 255, 256, 0x8000, 0xffff];
    let mut rows = vec![];
    for index in identities {
        rows.push(constant(Constant {
            register: Register::R4,
            value: VALUE ^ u64::from(index),
        }));
        rows.push(spill(Spilling {
            value: Register::R4,
            slot: Slot { index },
        }));
    }
    for (ordinal, index) in identities.into_iter().enumerate() {
        rows.push(restore(Restoring {
            answer: Register::EVERY[ordinal],
            slot: Slot { index },
        }));
        rows.push(restore(Restoring {
            answer: Register::R9,
            slot: Slot { index },
        }));
    }
    rows.push(Row::returning());
    let bodies = image(vec![rows]);
    let mut environment = Lent::default();
    execute(Execution {
        bodies: &bodies,
        environment: &mut environment,
        shape: ShapeOptions::default(),
    })
    .unwrap();
    for (ordinal, index) in identities.into_iter().enumerate() {
        assert_eq!(environment.registers[ordinal], VALUE ^ u64::from(index));
    }
}

#[test]
fn private_slots_are_fresh_per_call_and_caller_values_return_intact() {
    for indirect in [false, true] {
        let invocation = if indirect {
            Row {
                opcode: Opcode::CallIndirect,
                registers: vec![Register::R3],
                ..Row::returning()
            }
        } else {
            call(1)
        };
        let bodies = image(vec![
            vec![
                constant(Constant {
                    register: Register::R0,
                    value: VALUE,
                }),
                spill(Spilling {
                    value: Register::R0,
                    slot: SLOT,
                }),
                Row {
                    opcode: Opcode::Nop,
                    ..Row::returning()
                },
                invocation,
                restore(Restoring {
                    answer: Register::R0,
                    slot: SLOT,
                }),
                Row::returning(),
            ],
            vec![
                constant(Constant {
                    register: Register::R0,
                    value: 17,
                }),
                spill(Spilling {
                    value: Register::R0,
                    slot: SLOT,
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
                    value: 29,
                }),
                spill(Spilling {
                    value: Register::R0,
                    slot: SLOT,
                }),
                Row::returning(),
            ],
        ]);
        for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
            let mut environment = Lent::default();
            environment.registers[3] = u64::from(bodies.bodies()[1].pc);
            let ran = execute(Execution {
                bodies: &bodies,
                environment: &mut environment,
                shape,
            })
            .unwrap();
            assert_eq!(environment.registers[0], VALUE);
            assert_eq!(environment.registers[1], 17);
            assert_eq!(ran.depth, 2);
        }
    }
    let bodies = image(vec![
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
    ]);
    assert!(
        execute(Execution {
            bodies: &bodies,
            environment: &mut Lent::default(),
            shape: ShapeOptions::default()
        })
        .is_err()
    );
}

#[test]
fn undefined_paths_and_repeated_invocations_cannot_reuse_old_storage() {
    let bodies = image(vec![vec![
        branch(Branching {
            condition: Register::R0,
            target: 2,
        }),
        spill(Spilling {
            value: Register::R2,
            slot: SLOT,
        }),
        restore(Restoring {
            answer: Register::R1,
            slot: SLOT,
        }),
        Row::returning(),
    ]]);
    for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
        let mut environment = Lent::default();
        environment.registers[0] = 1;
        environment.registers[2] = VALUE;
        execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape: shape.clone(),
        })
        .unwrap();
        assert_eq!(environment.registers[1], VALUE);
        environment.registers[0] = 0;
        assert!(
            execute(Execution {
                bodies: &bodies,
                environment: &mut environment,
                shape
            })
            .is_err()
        );
    }
}

#[test]
fn recursion_and_guest_frame_changes_preserve_invocation_storage() {
    let bodies = image(vec![
        vec![
            constant(Constant {
                register: Register::R0,
                value: 4,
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
                target: 7,
            }),
            Row {
                opcode: Opcode::StackAlloc32,
                suffix: 16_u32.to_le_bytes().to_vec(),
                ..Row::returning()
            },
            Row {
                opcode: Opcode::Xsub64U8,
                registers: vec![Register::R0, Register::R0],
                suffix: vec![1],
                ..Row::returning()
            },
            call(1),
            Row {
                opcode: Opcode::StackFree32,
                suffix: 16_u32.to_le_bytes().to_vec(),
                ..Row::returning()
            },
            restore(Restoring {
                answer: Register::R0,
                slot: SLOT,
            }),
            Row::returning(),
        ],
    ]);
    for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
        let mut environment = Lent::default();
        let ran = execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape,
        })
        .unwrap();
        assert_eq!(ran.depth, 5);
        assert_eq!(environment.registers[0], 4);
        assert_eq!(
            environment.registers[usize::from(
                polyasm_format::executable::STACK_POINTER.number()
            )],
            256
        );
    }
}

fn boundaries() -> Vec<Row> {
    vec![
        Row {
            opcode: Opcode::PacketDataStart,
            registers: vec![Register::R1, Register::R6],
            ..Row::returning()
        },
        Row {
            opcode: Opcode::PacketDataEnd,
            registers: vec![Register::R2, Register::R6],
            ..Row::returning()
        },
    ]
}
fn predicate() -> Row {
    Row {
        opcode: Opcode::PacketDataRange,
        registers: vec![Register::R0, Register::R1, Register::R2],
        suffix: 8_u32.to_le_bytes().to_vec(),
        ..Row::returning()
    }
}
fn packet_read() -> Row {
    Row {
        opcode: Opcode::XLoad8U32O64,
        registers: vec![Register::R0, Register::R1],
        suffix: 7_i32.to_le_bytes().to_vec(),
        ..Row::returning()
    }
}

#[test]
fn stored_original_boundaries_and_boolean_keep_true_and_false_execution_paths()
{
    for before_check in [false, true] {
        let mut rows = boundaries();
        if !before_check {
            rows.push(predicate());
        }
        rows.push(spill(Spilling {
            value: Register::R1,
            slot: Slot { index: 0 },
        }));
        rows.push(spill(Spilling {
            value: Register::R2,
            slot: Slot { index: 1 },
        }));
        if before_check {
            rows.push(predicate());
        }
        rows.push(spill(Spilling {
            value: Register::R0,
            slot: Slot { index: 2 },
        }));
        rows.push(constant(Constant {
            register: Register::R1,
            value: 0,
        }));
        rows.push(constant(Constant {
            register: Register::R2,
            value: 0,
        }));
        rows.push(constant(Constant {
            register: Register::R0,
            value: 0,
        }));
        rows.push(restore(Restoring {
            answer: Register::R1,
            slot: Slot { index: 0 },
        }));
        rows.push(restore(Restoring {
            answer: Register::R2,
            slot: Slot { index: 1 },
        }));
        rows.push(restore(Restoring {
            answer: Register::R0,
            slot: Slot { index: 2 },
        }));
        rows.push(call(1));
        rows.push(Row::returning());
        let bodies = image(vec![
            rows,
            vec![
                branch(Branching {
                    condition: Register::R0,
                    target: 3,
                }),
                packet_read(),
                Row::returning(),
                constant(Constant {
                    register: Register::R0,
                    value: 1,
                }),
                Row::returning(),
            ],
        ]);
        for packet_bytes in [0, 7, 8] {
            for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                let mut environment = Lent {
                    packet_bytes,
                    ..Default::default()
                };
                execute(Execution {
                    bodies: &bodies,
                    environment: &mut environment,
                    shape,
                })
                .unwrap();
                assert_eq!(
                    environment.registers[0],
                    if packet_bytes == 8 { 42 } else { 1 }
                );
            }
        }
    }
}

#[test]
fn replacing_a_slot_destroys_the_old_pointer_and_cannot_forge_success() {
    for reload in [false, true] {
        for before_check in [false, true] {
            let mut rows = boundaries();
            if before_check {
                rows.push(predicate());
            }
            rows.push(spill(Spilling {
                value: Register::R1,
                slot: SLOT,
            }));
            if reload {
                rows.push(Row {
                    opcode: Opcode::PacketDataStart,
                    registers: vec![Register::R1, Register::R6],
                    ..Row::returning()
                });
            } else {
                rows.push(constant(Constant {
                    register: Register::R1,
                    value: STORAGE,
                }));
            }
            rows.push(spill(Spilling {
                value: Register::R1,
                slot: SLOT,
            }));
            rows.push(restore(Restoring {
                answer: Register::R1,
                slot: SLOT,
            }));
            rows.push(packet_read());
            rows.push(Row::returning());
            let bodies = image(vec![rows]);
            assert!(
                execute(Execution {
                    bodies: &bodies,
                    environment: &mut Lent::default(),
                    shape: ShapeOptions::default()
                })
                .is_err()
            );
        }
    }
    let mut rows = boundaries();
    rows.push(predicate());
    rows.push(spill(Spilling {
        value: Register::R0,
        slot: SLOT,
    }));
    rows.push(constant(Constant {
        register: Register::R0,
        value: 1,
    }));
    rows.push(spill(Spilling {
        value: Register::R0,
        slot: SLOT,
    }));
    rows.push(restore(Restoring {
        answer: Register::R0,
        slot: SLOT,
    }));
    rows.push(packet_read());
    rows.push(Row::returning());
    let bodies = image(vec![rows]);
    let mut environment = Lent {
        packet_bytes: 7,
        ..Default::default()
    };
    assert!(
        execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape: ShapeOptions::default()
        })
        .is_err()
    );
}

#[test]
fn loop_initialization_follows_the_executed_path_and_updates_the_snapshot() {
    let bodies = image(vec![vec![
        branch(Branching {
            condition: Register::R0,
            target: 5,
        }),
        spill(Spilling {
            value: Register::R0,
            slot: SLOT,
        }),
        Row {
            opcode: Opcode::Xsub64U8,
            registers: vec![Register::R0, Register::R0],
            suffix: vec![1],
            ..Row::returning()
        },
        branch(Branching {
            condition: Register::R0,
            target: 5,
        }),
        Row {
            opcode: Opcode::Jump,
            suffix: vec![0; 4],
            branch: Some(1),
            ..Row::returning()
        },
        restore(Restoring {
            answer: Register::R1,
            slot: SLOT,
        }),
        Row::returning(),
    ]]);
    for count in [0, 1, 7] {
        for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
            let mut environment = Lent::default();
            environment.registers[0] = count;
            let result = execute(Execution {
                bodies: &bodies,
                environment: &mut environment,
                shape,
            });
            if count == 0 {
                assert!(result.is_err());
            } else {
                result.unwrap();
                assert_eq!(environment.registers[1], 1);
            }
        }
    }
}

#[test]
fn diamond_predecessors_preserve_their_own_reaching_slot_value() {
    let bodies = image(vec![vec![
        branch(Branching {
            condition: Register::R0,
            target: 3,
        }),
        spill(Spilling {
            value: Register::R1,
            slot: SLOT,
        }),
        Row {
            opcode: Opcode::Jump,
            suffix: vec![0; 4],
            branch: Some(4),
            ..Row::returning()
        },
        spill(Spilling {
            value: Register::R2,
            slot: SLOT,
        }),
        restore(Restoring {
            answer: Register::R0,
            slot: SLOT,
        }),
        Row::returning(),
    ]]);
    for condition in [0, 1] {
        for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
            let mut environment = Lent::default();
            environment.registers[0] = condition;
            environment.registers[1] = VALUE;
            environment.registers[2] = !VALUE;
            execute(Execution {
                bodies: &bodies,
                environment: &mut environment,
                shape,
            })
            .unwrap();
            assert_eq!(
                environment.registers[0],
                if condition == 0 { !VALUE } else { VALUE }
            );
        }
    }
}

#[test]
fn guest_frame_reservation_does_not_reset_private_slots() {
    let bodies = image(vec![vec![
        constant(Constant {
            register: Register::R0,
            value: VALUE,
        }),
        spill(Spilling {
            value: Register::R0,
            slot: SLOT,
        }),
        Row {
            opcode: Opcode::PushFrame,
            ..Row::returning()
        },
        Row {
            opcode: Opcode::StackAlloc32,
            suffix: 16_u32.to_le_bytes().to_vec(),
            ..Row::returning()
        },
        restore(Restoring {
            answer: Register::R2,
            slot: SLOT,
        }),
        constant(Constant {
            register: Register::R0,
            value: !VALUE,
        }),
        spill(Spilling {
            value: Register::R0,
            slot: SLOT,
        }),
        Row {
            opcode: Opcode::StackFree32,
            suffix: 16_u32.to_le_bytes().to_vec(),
            ..Row::returning()
        },
        Row {
            opcode: Opcode::PopFrame,
            ..Row::returning()
        },
        restore(Restoring {
            answer: Register::R0,
            slot: SLOT,
        }),
        Row::returning(),
    ]]);
    for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
        let mut environment = Lent::default();
        execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape,
        })
        .unwrap();
        assert_eq!(environment.registers[0], !VALUE);
        assert_eq!(environment.registers[2], VALUE);
        assert_eq!(
            environment.registers[usize::from(
                polyasm_format::executable::STACK_POINTER.number()
            )],
            256
        );
    }
}

#[test]
fn a_reloaded_boundary_check_cannot_refine_an_unrelated_saved_pointer() {
    let mut rows = boundaries();
    rows.push(spill(Spilling {
        value: Register::R1,
        slot: SLOT,
    }));
    rows.push(Row {
        opcode: Opcode::PacketDataStart,
        registers: vec![Register::R1, Register::R6],
        ..Row::returning()
    });
    rows.push(predicate());
    rows.push(restore(Restoring {
        answer: Register::R1,
        slot: SLOT,
    }));
    rows.push(packet_read());
    rows.push(Row::returning());
    let bodies = image(vec![rows]);
    for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
        assert!(
            execute(Execution {
                bodies: &bodies,
                environment: &mut Lent::default(),
                shape
            })
            .is_err()
        );
    }
}

#[test]
fn a_context_token_survives_private_storage_without_truncation() {
    let mut rows = vec![
        spill(Spilling {
            value: Register::R6,
            slot: SLOT,
        }),
        constant(Constant {
            register: Register::R6,
            value: 0,
        }),
        restore(Restoring {
            answer: Register::R6,
            slot: SLOT,
        }),
    ];
    rows.extend(boundaries());
    rows.push(predicate());
    rows.push(packet_read());
    rows.push(Row::returning());
    let bodies = image(vec![rows]);
    for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
        let mut environment = Lent::default();
        execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape,
        })
        .unwrap();
        assert_eq!(environment.registers[0], 42);
    }
}

#[test]
fn guest_addressable_packet_values_keep_their_existing_provenance() {
    let mut rows = boundaries();
    rows.push(constant(Constant {
        register: Register::R7,
        value: 16,
    }));
    rows.push(Row {
        opcode: Opcode::XStore64LeO64,
        registers: vec![Register::R7],
        suffix: [0_i32.to_le_bytes().as_slice(), &[Register::R1.number()]]
            .concat(),
        ..Row::returning()
    });
    rows.push(constant(Constant {
        register: Register::R1,
        value: 0,
    }));
    rows.push(Row {
        opcode: Opcode::XLoad64LeO64,
        registers: vec![Register::R1, Register::R7],
        suffix: 0_i32.to_le_bytes().to_vec(),
        ..Row::returning()
    });
    rows.push(predicate());
    rows.push(Row {
        opcode: Opcode::XStore64LeO64,
        registers: vec![Register::R7],
        suffix: [8_i32.to_le_bytes().as_slice(), &[Register::R0.number()]]
            .concat(),
        ..Row::returning()
    });
    rows.push(Row {
        opcode: Opcode::XLoad64LeO64,
        registers: vec![Register::R0, Register::R7],
        suffix: 8_i32.to_le_bytes().to_vec(),
        ..Row::returning()
    });
    rows.push(branch(Branching {
        condition: Register::R0,
        target: 12,
    }));
    rows.push(packet_read());
    rows.push(Row::returning());
    rows.push(constant(Constant {
        register: Register::R0,
        value: 1,
    }));
    rows.push(Row::returning());
    let bodies = image(vec![rows]);
    for packet_bytes in [0, 7, 8] {
        for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
            let mut environment = Lent {
                packet_bytes,
                ..Default::default()
            };
            execute(Execution {
                bodies: &bodies,
                environment: &mut environment,
                shape: shape.clone(),
            })
            .unwrap_or_else(|error| {
                panic!("packet_bytes={packet_bytes}, shape={shape:?}: {error}")
            });
            assert_eq!(
                environment.registers[0],
                if packet_bytes == 8 { 42 } else { 1 }
            );
        }
    }
}

#[test]
fn restored_packet_arguments_are_captured_before_overlapping_call_destinations()
{
    let mut rows = boundaries();
    rows.push(spill(Spilling {
        value: Register::R1,
        slot: SLOT,
    }));
    rows.push(restore(Restoring {
        answer: Register::R0,
        slot: SLOT,
    }));
    rows.push(Row {
        opcode: Opcode::Xmov,
        registers: vec![Register::R1, Register::R2],
        ..Row::returning()
    });
    rows.push(Row {
        opcode: Opcode::Call2,
        registers: vec![Register::R1, Register::R0],
        suffix: vec![0; 4],
        call: Some(1),
        ..Row::returning()
    });
    rows.push(Row::returning());
    let bodies = image(vec![
        rows,
        vec![
            Row {
                opcode: Opcode::PacketDataRange,
                registers: vec![Register::R3, Register::R1, Register::R0],
                suffix: 8_u32.to_le_bytes().to_vec(),
                ..Row::returning()
            },
            packet_read(),
            Row::returning(),
        ],
    ]);
    for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
        let mut environment = Lent::default();
        execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape,
        })
        .unwrap();
        assert_eq!(environment.registers[0], 42);
    }
}

#[test]
fn a_whole_program_packet_abort_discards_each_invocations_private_slots() {
    let bodies = image(vec![
        vec![
            branch(Branching {
                condition: Register::R3,
                target: 3,
            }),
            spill(Spilling {
                value: Register::R4,
                slot: SLOT,
            }),
            call(1),
            restore(Restoring {
                answer: Register::R0,
                slot: SLOT,
            }),
            Row::returning(),
        ],
        vec![
            spill(Spilling {
                value: Register::R4,
                slot: SLOT,
            }),
            Row {
                opcode: Opcode::PacketDataLoad8Abs,
                registers: vec![Register::R0, Register::R6],
                suffix: 8_i32.to_le_bytes().to_vec(),
                ..Row::returning()
            },
            Row::returning(),
        ],
    ]);
    for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
        let mut environment = Lent::default();
        environment.registers[3] = 1;
        environment.registers[4] = VALUE;
        let ran = execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape: shape.clone(),
        })
        .unwrap();
        assert_eq!(ran.depth, 1);
        assert_eq!(environment.registers[0], 0);
        environment.registers[3] = 0;
        assert!(
            execute(Execution {
                bodies: &bodies,
                environment: &mut environment,
                shape
            })
            .is_err()
        );
    }
}

#[test]
fn guest_writes_cannot_address_a_private_slot_with_the_same_numeric_identity() {
    let slot = Slot { index: 16 };
    let bodies = image(vec![vec![
        constant(Constant {
            register: Register::R0,
            value: VALUE,
        }),
        spill(Spilling {
            value: Register::R0,
            slot,
        }),
        constant(Constant {
            register: Register::R7,
            value: u64::from(slot.index),
        }),
        constant(Constant {
            register: Register::R2,
            value: !VALUE,
        }),
        Row {
            opcode: Opcode::XStore64LeO64,
            registers: vec![Register::R7],
            suffix: [0_i32.to_le_bytes().as_slice(), &[Register::R2.number()]]
                .concat(),
            ..Row::returning()
        },
        restore(Restoring {
            answer: Register::R0,
            slot,
        }),
        Row::returning(),
    ]]);
    for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
        let mut environment = Lent::default();
        execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape,
        })
        .unwrap();
        assert_eq!(environment.registers[0], VALUE);
        assert_eq!(&environment.memory[16..24], &(!VALUE).to_le_bytes());
    }
}
