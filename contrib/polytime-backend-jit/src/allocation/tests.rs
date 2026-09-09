use super::*;
use polyasm_format::{
    bank::IntegerFile,
    ir::{Record as IrRecord, Site},
    operands::{self as op, OpCode},
    register::Banked,
};

struct Fixture {
    records: Vec<Vec<OpCode<'static>>>,
}
impl Program for Fixture {
    fn entry(&self) -> Option<u32> {
        Some(0)
    }

    fn records(&self) -> u32 {
        self.records.len() as u32
    }

    fn record(&self, ordinal: u32) -> Option<IrRecord> {
        self.records.get(ordinal as usize).map(|steps| IrRecord {
            ordinal,
            steps: steps.len() as u32,
            pc: ordinal * 1000,
            code_size: 1000,
            answers: Some(1),
        })
    }

    fn record_name(&self, _: u32) -> &str {
        "fixture"
    }

    fn length(&self, record: u32) -> u32 {
        self.records[record as usize].len() as u32
    }

    fn at(&self, site: Site) -> Option<OpCode<'_>> {
        self.records
            .get(site.record as usize)?
            .get(site.index as usize)
            .copied()
    }

    fn callee(&self, site: Site) -> Option<u32> {
        match self.at(site)? {
            OpCode::Call(call) => Some(call.record),
            OpCode::Call1(call) => Some(call.record),
            OpCode::Call2(call) => Some(call.record),
            OpCode::Call3(call) => Some(call.record),
            OpCode::Call4(call) => Some(call.record),
            _ => None,
        }
    }

    fn counter(&self, site: Site) -> Option<u32> {
        Some(site.record * 1000 + site.index)
    }

    fn replace(
        &mut self,
        _: Site,
        _: &OpCode<'_>,
    ) -> polyasm_format::result::Result<()> {
        panic!("read-only fixture")
    }

    fn constants(&self) -> &[u8] {
        &[]
    }

    fn stage(
        &mut self,
        _: Site,
        _: &OpCode<'_>,
    ) -> polyasm_format::result::Result<()> {
        panic!("read-only fixture")
    }

    fn commit(&mut self) -> polyasm_format::result::Result<()> {
        panic!("read-only fixture")
    }
}
fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}
const RET: OpCode<'static> = OpCode::Ret(op::Ret {});

struct Executing<'a> {
    program: &'a dyn Program,
    record: u32,
    registers: &'a mut [u64; Register::WIDTH],
    fuel: &'a mut usize,
}
/// This small instruction interpreter is independent of the allocator's CFG,
/// coloring and rewriting. Each recursive call has fresh private storage.
fn execute(named: Executing<'_>) {
    let Executing {
        program,
        record,
        registers,
        fuel,
    } = named;
    let mut slots = alloc::collections::BTreeMap::new();
    let mut saved = Vec::new();
    let mut position = 0;
    loop {
        assert!(*fuel > 0, "allocated control flow did not terminate");
        *fuel -= 1;
        let row = program
            .at(Site {
                record,
                index: position,
            })
            .expect("instruction exists");
        position += 1;
        let mut target = None;
        match row {
            OpCode::Xconst64(row) => {
                registers[row.into.register.number() as usize] =
                    row.immediate as u64
            }
            OpCode::Xmov(row) => {
                registers[row.into.register.number() as usize] =
                    registers[row.from.register.number() as usize]
            }
            OpCode::Xadd64(row) => {
                registers[row.into.register.number() as usize] = registers
                    [row.lhs.register.number() as usize]
                    .wrapping_add(registers[row.rhs.register.number() as usize])
            }
            OpCode::XMul64(row) => {
                registers[row.into.register.number() as usize] = registers
                    [row.lhs.register.number() as usize]
                    .wrapping_mul(registers[row.rhs.register.number() as usize])
            }
            OpCode::Xadd32U32(row) => {
                registers[row.into.register.number() as usize] = u64::from(
                    (registers[row.from.register.number() as usize] as u32)
                        .wrapping_add(row.immediate),
                )
            }
            OpCode::Bswap16(row) => {
                let source = registers[row.from.register.number() as usize];
                registers[row.into.register.number() as usize] =
                    ((source & 0xff) << 8) | ((source >> 8) & 0xff);
            }
            OpCode::XSpill64(row) => {
                slots.insert(
                    row.slot.index,
                    registers[row.value.register.number() as usize],
                );
            }
            OpCode::XRestore64(row) => {
                registers[row.answer.register.number() as usize] = *slots
                    .get(&row.slot.index)
                    .expect("slot was initialized in this invocation")
            }
            OpCode::Jump(row) => target = Some(row.target),
            OpCode::BrIfXeq64I8(row) => {
                if registers[row.lhs.register.number() as usize]
                    == u64::from(row.rhs)
                {
                    target = Some(row.target);
                }
            }
            OpCode::BrIfXneq32I32(row) => {
                if registers[row.lhs.register.number() as usize] as u32
                    != row.rhs
                {
                    target = Some(row.target);
                }
            }
            OpCode::XaddBrIfXneq32I32(row) => {
                let index = row.lhs.register.number() as usize;
                registers[index] = u64::from(
                    (registers[index] as u32).wrapping_add(row.by as u32),
                );
                if registers[index] as u32 != row.rhs {
                    target = Some(row.landing);
                }
            }
            OpCode::XaddBrIfXneq64I32(row) => {
                let index = row.lhs.register.number() as usize;
                registers[index] = registers[index].wrapping_add(row.by as u64);
                if registers[index] != row.rhs as i32 as i64 as u64 {
                    target = Some(row.landing);
                }
            }
            OpCode::BrTable32(row) => {
                target = row.arms
                    [registers[row.index.register.number() as usize] as usize]
            }
            OpCode::PushFrameSave(row) => {
                let values = polyasm_format::saved::banked(row.preserved)
                    .unwrap()
                    .iter()
                    .map(|register| {
                        (register, registers[register.number() as usize])
                    })
                    .collect::<Vec<_>>();
                saved.push(values);
            }
            OpCode::PopFrameRestore(_) => {
                for (register, value) in saved.pop().unwrap() {
                    registers[register.number() as usize] = value;
                }
            }
            OpCode::Call(row) => execute(Executing {
                program,
                record: row.record,
                registers,
                fuel,
            }),
            OpCode::Call1(row) => {
                let argument =
                    registers[row.argument0.register.number() as usize];
                registers[0] = argument;
                execute(Executing {
                    program,
                    record: row.record,
                    registers,
                    fuel,
                });
            }
            OpCode::Call2(row) => {
                let arguments = [
                    registers[row.argument0.register.number() as usize],
                    registers[row.argument1.register.number() as usize],
                ];
                registers[..2].copy_from_slice(&arguments);
                execute(Executing {
                    program,
                    record: row.record,
                    registers,
                    fuel,
                });
            }
            OpCode::Ret(_) => return,
            OpCode::Nop(_) => {}
            other => {
                panic!("the independent fixture interpreter has no {other:?}")
            }
        }
        if let Some(target) = target {
            position = target;
        }
    }
}
struct Checking<'a> {
    fixture: &'a Fixture,
    input: u64,
    expected: u64,
}
fn check(named: Checking<'_>) -> Vec<Allocated> {
    let Checking {
        fixture,
        input,
        expected,
    } = named;
    let mut reference = [0; Register::WIDTH];
    reference[0] = input;
    execute(Executing {
        program: fixture,
        record: 0,
        registers: &mut reference,
        fuel: &mut 100_000,
    });
    assert_eq!(reference[0], expected);
    [Target::LinuxEbpf, Target::IndependentBpf]
        .into_iter()
        .map(|target| {
            let allocated = allocate(Allocating {
                program: fixture,
                target,
                entry: 0,
            })
            .unwrap();
            let mut registers = [0; Register::WIDTH];
            for input_binding in &allocated.records[0].inputs {
                assert_eq!(input_binding.value, Register::R0);
                registers[input_binding.register.number() as usize] = input;
            }
            execute(Executing {
                program: &allocated.program,
                record: 0,
                registers: &mut registers,
                fuel: &mut 100_000,
            });
            assert_eq!(registers[0], expected, "{target:?}");
            for body in allocated.program.bodies() {
                for step in allocated.program.window(body) {
                    for (bank, register) in
                        step.opcode.banks().slots().iter().zip(step.regs)
                    {
                        if *bank == Some(Bank::Integer) {
                            assert!(
                                target.registers().contains(&register.unwrap())
                            );
                        }
                    }
                }
            }
            allocated
        })
        .collect()
}

#[test]
fn high_names_with_low_live_pressure_only_rename() {
    let fixture = Fixture {
        records: vec![vec![
            OpCode::Xconst64(op::Xconst64 {
                into: integer(Register::R31),
                immediate: 0x1234_5678_9876_5432,
            }),
            OpCode::Xmov(op::Xmov {
                into: integer(Register::R0),
                from: integer(Register::R31),
            }),
            RET,
        ]],
    };
    for allocated in check(Checking {
        fixture: &fixture,
        input: 0,
        expected: 0x1234_5678_9876_5432,
    }) {
        assert_eq!(allocated.records[0].spills, 0);
        assert_eq!(allocated.records[0].restores, 0);
        assert!(allocated.records[0].renamed_values > 0);
    }
}

fn pressure() -> Vec<OpCode<'static>> {
    Register::EVERY[1..=14]
        .iter()
        .map(|register| {
            OpCode::Xconst64(op::Xconst64 {
                into: integer(*register),
                immediate: 0x1000_0000_0000_0000 + i64::from(register.number()),
            })
        })
        .collect()
}
fn sum() -> Vec<OpCode<'static>> {
    Register::EVERY[1..=14]
        .iter()
        .map(|register| {
            OpCode::Xadd64(op::Xadd64 {
                into: integer(Register::R0),
                lhs: integer(Register::R0),
                rhs: integer(*register),
            })
        })
        .collect()
}
const TOTAL: u64 = 0xe000_0000_0000_0069;

#[test]
fn excess_pressure_spills_complete_values_and_preserves_diamond_edges() {
    let mut steps = pressure();
    steps.push(OpCode::BrIfXeq64I8(op::BrIfXeq64I8 {
        lhs: integer(Register::R0),
        rhs: 0,
        target: 17,
    }));
    steps.push(OpCode::Xconst64(op::Xconst64 {
        into: integer(Register::R0),
        immediate: 7,
    }));
    steps.push(OpCode::Jump(op::Jump { target: 18 }));
    steps.push(OpCode::Xconst64(op::Xconst64 {
        into: integer(Register::R0),
        immediate: 11,
    }));
    steps.extend(sum());
    steps.push(RET);
    let fixture = Fixture {
        records: vec![steps],
    };
    for input in [0, 1] {
        for allocated in check(Checking {
            fixture: &fixture,
            input,
            expected: TOTAL + if input == 0 { 11 } else { 7 },
        }) {
            assert!(allocated.records[0].peak_live_values > 9);
            assert!(allocated.records[0].spilled_values > 0);
            assert!(
                allocated.records[0].spills > 0
                    && allocated.records[0].restores > 0
            );
        }
    }
}

#[test]
fn loops_keep_private_values_initialized_on_backedges() {
    let mut steps = pressure();
    steps.push(OpCode::Xconst64(op::Xconst64 {
        into: integer(Register::R0),
        immediate: 0,
    }));
    let header = steps.len() as u32;
    steps.push(OpCode::Xadd32U32(op::Xadd32U32 {
        into: integer(Register::R0),
        from: integer(Register::R0),
        immediate: 1,
    }));
    steps.push(OpCode::BrIfXneq32I32(op::BrIfXneq32I32 {
        lhs: integer(Register::R0),
        rhs: 9,
        target: header,
    }));
    steps.extend(sum());
    steps.push(RET);
    check(Checking {
        fixture: &Fixture {
            records: vec![steps],
        },
        input: 0,
        expected: TOTAL + 9,
    });
}

#[test]
fn overlapping_arguments_nested_calls_and_virtual_saved_bank_survive() {
    let preserved = polyasm_format::saved::naming(Register::R24).unwrap();
    let fixture = Fixture {
        records: vec![
            vec![
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R24),
                    immediate: 0x1234_5678_0000_0000,
                }),
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 3,
                }),
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R1),
                    immediate: 7,
                }),
                OpCode::Call2(op::Call2 {
                    argument0: integer(Register::R1),
                    argument1: integer(Register::R0),
                    record: 1,
                }),
                OpCode::Xadd64(op::Xadd64 {
                    into: integer(Register::R0),
                    lhs: integer(Register::R0),
                    rhs: integer(Register::R24),
                }),
                RET,
            ],
            vec![
                OpCode::PushFrameSave(op::PushFrameSave {
                    extent: core::num::NonZeroU32::new(8),
                    preserved,
                }),
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R24),
                    immediate: 13,
                }),
                OpCode::XMul64(op::XMul64 {
                    into: integer(Register::R0),
                    lhs: integer(Register::R0),
                    rhs: integer(Register::R24),
                }),
                OpCode::Xadd64(op::Xadd64 {
                    into: integer(Register::R0),
                    lhs: integer(Register::R0),
                    rhs: integer(Register::R1),
                }),
                OpCode::Call1(op::Call1 {
                    argument0: integer(Register::R0),
                    record: 2,
                }),
                OpCode::PopFrameRestore(op::PopFrameRestore {
                    extent: core::num::NonZeroU32::new(8),
                    preserved,
                }),
                RET,
            ],
            vec![
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R13),
                    immediate: 2,
                }),
                OpCode::XMul64(op::XMul64 {
                    into: integer(Register::R0),
                    lhs: integer(Register::R0),
                    rhs: integer(Register::R13),
                }),
                RET,
            ],
        ],
    };
    check(Checking {
        fixture: &fixture,
        input: 0,
        expected: 0x1234_5678_0000_0000 + 188,
    });
}

#[test]
fn reused_explicit_slot_identity_is_private_to_each_invocation() {
    let slot = Slot { index: u16::MAX };
    let fixture = Fixture {
        records: vec![
            vec![
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R12),
                    immediate: 0x1122_3344_5566_7788,
                }),
                OpCode::XSpill64(op::XSpill64 {
                    slot,
                    value: integer(Register::R12),
                }),
                OpCode::Call(op::Call { record: 1 }),
                OpCode::XRestore64(op::XRestore64 {
                    slot,
                    answer: integer(Register::R0),
                }),
                RET,
            ],
            vec![
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 42,
                }),
                OpCode::XSpill64(op::XSpill64 {
                    slot,
                    value: integer(Register::R0),
                }),
                RET,
            ],
        ],
    };
    check(Checking {
        fixture: &fixture,
        input: 0,
        expected: 0x1122_3344_5566_7788,
    });
}

#[test]
fn missing_private_initialization_on_one_diamond_arm_is_refused() {
    let slot = Slot { index: 27 };
    let fixture = Fixture {
        records: vec![vec![
            OpCode::BrIfXeq64I8(op::BrIfXeq64I8 {
                lhs: integer(Register::R0),
                rhs: 0,
                target: 2,
            }),
            OpCode::XSpill64(op::XSpill64 {
                slot,
                value: integer(Register::R0),
            }),
            OpCode::XRestore64(op::XRestore64 {
                slot,
                answer: integer(Register::R0),
            }),
            RET,
        ]],
    };
    for target in [Target::LinuxEbpf, Target::IndependentBpf] {
        assert!(
            allocate(Allocating {
                program: &fixture,
                target,
                entry: 0
            })
            .is_err()
        );
    }
}

#[test]
fn unused_restoration_remains_effectful_during_shaping() {
    let slot = Slot { index: 8 };
    let fixture = Fixture {
        records: vec![vec![
            OpCode::Xconst64(op::Xconst64 {
                into: integer(Register::R0),
                immediate: 91,
            }),
            OpCode::XSpill64(op::XSpill64 {
                slot,
                value: integer(Register::R0),
            }),
            OpCode::XRestore64(op::XRestore64 {
                slot,
                answer: integer(Register::R13),
            }),
            RET,
        ]],
    };
    let mut metrics = crate::analysis::Metrics::default();
    let bodies = crate::analysis::shape_ir(
        &fixture,
        &crate::analysis::ShapeOptions::default(),
        &mut metrics,
    )
    .unwrap();
    for opcode in [Opcode::XSpill64, Opcode::XRestore64] {
        let step = bodies
            .steps()
            .iter()
            .find(|step| step.opcode == opcode)
            .unwrap();
        assert!(step.live);
        assert!(!step.reads_target());
    }
}

#[test]
fn spilled_stepped_branches_store_the_result_on_both_edges() {
    for wide in [false, true] {
        let mut steps = pressure();
        steps.push(OpCode::Xconst64(op::Xconst64 {
            into: integer(Register::R0),
            immediate: 0,
        }));
        steps.push(OpCode::Xconst64(op::Xconst64 {
            into: integer(Register::R1),
            immediate: 3,
        }));
        let header = steps.len() as u32;
        steps.push(if wide {
            OpCode::XaddBrIfXneq64I32(op::XaddBrIfXneq64I32 {
                lhs: integer(Register::R1),
                by: -1,
                rhs: 0,
                landing: header,
            })
        } else {
            OpCode::XaddBrIfXneq32I32(op::XaddBrIfXneq32I32 {
                lhs: integer(Register::R1),
                by: -1,
                rhs: 0,
                landing: header,
            })
        });
        steps.extend(sum());
        steps.push(RET);
        for allocated in check(Checking {
            fixture: &Fixture {
                records: vec![steps],
            },
            input: 0,
            expected: TOTAL - 0x1000_0000_0000_0001,
        }) {
            assert!(allocated.records[0].spilled_values > 0);
            let body = &allocated.program.bodies()[0];
            let steps = allocated.program.window(body);
            let at = steps.iter().position(|step| step.opcode.operand_layout() == polyasm_format::executable::OperandLayout::SteppedTarget).unwrap();
            assert_eq!(steps[at + 1].opcode, Opcode::XSpill64);
            assert_eq!(steps[at + 3].opcode, Opcode::XSpill64);
        }
    }
}

#[test]
fn inserted_spills_relocate_jump_table_arms() {
    static ARMS: [Option<u32>; 2] = [Some(15), Some(17)];
    let mut steps = pressure();
    steps.push(OpCode::BrTable32(op::BrTable32 {
        index: integer(Register::R0),
        arms: &ARMS,
    }));
    steps.push(OpCode::Xconst64(op::Xconst64 {
        into: integer(Register::R0),
        immediate: 5,
    }));
    steps.push(OpCode::Jump(op::Jump { target: 18 }));
    steps.push(OpCode::Xconst64(op::Xconst64 {
        into: integer(Register::R0),
        immediate: 6,
    }));
    steps.extend(sum());
    steps.push(RET);
    let fixture = Fixture {
        records: vec![steps],
    };
    for input in [0, 1] {
        check(Checking {
            fixture: &fixture,
            input,
            expected: TOTAL + 5 + input,
        });
    }
}

#[test]
fn a_high_entry_name_is_bound_to_an_actual_input_channel() {
    let fixture = Fixture {
        records: vec![vec![
            OpCode::Xmov(op::Xmov {
                into: integer(Register::R0),
                from: integer(Register::R31),
            }),
            RET,
        ]],
    };
    for target in [Target::LinuxEbpf, Target::IndependentBpf] {
        let allocated = allocate(Allocating {
            program: &fixture,
            target,
            entry: 0,
        })
        .unwrap();
        assert_eq!(allocated.records[0].inputs.len(), 1);
        let input = allocated.records[0].inputs[0];
        assert_eq!(input.value, Register::R31);
        let mut registers = [0; Register::WIDTH];
        registers[input.register.number() as usize] = 0xaabb_ccdd_1122_3344;
        execute(Executing {
            program: &allocated.program,
            record: 0,
            registers: &mut registers,
            fuel: &mut 100,
        });
        assert_eq!(registers[0], 0xaabb_ccdd_1122_3344);
    }
}

#[test]
fn nested_frame_restores_remain_observable_inside_the_callee() {
    let preserved = polyasm_format::saved::naming(Register::R24).unwrap();
    let open = OpCode::PushFrameSave(op::PushFrameSave {
        extent: core::num::NonZeroU32::new(8),
        preserved,
    });
    let close = OpCode::PopFrameRestore(op::PopFrameRestore {
        extent: core::num::NonZeroU32::new(8),
        preserved,
    });
    let fixture = Fixture {
        records: vec![
            vec![
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R24),
                    immediate: 57,
                }),
                OpCode::Call(op::Call { record: 1 }),
                OpCode::Xadd64(op::Xadd64 {
                    into: integer(Register::R0),
                    lhs: integer(Register::R0),
                    rhs: integer(Register::R24),
                }),
                RET,
            ],
            vec![
                open,
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R24),
                    immediate: 13,
                }),
                open,
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R24),
                    immediate: 5,
                }),
                close,
                OpCode::Xmov(op::Xmov {
                    into: integer(Register::R0),
                    from: integer(Register::R24),
                }),
                close,
                OpCode::Xadd64(op::Xadd64 {
                    into: integer(Register::R0),
                    lhs: integer(Register::R0),
                    rhs: integer(Register::R24),
                }),
                RET,
            ],
        ],
    };
    check(Checking {
        fixture: &fixture,
        input: 0,
        expected: 127,
    });
}

#[test]
fn private_rows_reach_recording_and_counting_with_the_full_slot_identity() {
    use crate::analysis::recording::{Directive, RecordingMachine};
    use crate::walk::{self, Counting, Directing};
    use polytime_core::capability::Capabilities;
    let slot = Slot { index: u16::MAX };
    let value = integer(Register::R13);
    let fixture = Fixture {
        records: vec![vec![
            OpCode::Xconst64(op::Xconst64 {
                into: value,
                immediate: -1,
            }),
            OpCode::XSpill64(op::XSpill64 { value, slot }),
            OpCode::XRestore64(op::XRestore64 {
                answer: integer(Register::R0),
                slot,
            }),
            RET,
        ]],
    };
    let bodies = Bodies::from_ir(&fixture).unwrap();
    let body = &bodies.bodies()[0];
    let mut recording = RecordingMachine::<32> {
        capabilities: Capabilities::NATIVE,
        ..Default::default()
    };
    let mut scratch = Vec::new();
    walk::direct(Directing {
        bodies: &bodies,
        body,
        plugin: &(),
        machine: &mut recording,
        scratch: &mut scratch,
        placed: &[],
        here: 0,
        forwarding: false,
        widening: false,
        turning: false,
        ending: false,
    })
    .unwrap();
    assert!(recording.directives().iter().any(|directive| matches!(directive, Directive::XSpill64(row) if row.slot == slot && row.value == value)));
    assert!(recording.directives().iter().any(|directive| matches!(directive, Directive::XRestore64(row) if row.slot == slot && row.answer == integer(Register::R0))));
    let mut counting = Counting {
        capabilities: Capabilities::NATIVE,
        ..Default::default()
    };
    walk::direct(Directing {
        bodies: &bodies,
        body,
        plugin: &(),
        machine: &mut counting,
        scratch: &mut scratch,
        placed: &[],
        here: 0,
        forwarding: false,
        widening: false,
        turning: false,
        ending: false,
    })
    .unwrap();
    assert_eq!(counting.directives(), 4);
}

#[test]
fn recursion_keeps_each_callers_private_live_value() {
    let preserved = polyasm_format::saved::naming(Register::R24).unwrap();
    let fixture = Fixture {
        records: vec![
            vec![
                OpCode::Call1(op::Call1 {
                    argument0: integer(Register::R0),
                    record: 1,
                }),
                RET,
            ],
            vec![
                OpCode::PushFrameSave(op::PushFrameSave {
                    extent: core::num::NonZeroU32::new(8),
                    preserved,
                }),
                OpCode::Xmov(op::Xmov {
                    into: integer(Register::R24),
                    from: integer(Register::R0),
                }),
                OpCode::BrIfXeq64I8(op::BrIfXeq64I8 {
                    lhs: integer(Register::R0),
                    rhs: 0,
                    target: 7,
                }),
                OpCode::Xadd32U32(op::Xadd32U32 {
                    into: integer(Register::R0),
                    from: integer(Register::R0),
                    immediate: u32::MAX,
                }),
                OpCode::Call1(op::Call1 {
                    argument0: integer(Register::R0),
                    record: 1,
                }),
                OpCode::XMul64(op::XMul64 {
                    into: integer(Register::R0),
                    lhs: integer(Register::R0),
                    rhs: integer(Register::R24),
                }),
                OpCode::Jump(op::Jump { target: 8 }),
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 1,
                }),
                OpCode::PopFrameRestore(op::PopFrameRestore {
                    extent: core::num::NonZeroU32::new(8),
                    preserved,
                }),
                RET,
            ],
        ],
    };
    for (input, expected) in [(0, 1), (1, 1), (5, 120), (9, 362880)] {
        check(Checking {
            fixture: &fixture,
            input,
            expected,
        });
    }
}

#[test]
fn a_callee_cannot_restore_the_callers_private_slot() {
    let slot = Slot { index: 3 };
    let fixture = Fixture {
        records: vec![
            vec![
                OpCode::XSpill64(op::XSpill64 {
                    value: integer(Register::R0),
                    slot,
                }),
                OpCode::Call(op::Call { record: 1 }),
                RET,
            ],
            vec![
                OpCode::XRestore64(op::XRestore64 {
                    answer: integer(Register::R0),
                    slot,
                }),
                RET,
            ],
        ],
    };
    for target in [Target::LinuxEbpf, Target::IndependentBpf] {
        assert!(
            allocate(Allocating {
                program: &fixture,
                target,
                entry: 0
            })
            .is_err()
        );
    }
}

#[test]
fn allocated_byte_reversal_discards_poison_for_every_sixteen_bit_input() {
    for into in [Register::R29, Register::R31] {
        let fixture = Fixture {
            records: vec![vec![
                OpCode::Xmov(op::Xmov {
                    into: integer(Register::R31),
                    from: integer(Register::R0),
                }),
                OpCode::Bswap16(op::Bswap16 {
                    into: integer(into),
                    from: integer(Register::R31),
                }),
                OpCode::Xmov(op::Xmov {
                    into: integer(Register::R0),
                    from: integer(into),
                }),
                RET,
            ]],
        };
        for target in [Target::LinuxEbpf, Target::IndependentBpf] {
            let allocated = allocate(Allocating {
                program: &fixture,
                target,
                entry: 0,
            })
            .unwrap();
            assert_eq!(
                allocated
                    .program
                    .steps()
                    .iter()
                    .filter(|step| {
                        step.live && step.opcode == Opcode::Bswap16
                    })
                    .count(),
                1,
            );
            for upper in
                [0, 0xffff_ffff_ffff_0000, 0x0123_4567_89ab_0000, 1 << 63]
            {
                for low in 0..=u16::MAX {
                    let input = upper | u64::from(low);
                    let mut registers = [u64::MAX; Register::WIDTH];
                    for binding in &allocated.records[0].inputs {
                        assert_eq!(binding.value, Register::R0);
                        registers[binding.register.number() as usize] = input;
                    }
                    execute(Executing {
                        program: &allocated.program,
                        record: 0,
                        registers: &mut registers,
                        fuel: &mut 100,
                    });
                    assert_eq!(
                        registers[0],
                        u64::from(low.swap_bytes()),
                        "{target:?}, {into:?}, input {input:#x}"
                    );
                }
            }
        }
    }
}

#[test]
fn byte_reversal_survives_private_spill_pressure_and_caller_live_values() {
    let mut caller = pressure();
    caller.push(OpCode::Call1(op::Call1 {
        record: 1,
        argument0: integer(Register::R0),
    }));
    for register in &Register::EVERY[1..=14] {
        caller.push(OpCode::Xadd64(op::Xadd64 {
            into: integer(Register::R0),
            lhs: integer(Register::R0),
            rhs: integer(*register),
        }));
    }
    caller.push(RET);
    let fixture = Fixture {
        records: vec![
            caller,
            vec![
                OpCode::Bswap16(op::Bswap16 {
                    into: integer(Register::R0),
                    from: integer(Register::R0),
                }),
                RET,
            ],
        ],
    };
    let preserved_sum = (1..=14).fold(0_u64, |sum, index| {
        sum.wrapping_add(0x1000_0000_0000_0000 + index)
    });
    for allocated in check(Checking {
        fixture: &fixture,
        input: 0xffff_ffff_ffff_0008,
        expected: preserved_sum.wrapping_add(0x0800),
    }) {
        assert!(allocated.records[0].spills > 0);
        assert!(allocated.records[0].restores > 0);
        assert!(allocated.records[0].peak_live_values > 10);
        assert_eq!(allocated.records[1].spills, 0);
    }
}

#[test]
fn independent_bpf_placement_keeps_all_ten_declared_registers_available() {
    assert_eq!(Target::IndependentBpf.registers(), &Register::EVERY[..10]);
    assert_eq!(
        Target::IndependentBpf.registers().last(),
        Some(&Register::R9)
    );
}

#[test]
fn byte_reversal_preserves_the_source_when_both_values_remain_live() {
    let fixture = Fixture {
        records: vec![vec![
            OpCode::Xmov(op::Xmov {
                into: integer(Register::R31),
                from: integer(Register::R0),
            }),
            OpCode::Bswap16(op::Bswap16 {
                into: integer(Register::R29),
                from: integer(Register::R31),
            }),
            OpCode::Xadd64(op::Xadd64 {
                into: integer(Register::R0),
                lhs: integer(Register::R29),
                rhs: integer(Register::R31),
            }),
            RET,
        ]],
    };
    for input in [0, 0x0800, 0x0123_4567_89ab_cdef, u64::MAX] {
        for allocated in check(Checking {
            fixture: &fixture,
            input,
            expected: input
                .wrapping_add(u64::from((input as u16).swap_bytes())),
        }) {
            let swap = allocated
                .program
                .steps()
                .iter()
                .find(|step| step.opcode == Opcode::Bswap16)
                .unwrap();
            assert_ne!(swap.regs[0], swap.regs[1]);
        }
    }
}

#[test]
fn linux_register_leaf_returns_keep_both_results_and_caller_live_values() {
    let fixture = Fixture {
        records: vec![
            vec![
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 10,
                }),
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R1),
                    immediate: 32,
                }),
                OpCode::Xconst64(op::Xconst64 {
                    into: integer(Register::R3),
                    immediate: 7,
                }),
                OpCode::Call2(op::Call2 {
                    argument0: integer(Register::R1),
                    argument1: integer(Register::R0),
                    record: 1,
                }),
                OpCode::Xadd64(op::Xadd64 {
                    into: integer(Register::R0),
                    lhs: integer(Register::R0),
                    rhs: integer(Register::R1),
                }),
                OpCode::Xadd64(op::Xadd64 {
                    into: integer(Register::R0),
                    lhs: integer(Register::R0),
                    rhs: integer(Register::R3),
                }),
                RET,
            ],
            vec![
                OpCode::Xmov(op::Xmov {
                    into: integer(Register::R2),
                    from: integer(Register::R0),
                }),
                OpCode::Xmov(op::Xmov {
                    into: integer(Register::R0),
                    from: integer(Register::R1),
                }),
                OpCode::Xmov(op::Xmov {
                    into: integer(Register::R1),
                    from: integer(Register::R2),
                }),
                RET,
            ],
        ],
    };
    let mut program = Bodies::from_ir(&fixture).unwrap();
    program.bodies_mut()[1].answers = Some(2);
    for target in [Target::LinuxEbpf, Target::IndependentBpf] {
        let allocated = allocate(Allocating {
            program: &program,
            target,
            entry: 0,
        })
        .unwrap();
        let mut registers = [0; Register::WIDTH];
        execute(Executing {
            program: &allocated.program,
            record: 0,
            registers: &mut registers,
            fuel: &mut 1000,
        });
        assert_eq!(registers[0], 49, "{target:?}");
    }
}

#[test]
fn linux_nested_multiple_results_keep_private_values_and_both_return_edges() {
    let constant = |register, immediate| {
        OpCode::Xconst64(op::Xconst64 {
            into: integer(register),
            immediate,
        })
    };
    let add = |right| {
        OpCode::Xadd64(op::Xadd64 {
            into: integer(Register::R0),
            lhs: integer(Register::R0),
            rhs: integer(right),
        })
    };
    let fixture = Fixture {
        records: vec![
            vec![
                constant(Register::R1, 32),
                constant(Register::R3, 7),
                constant(Register::R4, 11),
                OpCode::Call2(op::Call2 {
                    argument0: integer(Register::R0),
                    argument1: integer(Register::R1),
                    record: 1,
                }),
                add(Register::R1),
                add(Register::R3),
                add(Register::R4),
                RET,
            ],
            vec![
                OpCode::PushFrame(op::PushFrame {}),
                constant(Register::R3, 100),
                OpCode::Call2(op::Call2 {
                    argument0: integer(Register::R0),
                    argument1: integer(Register::R1),
                    record: 2,
                }),
                add(Register::R3),
                OpCode::PopFrame(op::PopFrame {}),
                RET,
            ],
            vec![
                OpCode::BrIfXeq64I8(op::BrIfXeq64I8 {
                    lhs: integer(Register::R0),
                    rhs: 0,
                    target: 4,
                }),
                constant(Register::R0, 10),
                constant(Register::R1, 20),
                RET,
                constant(Register::R0, 30),
                constant(Register::R1, 40),
                RET,
            ],
        ],
    };
    let mut program = Bodies::from_ir(&fixture).unwrap();
    program.bodies_mut()[1].answers = Some(2);
    program.bodies_mut()[2].answers = Some(2);
    let allocated = allocate(Allocating {
        program: &program,
        target: Target::LinuxEbpf,
        entry: 0,
    })
    .unwrap();
    assert!(allocated.records[0].private_slots > 2);
    for input in [0, 1, u64::MAX] {
        let mut registers = [0; Register::WIDTH];
        for binding in &allocated.records[0].inputs {
            assert_eq!(binding.value, Register::R0);
            registers[usize::from(binding.register.number())] = input;
        }
        execute(Executing {
            program: &allocated.program,
            record: 0,
            registers: &mut registers,
            fuel: &mut 1000,
        });
        assert_eq!(registers[0], if input == 0 { 188 } else { 148 });
    }
}

#[test]
fn recursive_multiple_result_expansion_has_a_finite_refusal() {
    let fixture = Fixture {
        records: vec![vec![
            OpCode::Call1(op::Call1 {
                argument0: integer(Register::R0),
                record: 0,
            }),
            RET,
        ]],
    };
    let mut program = Bodies::from_ir(&fixture).unwrap();
    program.bodies_mut()[0].answers = Some(2);
    let error = allocate(Allocating {
        program: &program,
        target: Target::LinuxEbpf,
        entry: 0,
    })
    .err()
    .expect("recursive expansion refuses");
    assert!(matches!(
        error.kind(),
        wasm_direct_core::error::ErrorKind::Unsupported
    ));
}
