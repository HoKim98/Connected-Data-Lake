//! Bounded expansion semantics checked with a scalar/memory oracle.
//! These tests exercise allocation, not native emission or a memory-return ABI.
extern crate alloc;
use polyasm_format::ir::Program;
use polyasm_format::register::Register;
use polyasm_format::{
    bank::IntegerFile,
    ir::{Record as IrRecord, Site},
    operands::{self as op, OpCode},
    register::Banked,
};
use polytime_backend_jit::{
    allocation::{Allocating, Target, allocate},
    analysis::Bodies,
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
    memory: &'a mut [u8; 64],
}
/// This small instruction interpreter is independent of the allocator's CFG,
/// coloring and rewriting. Each recursive call has fresh private storage.
fn execute(named: Executing<'_>) {
    let Executing {
        program,
        record,
        registers,
        fuel,
        memory,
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
            OpCode::XStore64LeO32(row) => {
                let base =
                    registers[row.base.register.number() as usize] as u32;
                let address =
                    base.wrapping_add(row.displacement as u32) as usize;
                memory[address..address + 8].copy_from_slice(
                    &registers[row.value.register.number() as usize]
                        .to_le_bytes(),
                );
            }
            OpCode::XLoad64LeO32(row) => {
                let base =
                    registers[row.base.register.number() as usize] as u32;
                let address =
                    base.wrapping_add(row.displacement as u32) as usize;
                registers[row.value.register.number() as usize] =
                    u64::from_le_bytes(
                        memory[address..address + 8].try_into().unwrap(),
                    );
            }
            OpCode::XStore64LeO64(row) => {
                let address = registers[row.base.register.number() as usize]
                    .wrapping_add(row.displacement as u64)
                    as usize;
                memory[address..address + 8].copy_from_slice(
                    &registers[row.value.register.number() as usize]
                        .to_le_bytes(),
                );
            }
            OpCode::XLoad64LeO64(row) => {
                let address = registers[row.base.register.number() as usize]
                    .wrapping_add(row.displacement as u64)
                    as usize;
                registers[row.value.register.number() as usize] =
                    u64::from_le_bytes(
                        memory[address..address + 8].try_into().unwrap(),
                    );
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
                memory,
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
                    memory,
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
                    memory,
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

fn constant(reg: Register, value: u64) -> OpCode<'static> {
    OpCode::Xconst64(op::Xconst64 {
        into: integer(reg),
        immediate: value as i64,
    })
}
fn reg(index: u8) -> Register {
    Register::named(index).unwrap()
}

fn add(right: Register) -> OpCode<'static> {
    OpCode::Xadd64(op::Xadd64 {
        into: integer(Register::R0),
        lhs: integer(Register::R0),
        rhs: integer(right),
    })
}
fn memory_pair(narrow: bool, displacement: i32) -> [OpCode<'static>; 2] {
    if narrow {
        [
            OpCode::XStore64LeO32(op::XStore64LeO32 {
                value: integer(Register::R2),
                base: integer(Register::R0),
                displacement,
            }),
            OpCode::XLoad64LeO32(op::XLoad64LeO32 {
                value: integer(Register::R0),
                base: integer(Register::R0),
                displacement,
            }),
        ]
    } else {
        [
            OpCode::XStore64LeO64(op::XStore64LeO64 {
                value: integer(Register::R2),
                base: integer(Register::R0),
                displacement,
            }),
            OpCode::XLoad64LeO64(op::XLoad64LeO64 {
                value: integer(Register::R0),
                base: integer(Register::R0),
                displacement,
            }),
        ]
    }
}
#[test]
fn nested_memory_results_preserve_full_values_and_caller_pressure() {
    let a = 0xfedc_ba98_7654_3210u64;
    let b = 0x1234_5678_9abc_def0u64;
    let second = 0x0000_0001_0000_0001u64;
    let middle = 0x7654_3210_fedc_ba98u64;
    for narrow in [false, true] {
        for (base, displacement) in if narrow {
            vec![
                (0xdead_beef_0000_0008u64, 0),
                (0xdead_beef_ffff_fff8, 16),
                (0xdead_beef_0000_0010, -8),
            ]
        } else {
            vec![(8, 0), (16, -8)]
        } {
            for selector in [0u64, 1, u64::MAX] {
                let mut caller = vec![
                    constant(Register::R0, base),
                    constant(Register::R1, selector),
                ];
                let mut expected = if selector == 0 { b } else { a };
                expected = expected.wrapping_add(second).wrapping_add(middle);
                for n in 3..23 {
                    let value = 0x8765_4321_0000_0000u64.wrapping_add(n as u64);
                    caller.push(constant(reg(n), value));
                    expected = expected.wrapping_add(value);
                }
                caller.push(OpCode::Call2(op::Call2 {
                    argument0: integer(Register::R0),
                    argument1: integer(Register::R1),
                    record: 1,
                }));
                caller.push(add(Register::R1));
                for n in 3..23 {
                    caller.push(add(reg(n)));
                }
                caller.push(RET);
                let intermediate = vec![
                    constant(Register::R3, middle),
                    OpCode::Call2(op::Call2 {
                        argument0: integer(Register::R0),
                        argument1: integer(Register::R1),
                        record: 2,
                    }),
                    add(Register::R3),
                    RET,
                ];
                let mut leaf = vec![
                    OpCode::BrIfXeq64I8(op::BrIfXeq64I8 {
                        lhs: integer(Register::R1),
                        rhs: 0,
                        target: 6,
                    }),
                    constant(Register::R2, a),
                ];
                leaf.extend(memory_pair(narrow, displacement));
                leaf.extend([
                    constant(Register::R1, second),
                    RET,
                    constant(Register::R2, b),
                ]);
                leaf.extend(memory_pair(narrow, displacement));
                leaf.extend([constant(Register::R1, second), RET]);
                let fixture = Fixture {
                    records: vec![caller, intermediate, leaf],
                };
                let mut program = Bodies::from_ir(&fixture).unwrap();
                program.bodies_mut()[1].answers = Some(2);
                program.bodies_mut()[2].answers = Some(2);
                let allocated = allocate(Allocating {
                    program: &program,
                    target: Target::LinuxEbpf,
                    entry: 0,
                })
                .expect("bounded memory expansion");
                assert!(allocated.records[0].spills > 0);
                let mut registers = [0u64; Register::WIDTH];
                let mut memory = [0xa5u8; 64];
                let mut expected_memory = memory;
                expected_memory[8..16].copy_from_slice(
                    &(if selector == 0 { b } else { a }).to_le_bytes(),
                );
                execute(Executing {
                    program: &allocated.program,
                    record: 0,
                    registers: &mut registers,
                    fuel: &mut 100_000,
                    memory: &mut memory,
                });
                assert_eq!(
                    registers[0], expected,
                    "narrow={narrow} base={base:x} displacement={displacement} selector={selector}"
                );
                assert_eq!(memory, expected_memory);
            }
        }
    }
}

#[test]
fn bounded_memory_expansion_refuses_native_stack_pointer_and_large_body() {
    let mut oversized = vec![OpCode::Nop(op::Nop {}); 128];
    oversized.push(RET);
    for callee in [
        vec![
            OpCode::XLoad64LeO64(op::XLoad64LeO64 {
                value: integer(Register::R0),
                base: integer(polyasm_format::executable::STACK_POINTER),
                displacement: 0,
            }),
            RET,
        ],
        oversized,
    ] {
        let fixture = Fixture {
            records: vec![
                vec![
                    OpCode::Call1(op::Call1 {
                        argument0: integer(Register::R0),
                        record: 1,
                    }),
                    add(Register::R1),
                    RET,
                ],
                callee,
            ],
        };
        let mut program = Bodies::from_ir(&fixture).unwrap();
        program.bodies_mut()[1].answers = Some(2);
        let error = allocate(Allocating {
            program: &program,
            target: Target::LinuxEbpf,
            entry: 0,
        })
        .err()
        .expect("bounded expansion refuses this callee");
        assert!(matches!(
            error.kind(),
            wasm_direct_core::error::ErrorKind::Unsupported
        ));
    }
}
