//! Native comparison results preserve every other full-width register.

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Finishing, Labeled, Selecting};
use polytime_machine_ebpf::Insn;
use polytime_machine_ubpf::{
    Environment, Selected, UbpfMachine, UbpfMachineOptions,
};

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
const VALUES: [(u64, u64); 8] = [
    (0, 0),
    (0, 1),
    (u64::MAX, 0),
    (0, u64::MAX),
    (0x1234_5678_8000_0000, 0x9876_5432_7fff_ffff),
    (0xffff_ffff, 0x1_ffff_ffff),
    (0x8000_0000_0000_0000, 0x7fff_ffff_ffff_ffff),
    (0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000),
];
const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

struct Installing<'a> {
    program: &'a [OpCode<'a>],
    selected: bool,
}
fn install(
    machine: &mut UbpfMachine<'_, 10, 32, 2>,
    installing: Installing<'_>,
) {
    if installing.selected {
        let mut selected = vec![Selected::default(); installing.program.len()];
        for (opcode, slot) in installing.program.iter().zip(&mut selected) {
            machine
                .select(Selecting {
                    opcode,
                    into: core::slice::from_mut(slot),
                })
                .unwrap();
        }
        let mut bytes = [0; 256];
        let length = machine
            .finish(Finishing {
                emits: &selected,
                into: &mut bytes,
            })
            .unwrap();
        let words: Vec<_> = bytes[..length]
            .chunks_exact(8)
            .map(|bytes| Insn {
                opcode: bytes[0],
                registers: bytes[1],
                offset: i16::from_le_bytes(bytes[2..4].try_into().unwrap()),
                immediate: i32::from_le_bytes(bytes[4..8].try_into().unwrap()),
            })
            .collect();
        machine.adopt(0, &words).unwrap();
    } else {
        machine.open(0).unwrap();
        for (index, opcode) in installing.program.iter().enumerate() {
            machine.emit_label(Labeled { step: index as u32 }).unwrap();
            machine.emit(opcode).unwrap();
        }
        machine.close().unwrap();
        assert_eq!(machine.instructions().len(), 11);
    }
}

#[test]
fn comparisons_32_read_aliases_before_writing_and_preserve_all_ten_registers() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    {
                        let program = [
                            OpCode::Jump(operands::Jump { target: 2 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Xeq32(operands::Xeq32 {
                                into: integer(into),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Jump(operands::Jump { target: 5 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine =
                            Box::new(UbpfMachine::<10, 32, 2>::new(
                                &mut memory,
                                UbpfMachineOptions::default(),
                            ));
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        for (left, right) in VALUES {
                            let mut expected =
                                core::array::from_fn::<_, 10, _>(|index| {
                                    0xaabb_ccdd_0000_0000 | index as u64
                                });
                            expected[lhs.number() as usize] = left;
                            expected[rhs.number() as usize] = right;
                            machine.registers().copy_from_slice(&expected);
                            expected[into.number() as usize] = u64::from(
                                (expected[lhs.number() as usize] as u32)
                                    == (expected[rhs.number() as usize] as u32),
                            );
                            machine.enter(0).unwrap();
                            assert_eq!(
                                &*machine.registers(),
                                &expected,
                                "Xeq32: {into:?} {lhs:?} {rhs:?}, selected={selected}"
                            );
                        }
                    }
                    {
                        let program = [
                            OpCode::Jump(operands::Jump { target: 2 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Xneq32(operands::Xneq32 {
                                into: integer(into),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Jump(operands::Jump { target: 5 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine =
                            Box::new(UbpfMachine::<10, 32, 2>::new(
                                &mut memory,
                                UbpfMachineOptions::default(),
                            ));
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        for (left, right) in VALUES {
                            let mut expected =
                                core::array::from_fn::<_, 10, _>(|index| {
                                    0xaabb_ccdd_0000_0000 | index as u64
                                });
                            expected[lhs.number() as usize] = left;
                            expected[rhs.number() as usize] = right;
                            machine.registers().copy_from_slice(&expected);
                            expected[into.number() as usize] = u64::from(
                                (expected[lhs.number() as usize] as u32)
                                    != (expected[rhs.number() as usize] as u32),
                            );
                            machine.enter(0).unwrap();
                            assert_eq!(
                                &*machine.registers(),
                                &expected,
                                "Xneq32: {into:?} {lhs:?} {rhs:?}, selected={selected}"
                            );
                        }
                    }
                    {
                        let program = [
                            OpCode::Jump(operands::Jump { target: 2 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Xslt32(operands::Xslt32 {
                                into: integer(into),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Jump(operands::Jump { target: 5 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine =
                            Box::new(UbpfMachine::<10, 32, 2>::new(
                                &mut memory,
                                UbpfMachineOptions::default(),
                            ));
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        for (left, right) in VALUES {
                            let mut expected =
                                core::array::from_fn::<_, 10, _>(|index| {
                                    0xaabb_ccdd_0000_0000 | index as u64
                                });
                            expected[lhs.number() as usize] = left;
                            expected[rhs.number() as usize] = right;
                            machine.registers().copy_from_slice(&expected);
                            expected[into.number() as usize] = u64::from(
                                (expected[lhs.number() as usize] as i32)
                                    < (expected[rhs.number() as usize] as i32),
                            );
                            machine.enter(0).unwrap();
                            assert_eq!(
                                &*machine.registers(),
                                &expected,
                                "Xslt32: {into:?} {lhs:?} {rhs:?}, selected={selected}"
                            );
                        }
                    }
                    {
                        let program = [
                            OpCode::Jump(operands::Jump { target: 2 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Xslteq32(operands::Xslteq32 {
                                into: integer(into),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Jump(operands::Jump { target: 5 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine =
                            Box::new(UbpfMachine::<10, 32, 2>::new(
                                &mut memory,
                                UbpfMachineOptions::default(),
                            ));
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        for (left, right) in VALUES {
                            let mut expected =
                                core::array::from_fn::<_, 10, _>(|index| {
                                    0xaabb_ccdd_0000_0000 | index as u64
                                });
                            expected[lhs.number() as usize] = left;
                            expected[rhs.number() as usize] = right;
                            machine.registers().copy_from_slice(&expected);
                            expected[into.number() as usize] = u64::from(
                                (expected[lhs.number() as usize] as i32)
                                    <= (expected[rhs.number() as usize] as i32),
                            );
                            machine.enter(0).unwrap();
                            assert_eq!(
                                &*machine.registers(),
                                &expected,
                                "Xslteq32: {into:?} {lhs:?} {rhs:?}, selected={selected}"
                            );
                        }
                    }
                    {
                        let program = [
                            OpCode::Jump(operands::Jump { target: 2 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Xult32(operands::Xult32 {
                                into: integer(into),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Jump(operands::Jump { target: 5 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine =
                            Box::new(UbpfMachine::<10, 32, 2>::new(
                                &mut memory,
                                UbpfMachineOptions::default(),
                            ));
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        for (left, right) in VALUES {
                            let mut expected =
                                core::array::from_fn::<_, 10, _>(|index| {
                                    0xaabb_ccdd_0000_0000 | index as u64
                                });
                            expected[lhs.number() as usize] = left;
                            expected[rhs.number() as usize] = right;
                            machine.registers().copy_from_slice(&expected);
                            expected[into.number() as usize] = u64::from(
                                (expected[lhs.number() as usize] as u32)
                                    < (expected[rhs.number() as usize] as u32),
                            );
                            machine.enter(0).unwrap();
                            assert_eq!(
                                &*machine.registers(),
                                &expected,
                                "Xult32: {into:?} {lhs:?} {rhs:?}, selected={selected}"
                            );
                        }
                    }
                    {
                        let program = [
                            OpCode::Jump(operands::Jump { target: 2 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Xulteq32(operands::Xulteq32 {
                                into: integer(into),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Jump(operands::Jump { target: 5 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine =
                            Box::new(UbpfMachine::<10, 32, 2>::new(
                                &mut memory,
                                UbpfMachineOptions::default(),
                            ));
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        for (left, right) in VALUES {
                            let mut expected =
                                core::array::from_fn::<_, 10, _>(|index| {
                                    0xaabb_ccdd_0000_0000 | index as u64
                                });
                            expected[lhs.number() as usize] = left;
                            expected[rhs.number() as usize] = right;
                            machine.registers().copy_from_slice(&expected);
                            expected[into.number() as usize] = u64::from(
                                (expected[lhs.number() as usize] as u32)
                                    <= (expected[rhs.number() as usize] as u32),
                            );
                            machine.enter(0).unwrap();
                            assert_eq!(
                                &*machine.registers(),
                                &expected,
                                "Xulteq32: {into:?} {lhs:?} {rhs:?}, selected={selected}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn comparisons_64_read_aliases_before_writing_and_preserve_all_ten_registers() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    {
                        let program = [
                            OpCode::Jump(operands::Jump { target: 2 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Xeq64(operands::Xeq64 {
                                into: integer(into),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Jump(operands::Jump { target: 5 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine =
                            Box::new(UbpfMachine::<10, 32, 2>::new(
                                &mut memory,
                                UbpfMachineOptions::default(),
                            ));
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        for (left, right) in VALUES {
                            let mut expected =
                                core::array::from_fn::<_, 10, _>(|index| {
                                    0xaabb_ccdd_0000_0000 | index as u64
                                });
                            expected[lhs.number() as usize] = left;
                            expected[rhs.number() as usize] = right;
                            machine.registers().copy_from_slice(&expected);
                            expected[into.number() as usize] = u64::from(
                                (expected[lhs.number() as usize] as u64)
                                    == (expected[rhs.number() as usize] as u64),
                            );
                            machine.enter(0).unwrap();
                            assert_eq!(
                                &*machine.registers(),
                                &expected,
                                "Xeq64: {into:?} {lhs:?} {rhs:?}, selected={selected}"
                            );
                        }
                    }
                    {
                        let program = [
                            OpCode::Jump(operands::Jump { target: 2 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Xneq64(operands::Xneq64 {
                                into: integer(into),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Jump(operands::Jump { target: 5 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine =
                            Box::new(UbpfMachine::<10, 32, 2>::new(
                                &mut memory,
                                UbpfMachineOptions::default(),
                            ));
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        for (left, right) in VALUES {
                            let mut expected =
                                core::array::from_fn::<_, 10, _>(|index| {
                                    0xaabb_ccdd_0000_0000 | index as u64
                                });
                            expected[lhs.number() as usize] = left;
                            expected[rhs.number() as usize] = right;
                            machine.registers().copy_from_slice(&expected);
                            expected[into.number() as usize] = u64::from(
                                (expected[lhs.number() as usize] as u64)
                                    != (expected[rhs.number() as usize] as u64),
                            );
                            machine.enter(0).unwrap();
                            assert_eq!(
                                &*machine.registers(),
                                &expected,
                                "Xneq64: {into:?} {lhs:?} {rhs:?}, selected={selected}"
                            );
                        }
                    }
                    {
                        let program = [
                            OpCode::Jump(operands::Jump { target: 2 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Xslt64(operands::Xslt64 {
                                into: integer(into),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Jump(operands::Jump { target: 5 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine =
                            Box::new(UbpfMachine::<10, 32, 2>::new(
                                &mut memory,
                                UbpfMachineOptions::default(),
                            ));
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        for (left, right) in VALUES {
                            let mut expected =
                                core::array::from_fn::<_, 10, _>(|index| {
                                    0xaabb_ccdd_0000_0000 | index as u64
                                });
                            expected[lhs.number() as usize] = left;
                            expected[rhs.number() as usize] = right;
                            machine.registers().copy_from_slice(&expected);
                            expected[into.number() as usize] = u64::from(
                                (expected[lhs.number() as usize] as i64)
                                    < (expected[rhs.number() as usize] as i64),
                            );
                            machine.enter(0).unwrap();
                            assert_eq!(
                                &*machine.registers(),
                                &expected,
                                "Xslt64: {into:?} {lhs:?} {rhs:?}, selected={selected}"
                            );
                        }
                    }
                    {
                        let program = [
                            OpCode::Jump(operands::Jump { target: 2 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Xslteq64(operands::Xslteq64 {
                                into: integer(into),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Jump(operands::Jump { target: 5 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine =
                            Box::new(UbpfMachine::<10, 32, 2>::new(
                                &mut memory,
                                UbpfMachineOptions::default(),
                            ));
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        for (left, right) in VALUES {
                            let mut expected =
                                core::array::from_fn::<_, 10, _>(|index| {
                                    0xaabb_ccdd_0000_0000 | index as u64
                                });
                            expected[lhs.number() as usize] = left;
                            expected[rhs.number() as usize] = right;
                            machine.registers().copy_from_slice(&expected);
                            expected[into.number() as usize] = u64::from(
                                (expected[lhs.number() as usize] as i64)
                                    <= (expected[rhs.number() as usize] as i64),
                            );
                            machine.enter(0).unwrap();
                            assert_eq!(
                                &*machine.registers(),
                                &expected,
                                "Xslteq64: {into:?} {lhs:?} {rhs:?}, selected={selected}"
                            );
                        }
                    }
                    {
                        let program = [
                            OpCode::Jump(operands::Jump { target: 2 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Xult64(operands::Xult64 {
                                into: integer(into),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Jump(operands::Jump { target: 5 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine =
                            Box::new(UbpfMachine::<10, 32, 2>::new(
                                &mut memory,
                                UbpfMachineOptions::default(),
                            ));
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        for (left, right) in VALUES {
                            let mut expected =
                                core::array::from_fn::<_, 10, _>(|index| {
                                    0xaabb_ccdd_0000_0000 | index as u64
                                });
                            expected[lhs.number() as usize] = left;
                            expected[rhs.number() as usize] = right;
                            machine.registers().copy_from_slice(&expected);
                            expected[into.number() as usize] = u64::from(
                                (expected[lhs.number() as usize] as u64)
                                    < (expected[rhs.number() as usize] as u64),
                            );
                            machine.enter(0).unwrap();
                            assert_eq!(
                                &*machine.registers(),
                                &expected,
                                "Xult64: {into:?} {lhs:?} {rhs:?}, selected={selected}"
                            );
                        }
                    }
                    {
                        let program = [
                            OpCode::Jump(operands::Jump { target: 2 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Xulteq64(operands::Xulteq64 {
                                into: integer(into),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Jump(operands::Jump { target: 5 }),
                            OpCode::Trap(operands::Trap { site: 0 }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine =
                            Box::new(UbpfMachine::<10, 32, 2>::new(
                                &mut memory,
                                UbpfMachineOptions::default(),
                            ));
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        for (left, right) in VALUES {
                            let mut expected =
                                core::array::from_fn::<_, 10, _>(|index| {
                                    0xaabb_ccdd_0000_0000 | index as u64
                                });
                            expected[lhs.number() as usize] = left;
                            expected[rhs.number() as usize] = right;
                            machine.registers().copy_from_slice(&expected);
                            expected[into.number() as usize] = u64::from(
                                (expected[lhs.number() as usize] as u64)
                                    <= (expected[rhs.number() as usize] as u64),
                            );
                            machine.enter(0).unwrap();
                            assert_eq!(
                                &*machine.registers(),
                                &expected,
                                "Xulteq64: {into:?} {lhs:?} {rhs:?}, selected={selected}"
                            );
                        }
                    }
                }
            }
        }
    }
}
