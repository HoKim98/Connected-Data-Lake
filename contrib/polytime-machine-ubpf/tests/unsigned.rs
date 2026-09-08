//! The independent ABI retains R0 and exact unsigned immediates.

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
    spill::Slot,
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
const VALUES: [u64; 7] = [
    0,
    1,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x1_0000_0000,
    u64::MAX,
];
const CONSTANTS: [u32; 5] = [0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX];
const RET: OpCode<'static> = OpCode::Ret(operands::Ret {});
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
    machine: &mut UbpfMachine<'_, 10, 128, 8>,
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
        let mut bytes = [0; 1024];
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
    }
}

#[test]
fn unsigned_branches_keep_high_halves_and_relocate_across_private_words() {
    for selected in [false, true] {
        for source in REGISTERS {
            for lhs in VALUES {
                for rhs in CONSTANTS {
                    let cases = [
                        (
                            OpCode::BrIfXult64U32(operands::BrIfXult64U32 {
                                lhs: integer(source),
                                rhs,
                                target: 4,
                            }),
                            lhs < u64::from(rhs),
                        ),
                        (
                            OpCode::BrIfXulteq64U32(
                                operands::BrIfXulteq64U32 {
                                    lhs: integer(source),
                                    rhs,
                                    target: 4,
                                },
                            ),
                            lhs <= u64::from(rhs),
                        ),
                        (
                            OpCode::BrIfXugt64U32(operands::BrIfXugt64U32 {
                                lhs: integer(source),
                                rhs,
                                target: 4,
                            }),
                            lhs > u64::from(rhs),
                        ),
                        (
                            OpCode::BrIfXugteq64U32(
                                operands::BrIfXugteq64U32 {
                                    lhs: integer(source),
                                    rhs,
                                    target: 4,
                                },
                            ),
                            lhs >= u64::from(rhs),
                        ),
                    ];
                    for (branch, expected) in cases {
                        let mut memory = [0xa5; 256];
                        let mut machine = UbpfMachine::<10, 128, 8>::new(
                            &mut memory,
                            UbpfMachineOptions::default(),
                        );
                        let program = [
                            OpCode::XSpill64(operands::XSpill64 {
                                slot: Slot { index: 65535 },
                                value: integer(source),
                            }),
                            branch,
                            OpCode::Xconst64(operands::Xconst64 {
                                into: integer(Register::R0),
                                immediate: 41,
                            }),
                            RET,
                            OpCode::Xconst64(operands::Xconst64 {
                                into: integer(Register::R0),
                                immediate: 42,
                            }),
                            RET,
                        ];
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        machine.registers().fill(0xdead_beef_1234_5678);
                        machine.registers()[source.number() as usize] = lhs;
                        assert_eq!(
                            machine.enter(0).unwrap(),
                            if expected { 42 } else { 41 },
                            "selected={selected} source={source:?} lhs={lhs:x} rhs={rhs:x}"
                        );
                        for name in REGISTERS.into_iter().filter(|name| {
                            *name != Register::R0 && *name != source
                        }) {
                            assert_eq!(
                                machine.registers()[name.number() as usize],
                                0xdead_beef_1234_5678
                            );
                        }
                        assert_eq!(machine.linear(), &[0xa5; 256]);
                    }
                }
            }
        }
    }
}

#[test]
fn unsigned_arithmetic_preserves_independent_abi_and_aliases() {
    for selected in [false, true] {
        for into in REGISTERS {
            for from in REGISTERS {
                for value in VALUES {
                    for immediate in CONSTANTS {
                        for (opcode, expected) in [
                            (
                                OpCode::Xadd64U32(operands::Xadd64U32 {
                                    into: integer(into),
                                    from: integer(from),
                                    immediate,
                                }),
                                value.wrapping_add(u64::from(immediate)),
                            ),
                            (
                                OpCode::Xsub64U32(operands::Xsub64U32 {
                                    into: integer(into),
                                    from: integer(from),
                                    immediate,
                                }),
                                value.wrapping_sub(u64::from(immediate)),
                            ),
                        ] {
                            let mut memory = [0; 256];
                            let mut machine = UbpfMachine::<10, 128, 8>::new(
                                &mut memory,
                                UbpfMachineOptions::default(),
                            );
                            install(
                                &mut machine,
                                Installing {
                                    program: &[opcode, RET],
                                    selected,
                                },
                            );
                            machine.registers().fill(0xdead_beef_1234_5678);
                            machine.registers()[from.number() as usize] = value;
                            machine.enter(0).unwrap();
                            assert_eq!(
                                machine.registers()[into.number() as usize],
                                expected
                            );
                            for name in REGISTERS
                                .into_iter()
                                .filter(|name| *name != into && *name != from)
                            {
                                assert_eq!(
                                    machine.registers()[name.number() as usize],
                                    0xdead_beef_1234_5678
                                );
                            }
                        }
                    }
                }
            }
        }
        for lhs in REGISTERS {
            for value in VALUES {
                for rhs in CONSTANTS {
                    for (opcode, expected) in [
                        (
                            OpCode::Xacc64U32(operands::Xacc64U32 {
                                lhs: integer(lhs),
                                rhs,
                            }),
                            value.wrapping_add(u64::from(rhs)),
                        ),
                        (
                            OpCode::Xand64U32(operands::Xand64U32 {
                                lhs: integer(lhs),
                                rhs,
                            }),
                            value & u64::from(rhs),
                        ),
                    ] {
                        let mut memory = [0; 256];
                        let mut machine = UbpfMachine::<10, 128, 8>::new(
                            &mut memory,
                            UbpfMachineOptions::default(),
                        );
                        install(
                            &mut machine,
                            Installing {
                                program: &[opcode, RET],
                                selected,
                            },
                        );
                        machine.registers().fill(0xdead_beef_1234_5678);
                        machine.registers()[lhs.number() as usize] = value;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers()[lhs.number() as usize],
                            expected
                        );
                        for name in
                            REGISTERS.into_iter().filter(|name| *name != lhs)
                        {
                            assert_eq!(
                                machine.registers()[name.number() as usize],
                                0xdead_beef_1234_5678
                            );
                        }
                    }
                }
            }
        }
    }
}
