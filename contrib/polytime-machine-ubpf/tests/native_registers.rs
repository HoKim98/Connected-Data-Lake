//! Exact native roles preserve all ten writable register channels.

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Finishing, Labeled, Selecting};
use polytime_machine_ebpf::Insn;
use polytime_machine_ubpf::{Environment, Selected, UbpfMachine};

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
    }
}

#[test]
fn bswap16_exhausts_low_inputs_and_preserves_all_alias_channels() {
    for selected in [false, true] {
        for (into, from) in
            [(Register::R0, Register::R9), (Register::R9, Register::R9)]
        {
            let program = [
                OpCode::Bswap16(operands::Bswap16 {
                    into: integer(into),
                    from: integer(from),
                }),
                OpCode::Ret(operands::Ret {}),
            ];
            let mut memory = [0; 64];
            let mut machine =
                UbpfMachine::<10, 32, 2>::new(&mut memory, Default::default());
            install(
                &mut machine,
                Installing {
                    program: &program,
                    selected,
                },
            );
            for upper in [
                0,
                0x1234_5678_abcd_0000,
                0xffff_ffff_ffff_0000,
                0x8000_0000_0000_0000,
            ] {
                for low in 0..=u16::MAX {
                    let mut expected = [0xfedc_ba98_7654_3210; 10];
                    expected[from.number() as usize] = upper | u64::from(low);
                    machine.registers().copy_from_slice(&expected);
                    expected[into.number() as usize] =
                        u64::from(low.swap_bytes());
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), expected);
                }
            }
        }
        for into in REGISTERS {
            for from in REGISTERS {
                let program = [
                    OpCode::Bswap16(operands::Bswap16 {
                        into: integer(into),
                        from: integer(from),
                    }),
                    OpCode::Ret(operands::Ret {}),
                ];
                let mut memory = [0; 64];
                let mut machine = UbpfMachine::<10, 32, 2>::new(
                    &mut memory,
                    Default::default(),
                );
                install(
                    &mut machine,
                    Installing {
                        program: &program,
                        selected,
                    },
                );
                let mut expected = [0xffff_ffff_ffff_1234; 10];
                machine.registers().copy_from_slice(&expected);
                expected[into.number() as usize] = 0x3412;
                machine.enter(0).unwrap();
                assert_eq!(machine.registers(), expected);
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xadd32_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::Xadd32(operands::Xadd32 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] =
                            (left.wrapping_add(right)) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xadd64U32_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for constant in [0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
                    let program = [
                        OpCode::Xadd64U32(operands::Xadd64U32 {
                            into: integer(into),
                            from: integer(lhs),
                            immediate: constant,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for poison in
                        [0, 1, u64::MAX, 0x8000_0000_0000_0000, 0xffff_ffff]
                    {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                poison.rotate_right(index as u32)
                            });
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = u64::from(constant);
                        expected[into.number() as usize] =
                            (left.wrapping_add(right)) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xmadd32_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::Xmadd32(operands::Xmadd32 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                            addend: integer(Register::R9),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] = (left
                            .wrapping_mul(right)
                            .wrapping_add(expected[9] as u32))
                            as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xsub32_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::Xsub32(operands::Xsub32 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] =
                            (left.wrapping_sub(right)) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xsub64U32_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for constant in [0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
                    let program = [
                        OpCode::Xsub64U32(operands::Xsub64U32 {
                            into: integer(into),
                            from: integer(lhs),
                            immediate: constant,
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for poison in
                        [0, 1, u64::MAX, 0x8000_0000_0000_0000, 0xffff_ffff]
                    {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                poison.rotate_right(index as u32)
                            });
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = u64::from(constant);
                        expected[into.number() as usize] =
                            (left.wrapping_sub(right)) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XMul32_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XMul32(operands::XMul32 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] =
                            (left.wrapping_mul(right)) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XMul64_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XMul64(operands::XMul64 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] =
                            (left.wrapping_mul(right)) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xshl32_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::Xshl32(operands::Xshl32 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] =
                            (left.wrapping_shl(right as u32)) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xshr32S_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::Xshr32S(operands::Xshr32S {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] =
                            ((left as i32).wrapping_shr(right as u32) as u32)
                                as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xshr32U_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::Xshr32U(operands::Xshr32U {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] =
                            (left.wrapping_shr(right as u32)) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xshl64_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::Xshl64(operands::Xshl64 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] =
                            (left.wrapping_shl(right as u32)) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xshr64S_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::Xshr64S(operands::Xshr64S {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] =
                            ((left as i64).wrapping_shr(right as u32) as u64)
                                as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xshr64U_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::Xshr64U(operands::Xshr64U {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] =
                            (left.wrapping_shr(right as u32)) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XDiv32S_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XDiv32S(operands::XDiv32S {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] = (if right == 0 {
                            0
                        } else {
                            (left as i32).wrapping_div(right as i32) as u32
                        })
                            as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XDiv64S_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XDiv64S(operands::XDiv64S {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] = (if right == 0 {
                            0
                        } else {
                            (left as i64).wrapping_div(right as i64) as u64
                        })
                            as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XDiv32U_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XDiv32U(operands::XDiv32U {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] =
                            (if right == 0 { 0 } else { left / right }) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XDiv64U_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XDiv64U(operands::XDiv64U {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] =
                            (if right == 0 { 0 } else { left / right }) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XRem32S_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XRem32S(operands::XRem32S {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] = (if right == 0 {
                            left
                        } else {
                            (left as i32).wrapping_rem(right as i32) as u32
                        })
                            as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XRem64S_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XRem64S(operands::XRem64S {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] = (if right == 0 {
                            left
                        } else {
                            (left as i64).wrapping_rem(right as i64) as u64
                        })
                            as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XRem32U_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XRem32U(operands::XRem32U {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] =
                            (if right == 0 { left } else { left % right })
                                as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XRem64U_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XRem64U(operands::XRem64U {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] =
                            (if right == 0 { left } else { left % right })
                                as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XBand32_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XBand32(operands::XBand32 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] =
                            (left & right) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XBand64_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XBand64(operands::XBand64 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] =
                            (left & right) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XBor32_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XBor32(operands::XBor32 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] =
                            (left | right) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XBor64_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XBor64(operands::XBor64 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] =
                            (left | right) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XBxor32_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XBxor32(operands::XBxor32 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u32;
                        let right = expected[rhs.number() as usize] as u32;
                        expected[into.number() as usize] =
                            (left ^ right) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn XBxor64_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::XBxor64(operands::XBxor64 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] =
                            (left ^ right) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xacc64U32_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for lhs in REGISTERS {
            for constant in [0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
                let program = [
                    OpCode::Xacc64U32(operands::Xacc64U32 {
                        lhs: integer(lhs),
                        rhs: constant,
                    }),
                    OpCode::Ret(operands::Ret {}),
                ];
                let mut memory = [0; 64];
                let mut machine = UbpfMachine::<10, 32, 2>::new(
                    &mut memory,
                    Default::default(),
                );
                install(
                    &mut machine,
                    Installing {
                        program: &program,
                        selected,
                    },
                );
                for poison in
                    [0, 1, u64::MAX, 0x8000_0000_0000_0000, 0xffff_ffff]
                {
                    let mut expected: [u64; 10] =
                        core::array::from_fn(|index| {
                            poison.rotate_right(index as u32)
                        });
                    machine.registers().copy_from_slice(&expected);
                    let left = expected[lhs.number() as usize] as u64;
                    let into = lhs;
                    let right = u64::from(constant);
                    expected[into.number() as usize] =
                        (left.wrapping_add(right)) as u64;
                    machine.enter(0).unwrap();
                    assert_eq!(
                        machine.registers(),
                        expected,
                        "selected={selected}"
                    );
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xand64U32_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for lhs in REGISTERS {
            for constant in [0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
                let program = [
                    OpCode::Xand64U32(operands::Xand64U32 {
                        lhs: integer(lhs),
                        rhs: constant,
                    }),
                    OpCode::Ret(operands::Ret {}),
                ];
                let mut memory = [0; 64];
                let mut machine = UbpfMachine::<10, 32, 2>::new(
                    &mut memory,
                    Default::default(),
                );
                install(
                    &mut machine,
                    Installing {
                        program: &program,
                        selected,
                    },
                );
                for poison in
                    [0, 1, u64::MAX, 0x8000_0000_0000_0000, 0xffff_ffff]
                {
                    let mut expected: [u64; 10] =
                        core::array::from_fn(|index| {
                            poison.rotate_right(index as u32)
                        });
                    machine.registers().copy_from_slice(&expected);
                    let left = expected[lhs.number() as usize] as u64;
                    let into = lhs;
                    let right = u64::from(constant);
                    expected[into.number() as usize] = (left & right) as u64;
                    machine.enter(0).unwrap();
                    assert_eq!(
                        machine.registers(),
                        expected,
                        "selected={selected}"
                    );
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn AtomicAddI32Little_aliases_and_memory_effect() {
    for selected in [false, true] {
        for into in REGISTERS {
            for base in REGISTERS {
                for operand in REGISTERS {
                    let program = [
                        OpCode::AtomicAddI32Little(
                            operands::AtomicAddI32Little {
                                into: integer(into),
                                base: integer(base),
                                operand: integer(operand),
                                displacement: 8,
                            },
                        ),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let held = 0xfedc_ba98_7654_3210_u64 as u32;
                    memory[24..24 + 4].copy_from_slice(&held.to_le_bytes());
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut expected: [u64; 10] =
                        core::array::from_fn(|index| {
                            0x8765_4321_fedc_ba98_u64.rotate_left(index as u32)
                        });
                    expected[base.number() as usize] = 16;
                    let operand_value =
                        expected[operand.number() as usize] as u32;
                    machine.registers().copy_from_slice(&expected);
                    expected[into.number() as usize] = held as u64;
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), expected);
                    assert_eq!(
                        &machine.linear()[24..24 + 4],
                        &(held.wrapping_add(operand_value)).to_le_bytes()
                    );
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn AtomicAddI64Little_aliases_and_memory_effect() {
    for selected in [false, true] {
        for into in REGISTERS {
            for base in REGISTERS {
                for operand in REGISTERS {
                    let program = [
                        OpCode::AtomicAddI64Little(
                            operands::AtomicAddI64Little {
                                into: integer(into),
                                base: integer(base),
                                operand: integer(operand),
                                displacement: 8,
                            },
                        ),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let held = 0xfedc_ba98_7654_3210_u64 as u64;
                    memory[24..24 + 8].copy_from_slice(&held.to_le_bytes());
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut expected: [u64; 10] =
                        core::array::from_fn(|index| {
                            0x8765_4321_fedc_ba98_u64.rotate_left(index as u32)
                        });
                    expected[base.number() as usize] = 16;
                    let operand_value =
                        expected[operand.number() as usize] as u64;
                    machine.registers().copy_from_slice(&expected);
                    expected[into.number() as usize] = held as u64;
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), expected);
                    assert_eq!(
                        &machine.linear()[24..24 + 8],
                        &(held.wrapping_add(operand_value)).to_le_bytes()
                    );
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn AtomicAndI32Little_aliases_and_memory_effect() {
    for selected in [false, true] {
        for into in REGISTERS {
            for base in REGISTERS {
                for operand in REGISTERS {
                    let program = [
                        OpCode::AtomicAndI32Little(
                            operands::AtomicAndI32Little {
                                into: integer(into),
                                base: integer(base),
                                operand: integer(operand),
                                displacement: 8,
                            },
                        ),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let held = 0xfedc_ba98_7654_3210_u64 as u32;
                    memory[24..24 + 4].copy_from_slice(&held.to_le_bytes());
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut expected: [u64; 10] =
                        core::array::from_fn(|index| {
                            0x8765_4321_fedc_ba98_u64.rotate_left(index as u32)
                        });
                    expected[base.number() as usize] = 16;
                    let operand_value =
                        expected[operand.number() as usize] as u32;
                    machine.registers().copy_from_slice(&expected);
                    expected[into.number() as usize] = held as u64;
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), expected);
                    assert_eq!(
                        &machine.linear()[24..24 + 4],
                        &(held & operand_value).to_le_bytes()
                    );
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn AtomicAndI64Little_aliases_and_memory_effect() {
    for selected in [false, true] {
        for into in REGISTERS {
            for base in REGISTERS {
                for operand in REGISTERS {
                    let program = [
                        OpCode::AtomicAndI64Little(
                            operands::AtomicAndI64Little {
                                into: integer(into),
                                base: integer(base),
                                operand: integer(operand),
                                displacement: 8,
                            },
                        ),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let held = 0xfedc_ba98_7654_3210_u64 as u64;
                    memory[24..24 + 8].copy_from_slice(&held.to_le_bytes());
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut expected: [u64; 10] =
                        core::array::from_fn(|index| {
                            0x8765_4321_fedc_ba98_u64.rotate_left(index as u32)
                        });
                    expected[base.number() as usize] = 16;
                    let operand_value =
                        expected[operand.number() as usize] as u64;
                    machine.registers().copy_from_slice(&expected);
                    expected[into.number() as usize] = held as u64;
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), expected);
                    assert_eq!(
                        &machine.linear()[24..24 + 8],
                        &(held & operand_value).to_le_bytes()
                    );
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn AtomicOrI32Little_aliases_and_memory_effect() {
    for selected in [false, true] {
        for into in REGISTERS {
            for base in REGISTERS {
                for operand in REGISTERS {
                    let program = [
                        OpCode::AtomicOrI32Little(
                            operands::AtomicOrI32Little {
                                into: integer(into),
                                base: integer(base),
                                operand: integer(operand),
                                displacement: 8,
                            },
                        ),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let held = 0xfedc_ba98_7654_3210_u64 as u32;
                    memory[24..24 + 4].copy_from_slice(&held.to_le_bytes());
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut expected: [u64; 10] =
                        core::array::from_fn(|index| {
                            0x8765_4321_fedc_ba98_u64.rotate_left(index as u32)
                        });
                    expected[base.number() as usize] = 16;
                    let operand_value =
                        expected[operand.number() as usize] as u32;
                    machine.registers().copy_from_slice(&expected);
                    expected[into.number() as usize] = held as u64;
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), expected);
                    assert_eq!(
                        &machine.linear()[24..24 + 4],
                        &(held | operand_value).to_le_bytes()
                    );
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn AtomicOrI64Little_aliases_and_memory_effect() {
    for selected in [false, true] {
        for into in REGISTERS {
            for base in REGISTERS {
                for operand in REGISTERS {
                    let program = [
                        OpCode::AtomicOrI64Little(
                            operands::AtomicOrI64Little {
                                into: integer(into),
                                base: integer(base),
                                operand: integer(operand),
                                displacement: 8,
                            },
                        ),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let held = 0xfedc_ba98_7654_3210_u64 as u64;
                    memory[24..24 + 8].copy_from_slice(&held.to_le_bytes());
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut expected: [u64; 10] =
                        core::array::from_fn(|index| {
                            0x8765_4321_fedc_ba98_u64.rotate_left(index as u32)
                        });
                    expected[base.number() as usize] = 16;
                    let operand_value =
                        expected[operand.number() as usize] as u64;
                    machine.registers().copy_from_slice(&expected);
                    expected[into.number() as usize] = held as u64;
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), expected);
                    assert_eq!(
                        &machine.linear()[24..24 + 8],
                        &(held | operand_value).to_le_bytes()
                    );
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn AtomicXorI32Little_aliases_and_memory_effect() {
    for selected in [false, true] {
        for into in REGISTERS {
            for base in REGISTERS {
                for operand in REGISTERS {
                    let program = [
                        OpCode::AtomicXorI32Little(
                            operands::AtomicXorI32Little {
                                into: integer(into),
                                base: integer(base),
                                operand: integer(operand),
                                displacement: 8,
                            },
                        ),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let held = 0xfedc_ba98_7654_3210_u64 as u32;
                    memory[24..24 + 4].copy_from_slice(&held.to_le_bytes());
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut expected: [u64; 10] =
                        core::array::from_fn(|index| {
                            0x8765_4321_fedc_ba98_u64.rotate_left(index as u32)
                        });
                    expected[base.number() as usize] = 16;
                    let operand_value =
                        expected[operand.number() as usize] as u32;
                    machine.registers().copy_from_slice(&expected);
                    expected[into.number() as usize] = held as u64;
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), expected);
                    assert_eq!(
                        &machine.linear()[24..24 + 4],
                        &(held ^ operand_value).to_le_bytes()
                    );
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn AtomicXorI64Little_aliases_and_memory_effect() {
    for selected in [false, true] {
        for into in REGISTERS {
            for base in REGISTERS {
                for operand in REGISTERS {
                    let program = [
                        OpCode::AtomicXorI64Little(
                            operands::AtomicXorI64Little {
                                into: integer(into),
                                base: integer(base),
                                operand: integer(operand),
                                displacement: 8,
                            },
                        ),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let held = 0xfedc_ba98_7654_3210_u64 as u64;
                    memory[24..24 + 8].copy_from_slice(&held.to_le_bytes());
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    let mut expected: [u64; 10] =
                        core::array::from_fn(|index| {
                            0x8765_4321_fedc_ba98_u64.rotate_left(index as u32)
                        });
                    expected[base.number() as usize] = 16;
                    let operand_value =
                        expected[operand.number() as usize] as u64;
                    machine.registers().copy_from_slice(&expected);
                    expected[into.number() as usize] = held as u64;
                    machine.enter(0).unwrap();
                    assert_eq!(machine.registers(), expected);
                    assert_eq!(
                        &machine.linear()[24..24 + 8],
                        &(held ^ operand_value).to_le_bytes()
                    );
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xadd128_every_native_alias_assignment() {
    for selected in [false, true] {
        for into_low in REGISTERS {
            for into_high in REGISTERS {
                for lhs_low in REGISTERS {
                    for lhs_high in REGISTERS {
                        for rhs_low in REGISTERS {
                            for rhs_high in REGISTERS {
                                let program = [
                                    OpCode::Xadd128(operands::Xadd128 {
                                        into_low: integer(into_low),
                                        into_high: integer(into_high),
                                        lhs_low: integer(lhs_low),
                                        lhs_high: integer(lhs_high),
                                        rhs_low: integer(rhs_low),
                                        rhs_high: integer(rhs_high),
                                    }),
                                    OpCode::Ret(operands::Ret {}),
                                ];
                                let mut memory = [0; 64];
                                let mut machine = UbpfMachine::<10, 32, 2>::new(
                                    &mut memory,
                                    Default::default(),
                                );
                                install(
                                    &mut machine,
                                    Installing {
                                        program: &program,
                                        selected,
                                    },
                                );
                                let mut expected: [u64; 10] =
                                    core::array::from_fn(|index| {
                                        0xfedc_ba98_7654_3210_u64
                                            .rotate_left(index as u32)
                                    });
                                machine.registers().copy_from_slice(&expected);
                                let left = (u128::from(
                                    expected[lhs_high.number() as usize],
                                ) << 64)
                                    | u128::from(
                                        expected[lhs_low.number() as usize],
                                    );
                                let right = (u128::from(
                                    expected[rhs_high.number() as usize],
                                ) << 64)
                                    | u128::from(
                                        expected[rhs_low.number() as usize],
                                    );
                                let answer = left.wrapping_add(right);
                                expected[into_low.number() as usize] =
                                    answer as u64;
                                expected[into_high.number() as usize] =
                                    (answer >> 64) as u64;
                                machine.enter(0).unwrap();
                                assert_eq!(machine.registers(), expected);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xsub128_every_native_alias_assignment() {
    for selected in [false, true] {
        for into_low in REGISTERS {
            for into_high in REGISTERS {
                for lhs_low in REGISTERS {
                    for lhs_high in REGISTERS {
                        for rhs_low in REGISTERS {
                            for rhs_high in REGISTERS {
                                let program = [
                                    OpCode::Xsub128(operands::Xsub128 {
                                        into_low: integer(into_low),
                                        into_high: integer(into_high),
                                        lhs_low: integer(lhs_low),
                                        lhs_high: integer(lhs_high),
                                        rhs_low: integer(rhs_low),
                                        rhs_high: integer(rhs_high),
                                    }),
                                    OpCode::Ret(operands::Ret {}),
                                ];
                                let mut memory = [0; 64];
                                let mut machine = UbpfMachine::<10, 32, 2>::new(
                                    &mut memory,
                                    Default::default(),
                                );
                                install(
                                    &mut machine,
                                    Installing {
                                        program: &program,
                                        selected,
                                    },
                                );
                                let mut expected: [u64; 10] =
                                    core::array::from_fn(|index| {
                                        0xfedc_ba98_7654_3210_u64
                                            .rotate_left(index as u32)
                                    });
                                machine.registers().copy_from_slice(&expected);
                                let left = (u128::from(
                                    expected[lhs_high.number() as usize],
                                ) << 64)
                                    | u128::from(
                                        expected[lhs_low.number() as usize],
                                    );
                                let right = (u128::from(
                                    expected[rhs_high.number() as usize],
                                ) << 64)
                                    | u128::from(
                                        expected[rhs_low.number() as usize],
                                    );
                                let answer = left.wrapping_sub(right);
                                expected[into_low.number() as usize] =
                                    answer as u64;
                                expected[into_high.number() as usize] =
                                    (answer >> 64) as u64;
                                machine.enter(0).unwrap();
                                assert_eq!(machine.registers(), expected);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xwidemul64S_every_native_alias_assignment() {
    for selected in [false, true] {
        for into_low in REGISTERS {
            for into_high in REGISTERS {
                for lhs in REGISTERS {
                    for rhs in REGISTERS {
                        let program = [
                            OpCode::Xwidemul64S(operands::Xwidemul64S {
                                into_low: integer(into_low),
                                into_high: integer(into_high),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine = UbpfMachine::<10, 32, 2>::new(
                            &mut memory,
                            Default::default(),
                        );
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0xfedc_ba98_7654_3210_u64
                                    .rotate_left(index as u32)
                            });
                        machine.registers().copy_from_slice(&expected);
                        let answer = ((expected[lhs.number() as usize] as i64
                            as i128)
                            * (expected[rhs.number() as usize] as i64 as i128))
                            as u128;
                        expected[into_low.number() as usize] = answer as u64;
                        expected[into_high.number() as usize] =
                            (answer >> 64) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(machine.registers(), expected);
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xwidemul64U_every_native_alias_assignment() {
    for selected in [false, true] {
        for into_low in REGISTERS {
            for into_high in REGISTERS {
                for lhs in REGISTERS {
                    for rhs in REGISTERS {
                        let program = [
                            OpCode::Xwidemul64U(operands::Xwidemul64U {
                                into_low: integer(into_low),
                                into_high: integer(into_high),
                                lhs: integer(lhs),
                                rhs: integer(rhs),
                            }),
                            OpCode::Ret(operands::Ret {}),
                        ];
                        let mut memory = [0; 64];
                        let mut machine = UbpfMachine::<10, 32, 2>::new(
                            &mut memory,
                            Default::default(),
                        );
                        install(
                            &mut machine,
                            Installing {
                                program: &program,
                                selected,
                            },
                        );
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0xfedc_ba98_7654_3210_u64
                                    .rotate_left(index as u32)
                            });
                        machine.registers().copy_from_slice(&expected);
                        let answer =
                            u128::from(expected[lhs.number() as usize])
                                * u128::from(expected[rhs.number() as usize]);
                        expected[into_low.number() as usize] = answer as u64;
                        expected[into_high.number() as usize] =
                            (answer >> 64) as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(machine.registers(), expected);
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xadd64_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::Xadd64(operands::Xadd64 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] =
                            left.wrapping_add(right);
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xsub64_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::Xsub64(operands::Xsub64 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] =
                            left.wrapping_sub(right);
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn Xmadd64_all_ten_channels_aliases_and_upper_bits() {
    for selected in [false, true] {
        for into in REGISTERS {
            for lhs in REGISTERS {
                for rhs in REGISTERS {
                    let program = [
                        OpCode::Xmadd64(operands::Xmadd64 {
                            into: integer(into),
                            lhs: integer(lhs),
                            rhs: integer(rhs),
                            addend: integer(Register::R9),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    let mut memory = [0; 64];
                    let mut machine = UbpfMachine::<10, 32, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    install(
                        &mut machine,
                        Installing {
                            program: &program,
                            selected,
                        },
                    );
                    for (left_value, right_value) in VALUES {
                        let mut expected: [u64; 10] =
                            core::array::from_fn(|index| {
                                0x1234_5678_9abc_def0_u64
                                    .rotate_right(index as u32)
                            });
                        expected[lhs.number() as usize] = left_value;
                        expected[rhs.number() as usize] = right_value;
                        machine.registers().copy_from_slice(&expected);
                        let left = expected[lhs.number() as usize] as u64;
                        let right = expected[rhs.number() as usize] as u64;
                        expected[into.number() as usize] = (left
                            .wrapping_mul(right)
                            .wrapping_add(expected[9] as u64))
                            as u64;
                        machine.enter(0).unwrap();
                        assert_eq!(
                            machine.registers(),
                            expected,
                            "selected={selected}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn independent_native_words_reject_unknown_tags_and_undefined_register_fields()
{
    use polyasm_format::executable::Opcode;
    use polytime_machine_ubpf::run::shape;
    for opcode in [
        Opcode::Xadd32,
        Opcode::Xmadd32,
        Opcode::Xsub32,
        Opcode::XMul32,
        Opcode::XMul64,
        Opcode::Xshl32,
        Opcode::Xshr32S,
        Opcode::Xshr32U,
        Opcode::Xshl64,
        Opcode::Xshr64S,
        Opcode::Xshr64U,
        Opcode::XDiv32S,
        Opcode::XDiv64S,
        Opcode::XDiv32U,
        Opcode::XDiv64U,
        Opcode::XRem32S,
        Opcode::XRem64S,
        Opcode::XRem32U,
        Opcode::XRem64U,
        Opcode::XBand32,
        Opcode::XBand64,
        Opcode::XBor32,
        Opcode::XBor64,
        Opcode::XBxor32,
        Opcode::XBxor64,
        Opcode::Xadd128,
        Opcode::Xsub128,
        Opcode::Xwidemul64S,
        Opcode::Xwidemul64U,
    ] {
        let word = Insn {
            opcode: 0x10,
            registers: 0,
            offset: opcode.tag() as i16,
            immediate: 0,
        };
        assert!(shape(word).is_ok());
        assert!(
            shape(Insn {
                registers: 0xaa,
                ..word
            })
            .is_err()
        );
        assert!(
            shape(Insn {
                immediate: i32::MIN,
                ..word
            })
            .is_err()
        );
    }
    for opcode in [
        Opcode::Xadd64U32,
        Opcode::Xsub64U32,
        Opcode::Xacc64U32,
        Opcode::Xand64U32,
    ] {
        for immediate in [0, i32::MIN, i32::MAX, -1] {
            let word = Insn {
                opcode: 0x10,
                registers: 0x99,
                offset: opcode.tag() as i16,
                immediate,
            };
            assert!(shape(word).is_ok());
            assert!(
                shape(Insn {
                    registers: 0xaa,
                    ..word
                })
                .is_err()
            );
        }
    }
    for opcode in [
        Opcode::AtomicAddI32Little,
        Opcode::AtomicAddI64Little,
        Opcode::AtomicAndI32Little,
        Opcode::AtomicAndI64Little,
        Opcode::AtomicOrI32Little,
        Opcode::AtomicOrI64Little,
        Opcode::AtomicXorI32Little,
        Opcode::AtomicXorI64Little,
    ] {
        let word = Insn {
            opcode: 0x11,
            registers: 0x99,
            offset: i16::MIN,
            immediate: i32::from(opcode.tag()) | (9 << 16),
        };
        assert!(shape(word).is_ok());
        assert!(
            shape(Insn {
                registers: 0xaa,
                ..word
            })
            .is_err()
        );
        assert!(
            shape(Insn {
                immediate: word.immediate | (1 << 20),
                ..word
            })
            .is_err()
        );
        assert!(
            shape(Insn {
                immediate: i32::from(opcode.tag()) | (10 << 16),
                ..word
            })
            .is_err()
        );
    }
    for opcode in [0x10, 0x11, 0x12] {
        assert!(
            shape(Insn {
                opcode,
                registers: 0,
                offset: 0,
                immediate: 0
            })
            .is_err()
        );
    }
}
