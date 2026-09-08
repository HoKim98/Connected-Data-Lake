//! Selection keeps variable table arms and relocates logical step labels.

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Finishing, Labeled, Selecting};
use polytime_machine_ebpf::Insn;
use polytime_machine_ubpf::{Environment, Selected, UbpfMachine};

const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

#[test]
fn selected_and_direct_tables_relocate_forward_backward_and_default_arms() {
    let arms = [Some(4), Some(6), Some(8)];
    let program = [
        OpCode::Jump(operands::Jump { target: 2 }),
        OpCode::Ret(operands::Ret {}),
        OpCode::BrTable32(operands::BrTable32 {
            index: integer(Register::R9),
            arms: &arms,
        }),
        OpCode::Trap(operands::Trap { site: 0 }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 0x1_0000_0011,
        }),
        OpCode::Jump(operands::Jump { target: 10 }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 0x2_0000_0022,
        }),
        OpCode::Jump(operands::Jump { target: 10 }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 0x3_0000_0033,
        }),
        OpCode::Jump(operands::Jump { target: 10 }),
        OpCode::BrTable32(operands::BrTable32 {
            index: integer(Register::R8),
            arms: &[Some(1)],
        }),
    ];
    let mut direct_memory = [0; 64];
    let mut direct =
        UbpfMachine::<10, 64, 2>::new(&mut direct_memory, Default::default());
    direct.open(0).unwrap();
    for (index, opcode) in program.iter().enumerate() {
        direct.emit_label(Labeled { step: index as u32 }).unwrap();
        direct.emit(opcode).unwrap();
    }
    direct.close().unwrap();
    let mut emits = [Selected::default(); 32];
    let mut length = 0;
    for opcode in &program {
        length += direct
            .select(Selecting {
                opcode,
                into: &mut emits[length..],
            })
            .unwrap();
    }
    assert_eq!(length, program.len() + 4);
    let mut bytes = [0; 512];
    let bytes = direct
        .finish(Finishing {
            emits: &emits[..length],
            into: &mut bytes,
        })
        .map(|length| bytes[..length].to_vec())
        .unwrap();
    let words: Vec<_> = bytes
        .chunks_exact(8)
        .map(|bytes| Insn {
            opcode: bytes[0],
            registers: bytes[1],
            offset: i16::from_le_bytes(bytes[2..4].try_into().unwrap()),
            immediate: i32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        })
        .collect();
    assert_eq!(direct.instructions(), words);
    let mut selected_memory = [0; 64];
    let mut selected =
        UbpfMachine::<10, 64, 2>::new(&mut selected_memory, Default::default());
    selected.adopt(0, &words).unwrap();
    for index in [
        0,
        1,
        2,
        3,
        u32::MAX as u64,
        1 << 32,
        (1 << 32) | 1,
        u64::MAX,
    ] {
        let expected = match index as u32 {
            0 => 0x1_0000_0011,
            1 => 0x2_0000_0022,
            _ => 0x3_0000_0033,
        };
        let mut registers = core::array::from_fn::<_, 10, _>(|index| {
            0xface_0123_4567_89ab_u64.rotate_right(index as u32)
        });
        registers[9] = index;
        direct.registers().copy_from_slice(&registers);
        selected.registers().copy_from_slice(&registers);
        direct.enter(0).unwrap();
        selected.enter(0).unwrap();
        registers[0] = expected;
        assert_eq!(direct.registers(), registers);
        assert_eq!(selected.registers(), registers);
    }
    for prefix in 1..=4 {
        assert!(selected.adopt(0, &words[2..2 + prefix]).is_err());
    }
}

#[test]
fn selection_rejects_missing_default_unknown_arms_and_insufficient_storage() {
    let mut memory = [0; 64];
    let machine =
        UbpfMachine::<10, 64, 2>::new(&mut memory, Default::default());
    let mut emits = [Selected::default(); 4];
    for arms in [&[][..], &[None][..]] {
        assert!(
            machine
                .select(Selecting {
                    opcode: &OpCode::BrTable32(operands::BrTable32 {
                        index: integer(Register::R9),
                        arms
                    }),
                    into: &mut emits
                })
                .is_err()
        );
        assert_eq!(emits, [Selected::default(); 4]);
    }
    let opcode = OpCode::BrTable32(operands::BrTable32 {
        index: integer(Register::R9),
        arms: &[Some(0), Some(1)],
    });
    assert!(
        machine
            .select(Selecting {
                opcode: &opcode,
                into: &mut emits[..2]
            })
            .is_err()
    );
    let count = machine
        .select(Selecting {
            opcode: &opcode,
            into: &mut emits,
        })
        .unwrap();
    let mut output = [0; 64];
    assert!(
        machine
            .finish(Finishing {
                emits: &emits[..count - 1],
                into: &mut output
            })
            .is_err()
    );
    assert!(
        machine
            .finish(Finishing {
                emits: &emits[1..count],
                into: &mut output
            })
            .is_err()
    );
    assert!(
        machine
            .finish(Finishing {
                emits: &emits[..count],
                into: &mut output
            })
            .is_err()
    );
}
