//! Selected and directive emission preserve the same named operands across
//! boundary values and register aliases.

use polyasm_format::{
    decode::{Fields, decoded},
    executable::{Opcode, OperandLayout},
    register::Register,
};
use polytime_core::machine::{Emitter, Finishing, Selecting};
use polytime_machine_verilog::{
    Body, Creating, Selected, VerilogMachine, VerilogMachineOptions,
    decode::comparison,
};

#[test]
fn selected_tables_own_all_arms_and_remain_one_instruction() {
    use polyasm_format::{
        bank::IntegerFile,
        operands::{
            OpCode,
            carried::{BrTable32, Ret},
        },
        register::Banked,
    };
    let arms = [Some(3); 17];
    let table = OpCode::BrTable32(BrTable32 {
        index: Banked {
            register: Register::R1,
            file: IntegerFile,
        },
        arms: &arms,
    });
    let mut object = [0; 16384];
    let bodies = [Body::default()];
    let mut machine = VerilogMachine::<32>::new(Creating {
        code: &[],
        bodies: &bodies,
        linear: &mut [],
        object: &mut object,
        options: VerilogMachineOptions::default(),
    })
    .unwrap();
    let mut short = [Selected::default(); 16];
    assert!(
        machine
            .select(Selecting {
                into: &mut short,
                opcode: &table
            })
            .is_err()
    );
    assert!(short.iter().all(|slot| slot.opcode().is_err()));
    let mut selected = [Selected::default(); 18];
    assert_eq!(
        machine
            .select(Selecting {
                into: &mut selected,
                opcode: &table
            })
            .unwrap(),
        17
    );
    machine
        .select(Selecting {
            into: &mut selected[17..],
            opcode: &OpCode::Ret(Ret {}),
        })
        .unwrap();
    let mut expected = [0; 16384];
    let length = machine
        .finish(Finishing {
            emits: &selected,
            into: &mut expected,
        })
        .unwrap();
    machine.open(0).unwrap();
    let start = machine.emitted().len();
    machine.emit(&table).unwrap();
    machine.emit(&OpCode::Ret(Ret {})).unwrap();
    assert_eq!(&machine.emitted()[start..], &expected[..length]);
    assert!(
        machine
            .finish(Finishing {
                emits: &selected[..16],
                into: &mut expected
            })
            .is_err()
    );
}

#[test]
fn typed_branches_preserve_signed_immediates_widths_and_register_aliases() {
    let branches: Vec<_> = (0..=u16::MAX)
        .filter_map(Opcode::from_tag)
        .filter(|opcode| comparison(*opcode).is_some())
        .collect();
    assert_eq!(branches.len(), 62);
    for opcode in branches {
        for file_bits in [32, 64] {
            for registers in [
                [Register::R0; 6],
                [
                    Register::R1,
                    Register::R2,
                    Register::R3,
                    Register::R4,
                    Register::R5,
                    Register::R6,
                ],
                [Register::R7; 6],
            ] {
                for word in
                    [0, 1, 0x7f, 0x80, 0xff, 0x7fff_ffff, 0x8000_0000, u32::MAX]
                {
                    let auxiliary = if matches!(
                        opcode.operand_layout(),
                        OperandLayout::RegisterImmediate8Target
                    ) {
                        word & 0xff
                    } else {
                        word
                    };
                    let instruction = decoded(&Fields {
                        opcode,
                        registers: registers.map(Some),
                        immediate: i64::from(auxiliary.cast_signed()),
                        auxiliary,
                        step: 1,
                        mask: 0,
                        landing: Some(7),
                        address: 0,
                        target_index: 0,
                        target_offset: 0,
                        arms: &[],
                        site: 0,
                    })
                    .unwrap();
                    let mut linear = vec![0; 65536];
                    let mut object = vec![0; 65536];
                    let bodies = [Body::default()];
                    let mut machine = VerilogMachine::<8>::new(Creating {
                        code: &[],
                        bodies: &bodies,
                        linear: &mut linear,
                        object: &mut object,
                        options: VerilogMachineOptions {
                            register_bits: file_bits,
                            ..VerilogMachineOptions::default()
                        },
                    })
                    .unwrap();
                    let mut selected = [Selected::default()];
                    assert_eq!(
                        machine
                            .select(Selecting {
                                into: &mut selected,
                                opcode: &instruction
                            })
                            .unwrap(),
                        1
                    );
                    let mut expected = [0; 1024];
                    let length = machine
                        .finish(Finishing {
                            emits: &selected,
                            into: &mut expected,
                        })
                        .unwrap();
                    machine.open(0).unwrap();
                    let before = machine.emitted().len();
                    machine.emit(&instruction).unwrap();
                    assert_eq!(
                        &machine.emitted()[before..],
                        &expected[..length],
                        "{opcode:?}, file={file_bits}, word={word:x}, registers={registers:?}"
                    );
                }
            }
        }
    }
}
