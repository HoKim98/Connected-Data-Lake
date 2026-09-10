//! Selected and directive emission preserve the same named operands across
//! boundary values and register aliases.

use polyasm_format::{
    access::AddressFamily,
    decode::{Fields, decoded},
    executable::{Opcode, OperandLayout},
    register::Register,
};
use polytime_core::machine::{Emitter, Finishing, Selecting};
use polytime_machine_verilog::{
    Body, Creating, Selected, VerilogMachine, VerilogMachineOptions,
};

#[test]
fn typed_memory_arms_preserve_widths_displacements_and_register_aliases() {
    let operations = [
        Opcode::XLoad8U32O32,
        Opcode::XLoad8S32O32,
        Opcode::XLoad16LeU32O32,
        Opcode::XLoad16LeS32O32,
        Opcode::XLoad32LeO32,
        Opcode::XLoad64LeO32,
        Opcode::XStore8O32,
        Opcode::XStore16LeO32,
        Opcode::XStore32LeO32,
        Opcode::XStore64LeO32,
        Opcode::XLoad8U32Z,
        Opcode::XLoad8S32Z,
        Opcode::XLoad16LeU32Z,
        Opcode::XLoad16LeS32Z,
        Opcode::XLoad32LeZ,
        Opcode::XLoad64LeZ,
        Opcode::XStore8Z,
        Opcode::XStore16LeZ,
        Opcode::XStore32LeZ,
        Opcode::XStore64LeZ,
        Opcode::XLoad32LeS64O32,
        Opcode::XLoad32LeS64Z,
    ];
    assert_eq!(operations.len(), 22);
    for opcode in operations {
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
                    let auxiliary =
                        if opcode.operand_layout() == OperandLayout::PackedU6 {
                            word & 0x3f
                        } else if matches!(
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
                        immediate: match opcode.operand_layout() {
                            OperandLayout::RegisterI8
                            | OperandLayout::TwoRegistersI8 => {
                                i64::from(auxiliary as i8)
                            }
                            OperandLayout::TwoRegistersU8 => {
                                i64::from(auxiliary as u8)
                            }
                            OperandLayout::RegisterI16 => {
                                i64::from(auxiliary as i16)
                            }
                            _ => i64::from(auxiliary.cast_signed()),
                        },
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
                    .unwrap_or_else(|error| {
                        panic!("{opcode:?}, word={word:x}: {error:?}")
                    });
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
                    let mut expected = [0; 8192];
                    let expected_result = machine.finish(Finishing {
                        emits: &selected,
                        into: &mut expected,
                    });
                    machine.open(0).unwrap();
                    if expected_result.is_err() {
                        assert!(
                            machine.emit(&instruction).is_err(),
                            "{opcode:?}, file={file_bits}"
                        );
                        continue;
                    }
                    let length = expected_result.unwrap();
                    let before = machine.emitted().len();
                    machine.emit(&instruction).unwrap();
                    let emitted = &machine.emitted()[before..];
                    assert_eq!(
                        emitted,
                        &expected[..length],
                        "{opcode:?}, file={file_bits}, word={word:x}, registers={registers:?}"
                    );
                    if matches!(
                        polyasm_format::access::access(opcode)
                            .map(|access| access.family),
                        Some(AddressFamily::Zero)
                    ) {
                        assert!(
                            core::str::from_utf8(emitted)
                                .unwrap()
                                .contains("== {XLEN{1'b0}}"),
                            "{opcode:?} omitted its null-base fault"
                        );
                    }
                }
            }
        }
    }
}
