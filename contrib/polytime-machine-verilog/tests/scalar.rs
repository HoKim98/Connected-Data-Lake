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
};

#[test]
fn typed_scalar_arms_preserve_widths_constants_and_register_aliases() {
    let operations = [
        Opcode::Xadd32UoverflowTrap,
        Opcode::Xadd64UoverflowTrap,
        Opcode::XaddBrIfXneq32I32,
        Opcode::XaddBrIfXneq64I32,
        Opcode::Xacc32U32,
        Opcode::Xacc64U32,
        Opcode::Xand32U32,
        Opcode::Xand64U32,
        Opcode::Xmadd32,
        Opcode::Xmadd64,
        Opcode::Xctz32,
        Opcode::Xctz64,
        Opcode::Xclz32,
        Opcode::Xclz64,
        Opcode::Xpopcnt32,
        Opcode::Xpopcnt64,
        Opcode::Xrotl32,
        Opcode::Xrotl64,
        Opcode::Xrotr32,
        Opcode::Xrotr64,
        Opcode::Xshl32,
        Opcode::Xshr32S,
        Opcode::Xshr32U,
        Opcode::Xshl64,
        Opcode::Xshr64S,
        Opcode::Xshr64U,
        Opcode::Xshl32U6,
        Opcode::Xshr32SU6,
        Opcode::Xshr32UU6,
        Opcode::Xshl64U6,
        Opcode::Xshr64SU6,
        Opcode::Xshr64UU6,
        Opcode::Xeq64,
        Opcode::Xneq64,
        Opcode::Xslt64,
        Opcode::Xslteq64,
        Opcode::Xult64,
        Opcode::Xulteq64,
        Opcode::Xeq32,
        Opcode::Xneq32,
        Opcode::Xslt32,
        Opcode::Xslteq32,
        Opcode::Xult32,
        Opcode::Xulteq32,
        Opcode::Zext8,
        Opcode::Zext16,
        Opcode::Zext32,
        Opcode::Sext8,
        Opcode::Sext16,
        Opcode::Sext32,
        Opcode::XAbs32,
        Opcode::XAbs64,
        Opcode::Xmin32U,
        Opcode::Xmin32S,
        Opcode::Xmax32U,
        Opcode::Xmax32S,
        Opcode::Xmin64U,
        Opcode::Xmin64S,
        Opcode::Xmax64U,
        Opcode::Xmax64S,
        Opcode::XSelect32,
        Opcode::XSelect64,
        Opcode::Xsgt32,
        Opcode::Xsgteq32,
        Opcode::Xugt32,
        Opcode::Xugteq32,
        Opcode::Xsgt64,
        Opcode::Xsgteq64,
        Opcode::Xugt64,
        Opcode::Xugteq64,
        Opcode::Xlowbits32U6,
        Opcode::Xlowbits64U6,
        Opcode::Xmov,
        Opcode::Xzero,
        Opcode::Xone,
        Opcode::Xconst8,
        Opcode::Xconst16,
        Opcode::Xconst32,
        Opcode::Xconst64,
        Opcode::Xadd32,
        Opcode::Xadd32U8,
        Opcode::Xadd32U32,
        Opcode::Xadd64,
        Opcode::Xadd64U8,
        Opcode::Xadd64U32,
        Opcode::Xsub32,
        Opcode::Xsub32U8,
        Opcode::Xsub32U32,
        Opcode::Xsub64,
        Opcode::Xsub64U8,
        Opcode::Xsub64U32,
        Opcode::XMul32,
        Opcode::Xmul32S8,
        Opcode::Xmul32S32,
        Opcode::XMul64,
        Opcode::Xmul64S8,
        Opcode::Xmul64S32,
        Opcode::Xneg32,
        Opcode::Xneg64,
        Opcode::XDiv32S,
        Opcode::XDiv64S,
        Opcode::XDiv32U,
        Opcode::XDiv64U,
        Opcode::XRem32S,
        Opcode::XRem64S,
        Opcode::XRem32U,
        Opcode::XRem64U,
        Opcode::XBand32,
        Opcode::Xband32S8,
        Opcode::Xband32S32,
        Opcode::XBand64,
        Opcode::Xband64S8,
        Opcode::Xband64S32,
        Opcode::XBor32,
        Opcode::Xbor32S8,
        Opcode::Xbor32S32,
        Opcode::XBor64,
        Opcode::Xbor64S8,
        Opcode::Xbor64S32,
        Opcode::XBxor32,
        Opcode::Xbxor32S8,
        Opcode::Xbxor32S32,
        Opcode::XBxor64,
        Opcode::Xbxor64S8,
        Opcode::Xbxor64S32,
        Opcode::XBnot32,
        Opcode::XBnot64,
    ];
    assert_eq!(operations.len(), 127);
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
