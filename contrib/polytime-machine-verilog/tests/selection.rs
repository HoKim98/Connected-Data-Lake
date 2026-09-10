//! Owned named selection, output bounds, and isolation from the live machine.

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Finishing, Selecting};
use polytime_machine_verilog::{Body, Creating, Selected, VerilogMachine};

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

#[test]
fn retained_rows_outlive_inputs_and_finish_without_changing_the_live_writer() {
    let mut linear = [0; 64];
    let mut object = [0; 32768];
    let bodies = [Body::default()];
    let mut machine = VerilogMachine::<8>::new(Creating {
        code: &[],
        bodies: &bodies,
        linear: &mut linear,
        object: &mut object,
        options: Default::default(),
    })
    .unwrap();
    let mut selected = [Selected::default(); 3];
    {
        let instructions = [
            OpCode::Xconst64(operands::Xconst64 {
                immediate: -7,
                into: integer(Register::R6),
            }),
            OpCode::Xmov(operands::Xmov {
                from: integer(Register::R6),
                into: integer(Register::R2),
            }),
            OpCode::Jump(operands::Jump { target: 23 }),
        ];
        for (slot, instruction) in selected.iter_mut().zip(&instructions) {
            machine
                .select(Selecting {
                    into: core::slice::from_mut(slot),
                    opcode: instruction,
                })
                .unwrap();
            assert_eq!(slot.opcode().unwrap(), instruction.opcode());
        }
    }
    machine.open(0).unwrap();
    machine.emit(&OpCode::Nop(operands::Nop {})).unwrap();
    let before = machine.emitted().to_vec();
    let mut bytes = [0; 8192];
    let length = machine
        .finish(Finishing {
            emits: &selected,
            into: &mut bytes,
        })
        .unwrap();
    let text = core::str::from_utf8(&bytes[..length]).unwrap();
    assert!(text.contains("x[6] <= 64'hfffffffffffffff9;"), "{text}");
    assert!(text.contains("x[2] <= x[6];"), "{text}");
    assert!(text.contains("0: begin"), "{text}");
    assert!(text.contains("1: begin"), "{text}");
    assert!(text.contains("2: begin"), "{text}");
    assert!(text.contains("pc <= 32'd23;"), "{text}");
    assert_eq!(machine.emitted(), before);
    assert_eq!(machine.cycles(), 0);
    assert_eq!(machine.retired(), 0);
    machine.emit(&OpCode::Nop(operands::Nop {})).unwrap();
    let next =
        core::str::from_utf8(&machine.emitted()[before.len()..]).unwrap();
    assert!(next.contains("32'd1: begin"), "{next}");
}

#[test]
fn empty_slots_and_short_outputs_are_refused_and_can_be_retried() {
    let mut linear = [0; 64];
    let mut object = [0; 32768];
    let machine = VerilogMachine::<8>::new(Creating {
        code: &[],
        bodies: &[],
        linear: &mut linear,
        object: &mut object,
        options: Default::default(),
    })
    .unwrap();
    let mut selected = [Selected::default()];
    assert!(selected[0].opcode().is_err());
    let mut bytes = [0; 8192];
    assert!(
        machine
            .finish(Finishing {
                emits: &selected,
                into: &mut bytes
            })
            .is_err()
    );
    let nop = OpCode::Nop(operands::Nop {});
    assert!(
        machine
            .select(Selecting {
                into: &mut [],
                opcode: &nop
            })
            .is_err()
    );
    machine
        .select(Selecting {
            into: &mut selected,
            opcode: &nop,
        })
        .unwrap();
    let mut guarded = [0xa5; 16];
    assert!(
        machine
            .finish(Finishing {
                emits: &selected,
                into: &mut guarded[4..12],
            })
            .is_err()
    );
    assert_eq!(&guarded[..4], &[0xa5; 4]);
    assert_eq!(&guarded[12..], &[0xa5; 4]);
    assert!(
        machine
            .finish(Finishing {
                emits: &selected,
                into: &mut bytes
            })
            .unwrap()
            > 0
    );
    assert!(machine.emitted().is_empty());
}
