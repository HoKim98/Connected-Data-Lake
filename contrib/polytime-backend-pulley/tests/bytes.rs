//! What byte reversal leaves in a register, at every width it names.

mod fixture;

use ::polyasm_format::{executable::Opcode, register::Register};
use ::polytime_backend_pulley::{
    Interpreter, InterpreterConfiguration, PulleyBackend, PulleyOptions, Status,
};

use crate::fixture::{
    Recipe,
    consts::{DEEP, FILE},
    from_recipes, plain, returns,
};

#[test]
fn byte_reversal_preserves_each_width_and_register_alias() {
    for opcode in [Opcode::Bswap16, Opcode::Bswap32, Opcode::Bswap64] {
        for source in [Register::R0, Register::R1] {
            let program = from_recipes(vec![Recipe {
                name: "reverse",
                built: vec![plain(opcode, &[Register::R0, source]), returns()],
            }]);
            let backend = PulleyBackend::new(PulleyOptions::default());
            let (bodies, _) =
                backend.open(program.bytes()).expect("a program opens");
            let mut linear = [0xa5; 64];
            let mut interpreter =
                Interpreter::<FILE, DEEP>::new(InterpreterConfiguration {
                    bodies: &bodies,
                    linear: &mut linear,
                    options: backend.options(),
                });
            for upper in [
                0,
                0xffff_ffff_ffff_0000,
                0x1234_5678_9abc_0000,
                0x8000_0000_0000_0000,
            ] {
                for lower in 0..=u16::MAX {
                    let input = upper | u64::from(lower);
                    let expected = match opcode {
                        Opcode::Bswap16 => u64::from(lower.swap_bytes()),
                        Opcode::Bswap32 => input.swap_bytes() >> 32,
                        Opcode::Bswap64 => input.swap_bytes(),
                        _ => unreachable!(),
                    };
                    interpreter.registers()[usize::from(source.number())] =
                        input;
                    assert_eq!(
                        interpreter.enter(0, &mut ()).expect("a body steps"),
                        Status::Returned
                    );
                    assert_eq!(
                        interpreter.registers()[0],
                        expected,
                        "{opcode:?} {source:?} {input:#018x}"
                    );
                }
            }
            assert_eq!(interpreter.linear(), &[0xa5; 64]);
        }
    }
}
