mod fixture;

use polyasm_format::{executable::Opcode, register::Register};
use polytime_backend_pulley::{
    Interpreter, InterpreterConfiguration, PulleyBackend, PulleyOptions,
    SilentHost, Status,
};

#[test]
fn byte_reversal_preserves_each_width_and_register_alias() {
    for opcode in [Opcode::Bswap16, Opcode::Bswap32, Opcode::Bswap64] {
        for source in [Register::R0, Register::R1] {
            let program = fixture::from_recipes(vec![fixture::Recipe {
                name: "reverse",
                built: vec![
                    fixture::Built::Plain(
                        opcode,
                        vec![Register::R0.number(), source.number()],
                    ),
                    fixture::returns(),
                ],
            }]);
            let backend = PulleyBackend::new(PulleyOptions::default());
            let (bodies, _) = backend.open(program.bytes()).unwrap();
            let mut linear = [0xa5; 64];
            let mut interpreter =
                Interpreter::<32, 16>::new(InterpreterConfiguration {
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
                        Opcode::Bswap32 => {
                            u64::from((input as u32).swap_bytes())
                        }
                        Opcode::Bswap64 => input.swap_bytes(),
                        _ => unreachable!(),
                    };
                    interpreter.registers()[usize::from(source.number())] =
                        input;
                    assert_eq!(
                        interpreter.enter(0, &mut SilentHost).unwrap(),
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
