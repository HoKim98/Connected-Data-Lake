//! What a private slot holds across calls, siblings and recursion.

mod fixture;

use ::wasm_direct_core::{error::ErrorKind, primitive::BigPrimitive};

use ::polyasm_format::{executable::Opcode, register::Register};
use ::polytime_backend_pulley::{
    Interpreter, InterpreterConfiguration, PulleyBackend, PulleyOptions, Status,
};

use crate::fixture::{
    Built, Recipe, constant,
    consts::{DEEP, FILE, RECURSION},
    from_recipes, returns,
};

/// Answers one instruction moving a register through the private slot named.
fn slot(opcode: Opcode, register: Register, index: u16) -> Built {
    let mut operands = vec![register.number()];
    operands.extend_from_slice(&index.to_le_bytes());
    Built::Plain(opcode, operands)
}

#[test]
fn private_values_survive_calls_without_addressing_linear_memory() {
    let input = 0x1234_5678_abcd_ef01;
    let program = from_recipes(vec![
        Recipe {
            name: "a-caller",
            built: vec![
                constant(Register::R0, input),
                slot(Opcode::XSpill64, Register::R0, u16::MAX),
                Built::Enter("b-callee"),
                slot(Opcode::XRestore64, Register::R0, u16::MAX),
                returns(),
            ],
        },
        Recipe {
            name: "b-callee",
            built: vec![
                constant(Register::R0, !input),
                slot(Opcode::XSpill64, Register::R0, u16::MAX),
                slot(Opcode::XRestore64, Register::R1, u16::MAX),
                returns(),
            ],
        },
        Recipe {
            name: "c-undefined",
            built: vec![
                slot(Opcode::XRestore64, Register::R0, u16::MAX),
                returns(),
            ],
        },
    ]);
    let backend = PulleyBackend::new(PulleyOptions::default());
    let (bodies, _) = backend.open(program.bytes()).expect("a program opens");
    let mut linear = [0xa5; 64];
    let mut interpreter =
        Interpreter::<FILE, DEEP>::new(InterpreterConfiguration {
            bodies: &bodies,
            linear: &mut linear,
            options: backend.options(),
        });
    assert_eq!(
        interpreter.enter(0, &mut ()).expect("a body steps"),
        Status::Returned
    );
    assert_eq!(interpreter.registers()[0], input);
    assert_eq!(interpreter.registers()[1], !input);
    assert_eq!(interpreter.linear(), &[0xa5; 64]);
    let error = interpreter
        .enter(2, &mut ())
        .expect_err("a restore of a foreign value stops the run");
    assert!(matches!(error.kind(), ErrorKind::InvalidData));
}

#[test]
fn a_callee_restores_its_own_values_alone() {
    for sibling in [false, true] {
        let mut caller = vec![constant(Register::R0, 42)];
        if sibling {
            caller.push(Built::Enter("b-writer"));
        } else {
            caller.push(slot(Opcode::XSpill64, Register::R0, 0));
        }
        caller.extend([Built::Enter("c-reader"), returns()]);
        let program = from_recipes(vec![
            Recipe {
                name: "a-caller",
                built: caller,
            },
            Recipe {
                name: "b-writer",
                built: vec![slot(Opcode::XSpill64, Register::R0, 0), returns()],
            },
            Recipe {
                name: "c-reader",
                built: vec![
                    slot(Opcode::XRestore64, Register::R0, 0),
                    returns(),
                ],
            },
        ]);
        let backend = PulleyBackend::new(PulleyOptions::default());
        let (bodies, _) =
            backend.open(program.bytes()).expect("a program opens");
        let mut linear = [];
        let mut interpreter =
            Interpreter::<FILE, DEEP>::new(InterpreterConfiguration {
                bodies: &bodies,
                linear: &mut linear,
                options: backend.options(),
            });
        let error = interpreter
            .enter(0, &mut ())
            .expect_err("a restore of a foreign value stops the run");
        assert!(matches!(error.kind(), ErrorKind::InvalidData));
    }
}

#[test]
fn recursive_invocations_keep_distinct_values_in_the_same_slot() {
    let program = from_recipes(vec![Recipe {
        name: "recursive",
        built: vec![
            slot(Opcode::XSpill64, Register::R1, u16::MAX),
            Built::Against(Opcode::BrIfXeq64I8, Register::R1, 0, 4),
            Built::Plain(
                Opcode::Xsub64U8,
                vec![Register::R1.number(), Register::R1.number(), 1],
            ),
            Built::Enter("recursive"),
            slot(Opcode::XRestore64, Register::R1, u16::MAX),
            Built::Plain(
                Opcode::Xadd64,
                (u16::from(Register::R1.number()) << 10)
                    .to_le_bytes()
                    .to_vec(),
            ),
            returns(),
        ],
    }]);
    let backend = PulleyBackend::new(PulleyOptions::default());
    let (bodies, _) = backend.open(program.bytes()).expect("a program opens");
    let mut linear = [];
    let mut interpreter =
        Interpreter::<FILE, RECURSION>::new(InterpreterConfiguration {
            bodies: &bodies,
            linear: &mut linear,
            options: backend.options(),
        });
    for depth in 0..u64::from_usize(RECURSION) {
        interpreter.registers()[0] = 0;
        interpreter.registers()[1] = depth;
        assert_eq!(
            interpreter.enter(0, &mut ()).expect("a body steps"),
            Status::Returned
        );
        assert_eq!(interpreter.registers()[0], depth * (depth + 1) / 2);
        assert_eq!(interpreter.registers()[1], depth);
    }
}
