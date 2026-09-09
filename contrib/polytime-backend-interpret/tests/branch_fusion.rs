//! Fused true and false branches preserve the relation and both successors.

mod fixture;

use polyasm_format::{
    bank::IntegerFile,
    executable::{self, Opcode},
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_backend_interpret::{Calling, Environment, InterpretOptions};
use polytime_backend_jit::analysis::{Bodies, Metrics, ShapeOptions, shape_ir};
use polytime_core::{Result, capability::Capabilities, machine::Emitter};

use fixture::{Body, Guest, OPERAND_OFFSET};

const LEFT: Register = Register::R20;
const RIGHT: Register = Register::R21;
const CONDITION: Register = Register::R22;
const TAKEN: u64 = 0x1234_5678_90ab_cdef;
const FALLEN: u64 = 0xfedc_ba98_7654_3210;

fn bank(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

#[derive(Default)]
struct Lent {
    registers: [u64; executable::REGISTER_SET_WIDTH],
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut []
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn call(&mut self, _: Calling<'_>) -> Result<usize> {
        panic!("no host call")
    }

    fn enter(&mut self, _: u32) -> Result<u32> {
        panic!("no external record")
    }
}

struct Case {
    opcode: Opcode,
    instruction: fn(Register) -> OpCode<'static>,
    expected: fn(u64, u64) -> bool,
}

fn cases() -> Vec<Case> {
    macro_rules! case {
        ($name:ident, $ty:ty, $relation:tt) => {
            Case {
                opcode: Opcode::$name,
                instruction: |into| OpCode::$name(operands::$name {
                    into: bank(into), lhs: bank(LEFT), rhs: bank(RIGHT),
                }),
                expected: |left, right| (left as $ty) $relation (right as $ty),
            }
        };
    }
    vec![
        case!(Xeq32, u32, ==),
        case!(Xneq32, u32, !=),
        case!(Xslt32, i32, <),
        case!(Xslteq32, i32, <=),
        case!(Xsgt32, i32, >),
        case!(Xsgteq32, i32, >=),
        case!(Xult32, u32, <),
        case!(Xulteq32, u32, <=),
        case!(Xugt32, u32, >),
        case!(Xugteq32, u32, >=),
        case!(Xeq64, u64, ==),
        case!(Xneq64, u64, !=),
        case!(Xslt64, i64, <),
        case!(Xslteq64, i64, <=),
        case!(Xsgt64, i64, >),
        case!(Xsgteq64, i64, >=),
        case!(Xult64, u64, <),
        case!(Xulteq64, u64, <=),
        case!(Xugt64, u64, >),
        case!(Xugteq64, u64, >=),
    ]
}

fn answer(body: &mut Body, value: u64) {
    body.emit(&OpCode::Xconst64(operands::Xconst64 {
        into: bank(Register::R0),
        immediate: value as i64,
    }))
    .unwrap();
    body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
}

fn opened(body: Body) -> Bodies {
    let mut guest = Guest::default();
    guest.record("branch/fusion", body);
    guest.enter(0);
    Bodies::open(&guest.build().unwrap()).unwrap()
}

fn execute(
    bodies: &Bodies,
    left: u64,
    right: u64,
    condition: u64,
    bypass: u64,
) -> u64 {
    let mut lent = Lent::default();
    lent.registers[LEFT.number() as usize] = left;
    lent.registers[RIGHT.number() as usize] = right;
    lent.registers[CONDITION.number() as usize] = condition;
    lent.registers[Register::R3.number() as usize] = bypass;
    polytime_backend_interpret::run(
        bodies,
        0,
        &mut lent,
        &InterpretOptions::default(),
        &(),
    )
    .unwrap();
    lent.registers[0]
}

#[test]
fn inverted_comparisons_and_branch_over_jump_preserve_every_relation() {
    let inputs = [
        0,
        1,
        u64::MAX,
        0x7fff_ffff,
        0x8000_0000,
        0x7fff_ffff_ffff_ffff,
        0x8000_0000_0000_0000,
        0x1234_5678_ffff_ffff,
        0xffff_ffff_0000_0000,
    ];
    let mut executed = 0;
    for case in cases() {
        for into in [CONDITION, LEFT, RIGHT] {
            // Pattern2 is the shape emitted for a bounds check: the true
            // branch jumps over a jump to the failing arm. The earlier
            // branch-over-jump pass turns it into a false branch.
            for pattern in 0..3 {
                let mut body = Body::new(OPERAND_OFFSET);
                let taken = body.label();
                let fallen = body.label();
                body.emit(&(case.instruction)(into)).unwrap();
                if pattern == 1 {
                    body.emit(&OpCode::BrIfNot(operands::BrIfNot {
                        condition: bank(into),
                        target: taken as u32,
                    }))
                    .unwrap();
                } else {
                    body.emit(&OpCode::BrIf(operands::BrIf {
                        condition: bank(into),
                        target: taken as u32,
                    }))
                    .unwrap();
                }
                if pattern == 2 {
                    body.emit(&OpCode::Jump(operands::Jump {
                        target: fallen as u32,
                    }))
                    .unwrap();
                    body.bind(taken).unwrap();
                    answer(&mut body, TAKEN);
                    body.bind(fallen).unwrap();
                    answer(&mut body, FALLEN);
                } else {
                    body.bind(fallen).unwrap();
                    answer(&mut body, FALLEN);
                    body.bind(taken).unwrap();
                    answer(&mut body, TAKEN);
                }
                let original = opened(body);
                for enabled in [false, true] {
                    let mut metrics = Metrics::default();
                    let shaped = shape_ir(
                        &original,
                        &ShapeOptions {
                            fuse_branched_comparisons: enabled,
                            fold_branch_over_jump: true,
                            ..ShapeOptions::inert()
                        },
                        &mut metrics,
                    )
                    .unwrap();
                    assert_eq!(
                        metrics.comparisons_branched,
                        u32::from(enabled),
                        "{:?}, into={into:?}, pattern={pattern}",
                        case.opcode
                    );
                    if pattern == 2 {
                        assert_eq!(metrics.branches_folded, 1);
                    }
                    for left in inputs {
                        for right in inputs {
                            let holds = (case.expected)(left, right);
                            let takes =
                                if pattern == 1 { !holds } else { holds };
                            let expected = if takes { TAKEN } else { FALLEN };
                            assert_eq!(
                                execute(
                                    &shaped,
                                    left,
                                    right,
                                    0x8000_0000_0000_0000,
                                    0
                                ),
                                expected,
                                "{:?}, into={into:?}, pattern={pattern}, enabled={enabled}, left={left:#x}, right={right:#x}",
                                case.opcode
                            );
                            executed += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(executed, 29_160);
}

#[test]
fn a_live_boolean_or_an_entry_on_the_branch_prevents_fusion() {
    for landed in [false, true] {
        let mut body = Body::new(OPERAND_OFFSET);
        let branch = body.label();
        let taken = body.label();
        if landed {
            body.emit(&OpCode::BrIf(operands::BrIf {
                condition: bank(Register::R3),
                target: branch as u32,
            }))
            .unwrap();
        }
        body.emit(&OpCode::Xult64(operands::Xult64 {
            into: bank(CONDITION),
            lhs: bank(LEFT),
            rhs: bank(RIGHT),
        }))
        .unwrap();
        body.bind(branch).unwrap();
        body.emit(&OpCode::BrIfNot(operands::BrIfNot {
            condition: bank(CONDITION),
            target: taken as u32,
        }))
        .unwrap();
        if landed {
            answer(&mut body, FALLEN);
        } else {
            body.emit(&OpCode::Xmov(operands::Xmov {
                into: bank(Register::R0),
                from: bank(CONDITION),
            }))
            .unwrap();
            body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        }
        body.bind(taken).unwrap();
        answer(&mut body, TAKEN);
        let original = opened(body);
        let mut metrics = Metrics::default();
        let shaped = shape_ir(
            &original,
            &ShapeOptions {
                fuse_branched_comparisons: true,
                ..ShapeOptions::inert()
            },
            &mut metrics,
        )
        .unwrap();
        assert_eq!(metrics.comparisons_branched, 0);
        for (left, right) in [(0, 1), (1, 0), (u64::MAX, u64::MAX)] {
            for condition in [0, 1, 0x8000_0000_0000_0000] {
                for bypass in [0, 1] {
                    let holds = if landed && bypass != 0 {
                        condition != 0
                    } else {
                        left < right
                    };
                    let expected = if !holds {
                        TAKEN
                    } else if landed {
                        FALLEN
                    } else {
                        1
                    };
                    assert_eq!(
                        execute(&shaped, left, right, condition, bypass),
                        expected,
                        "landed={landed}, left={left}, right={right}, condition={condition}, bypass={bypass}"
                    );
                }
            }
        }
    }
}
