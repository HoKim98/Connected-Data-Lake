//! Function-local jump tables must reach labels in their own emitted body.

use polyasm_format::{
    executable::OperandLayout,
    ir::{Program, Site},
    operands::OpCode,
};
use polytime_backend_jit::{
    Capabilities,
    analysis::{
        Metrics, ShapeOptions,
        recording::{Directive, RecordingMachine},
        shape,
        steps::{Bodies, Rebasing, Window, program_target},
    },
    walk::{self, Shape},
};

/// Both subjects are actual Rust compilations. The first contains one switch
/// function; the second contains a switch after other functions.
fn subjects() -> [Vec<u8>; 2] {
    ["POLYTIME_FIRST_SWITCH_POLY", "POLYTIME_LATER_SWITCH_POLY"].map(|name| {
        let path = std::env::var_os(name).unwrap_or_else(|| {
            panic!("{name} must name a compiled Rust switch")
        });
        std::fs::read(path).expect("the compiled Rust switch is readable")
    })
}

#[test]
fn rust_switches_keep_local_arms_through_both_opening_paths() {
    let mut first_tables = 0;
    let mut later_tables = 0;
    for bytes in subjects() {
        let opened = Bodies::open(&bytes).unwrap();
        let reopened = Bodies::from_ir(&opened).unwrap();
        for body in opened.bodies() {
            for (index, step) in opened.window(body).iter().enumerate() {
                if step.opcode.operand_layout() != OperandLayout::JumpTable {
                    continue;
                }
                if body.first == 0 {
                    first_tables += 1;
                } else {
                    later_tables += 1;
                }
                let site = Site {
                    record: body.record,
                    index: index as u32,
                };
                let Some(OpCode::BrTable32(before)) = opened.at(site) else {
                    panic!("the switch must remain a branch table")
                };
                let Some(OpCode::BrTable32(after)) = reopened.at(site) else {
                    panic!("reopening must preserve the branch table")
                };
                assert_eq!(before, after);
                for arm in opened.table(step) {
                    let local = arm.expect("compiled table arm has a landing");
                    assert!(local < body.count);
                    let global = program_target(Rebasing {
                        index: *arm,
                        window: Window {
                            first: body.first,
                            count: body.count,
                        },
                    })
                    .unwrap();
                    assert_eq!(global, body.first + local);
                    assert_eq!(
                        opened.steps()[global as usize].pc,
                        reopened
                            .window(&reopened.bodies()[body.record as usize])
                            [local as usize]
                            .pc
                    );
                }
            }
        }
    }
    assert!(
        first_tables > 0,
        "the first-function regression was exercised"
    );
    assert!(
        later_tables > 0,
        "the cross-function regression was exercised"
    );
}

#[test]
fn rust_switches_emit_labels_in_the_function_being_compiled() {
    let mut tables = 0;
    for bytes in subjects() {
        for options in [ShapeOptions::inert(), ShapeOptions::default()] {
            let bodies =
                shape(&bytes, &options, &mut Metrics::default()).unwrap();
            for body in bodies.bodies() {
                if !bodies.window(body).iter().any(|step| {
                    step.live
                        && step.opcode.operand_layout()
                            == OperandLayout::JumpTable
                }) {
                    continue;
                }
                let mut machine = RecordingMachine::<32> {
                    capabilities: Capabilities::NATIVE,
                    ..Default::default()
                };
                let mut plan = Vec::new();
                walk::direct(walk::Directing {
                    bodies: &bodies,
                    body,
                    plugin: &(),
                    machine: &mut machine,
                    scratch: &mut plan,
                    placed: &[],
                    here: 0,
                    forwarding: false,
                    widening: false,
                    turning: false,
                    ending: false,
                })
                .unwrap();

                let directed: Vec<_> = machine
                    .directives
                    .iter()
                    .filter(|directive| directive.steps())
                    .collect();
                let mut ordinal = 0;
                let positions: Vec<_> = plan
                    .iter()
                    .map(|(index, shape)| {
                        let position = (*index, ordinal);
                        ordinal += shape.directives();
                        position
                    })
                    .collect();
                for ((index, shape), (_, first)) in plan.iter().zip(&positions)
                {
                    if !matches!(shape, Shape::Table(_)) {
                        continue;
                    }
                    tables += 1;
                    let step = &bodies.steps()[*index as usize];
                    for (slot, arm) in bodies.table(step).iter().enumerate() {
                        let local = arm.expect("a switch arm names a step");
                        assert!(local < body.count);
                        let global = body.first + local;
                        let live = (global as usize
                            ..(body.first + body.count) as usize)
                            .find(|index| bodies.steps()[*index].live)
                            .unwrap();
                        let expected = positions
                            .iter()
                            .find(|(index, _)| *index as usize == live)
                            .map(|(_, ordinal)| *ordinal)
                            .unwrap();
                        assert_eq!(
                            directed[*first as usize + slot].target(),
                            Some(expected)
                        );
                        assert!(
                            machine
                                .directives
                                .contains(&Directive::Label { step: expected }),
                            "the table must reach an emitted label in record {}",
                            body.record
                        );
                    }
                }
            }
        }
    }
    assert!(
        tables >= 4,
        "both function positions and both shaping policies ran"
    );
}
