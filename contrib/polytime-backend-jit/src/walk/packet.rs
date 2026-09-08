//! Packet storage must remain distinct throughout JIT analysis and emission.

use super::{Directed, Moving, Shape, traffic};
use crate::analysis::{
    Metrics, ShapeOptions, passes,
    recording::{Directive, RecordingMachine},
    steps::Bodies,
};
use alloc::{vec, vec::Vec};
use polyasm_format::{
    bank::{Bank, IntegerFile},
    error::{Error, ErrorKind},
    executable::Opcode,
    ir::{Program, Record, Site},
    operands::{self, OpCode},
    packet::{self, Reads},
    register::{Banked, Register},
    result::Result as FormatResult,
};
use polytime_core::{
    capability::Capabilities,
    machine::{Emitter, Forwarded},
    plugin::{Guard, Touched},
};

struct PacketProgram {
    instructions: Vec<OpCode<'static>>,
}

impl Program for PacketProgram {
    fn entry(&self) -> Option<u32> {
        Some(0)
    }

    fn records(&self) -> u32 {
        1
    }

    fn record(&self, ordinal: u32) -> Option<Record> {
        (ordinal == 0).then_some(Record {
            ordinal,
            steps: u32::try_from(self.instructions.len()).unwrap(),
            pc: 0,
            code_size: u32::try_from(self.instructions.len() * 16).unwrap(),
            answers: Some(1),
        })
    }

    fn record_name(&self, _ordinal: u32) -> &str {
        "packet"
    }

    fn length(&self, record: u32) -> u32 {
        self.record(record).map_or(0, |record| record.steps)
    }

    fn at(&self, site: Site) -> Option<OpCode<'_>> {
        (site.record == 0)
            .then(|| self.instructions.get(site.index as usize).copied())
            .flatten()
    }

    fn callee(&self, _site: Site) -> Option<u32> {
        None
    }

    fn counter(&self, site: Site) -> Option<u32> {
        self.at(site).map(|_| site.index)
    }

    fn replace(
        &mut self,
        _site: Site,
        _opcode: &OpCode<'_>,
    ) -> FormatResult<()> {
        Err(Error::module(ErrorKind::InvalidSection))
    }

    fn stage(&mut self, _site: Site, _opcode: &OpCode<'_>) -> FormatResult<()> {
        Err(Error::module(ErrorKind::InvalidSection))
    }

    fn commit(&mut self) -> FormatResult<()> {
        Ok(())
    }

    fn constants(&self) -> &[u8] {
        &[]
    }
}

const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn observations() -> Vec<OpCode<'static>> {
    let answer = integer(Register::R20);
    let context = integer(Register::R21);
    let offset = integer(Register::R22);
    vec![
        OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
            answer,
            context,
            displacement: -17,
        }),
        OpCode::PacketDataLoad16BeAbs(operands::PacketDataLoad16BeAbs {
            answer,
            context,
            displacement: -17,
        }),
        OpCode::PacketDataLoad32BeAbs(operands::PacketDataLoad32BeAbs {
            answer,
            context,
            displacement: -17,
        }),
        OpCode::PacketDataLoad8Ind(operands::PacketDataLoad8Ind {
            answer,
            context,
            offset,
        }),
        OpCode::PacketDataLoad16BeInd(operands::PacketDataLoad16BeInd {
            answer,
            context,
            offset,
        }),
        OpCode::PacketDataLoad32BeInd(operands::PacketDataLoad32BeInd {
            answer,
            context,
            offset,
        }),
        OpCode::PacketMacLoad8Abs(operands::PacketMacLoad8Abs {
            answer,
            context,
            displacement: -17,
        }),
        OpCode::PacketMacLoad16BeAbs(operands::PacketMacLoad16BeAbs {
            answer,
            context,
            displacement: -17,
        }),
        OpCode::PacketMacLoad32BeAbs(operands::PacketMacLoad32BeAbs {
            answer,
            context,
            displacement: -17,
        }),
        OpCode::PacketMacLoad8Ind(operands::PacketMacLoad8Ind {
            answer,
            context,
            offset,
        }),
        OpCode::PacketMacLoad16BeInd(operands::PacketMacLoad16BeInd {
            answer,
            context,
            offset,
        }),
        OpCode::PacketMacLoad32BeInd(operands::PacketMacLoad32BeInd {
            answer,
            context,
            offset,
        }),
        OpCode::PacketNetworkLoad8Abs(operands::PacketNetworkLoad8Abs {
            answer,
            context,
            displacement: -17,
        }),
        OpCode::PacketNetworkLoad16BeAbs(operands::PacketNetworkLoad16BeAbs {
            answer,
            context,
            displacement: -17,
        }),
        OpCode::PacketNetworkLoad32BeAbs(operands::PacketNetworkLoad32BeAbs {
            answer,
            context,
            displacement: -17,
        }),
        OpCode::PacketNetworkLoad8Ind(operands::PacketNetworkLoad8Ind {
            answer,
            context,
            offset,
        }),
        OpCode::PacketNetworkLoad16BeInd(operands::PacketNetworkLoad16BeInd {
            answer,
            context,
            offset,
        }),
        OpCode::PacketNetworkLoad32BeInd(operands::PacketNetworkLoad32BeInd {
            answer,
            context,
            offset,
        }),
        OpCode::PacketDataStart(operands::PacketDataStart { answer, context }),
        OpCode::PacketDataEnd(operands::PacketDataEnd { answer, context }),
    ]
}

fn optimize(program: &PacketProgram) -> Bodies {
    let mut bodies = Bodies::from_ir(program).unwrap();
    passes::run(passes::Passing {
        bodies: &mut bodies,
        options: &ShapeOptions::default(),
        metrics: &mut Metrics::default(),
    });
    bodies
}

#[test]
fn every_packet_row_retains_full_operands_and_one_directive() {
    let instructions = observations();
    let bodies = Bodies::from_ir(&PacketProgram {
        instructions: instructions.clone(),
    })
    .unwrap();
    let mut recorder = RecordingMachine::<32> {
        capabilities: Capabilities::NATIVE,
        ..Default::default()
    };
    let mut counter = super::Counting {
        capabilities: Capabilities::NATIVE,
        ..Default::default()
    };
    let mut plan = Vec::new();
    let body = &bodies.bodies()[0];
    let directed = super::direct(super::Directing {
        bodies: &bodies,
        body,
        plugin: &(),
        machine: &mut recorder,
        scratch: &mut plan,
        placed: &[],
        here: 0,
        forwarding: true,
        widening: true,
        turning: true,
        ending: true,
    })
    .unwrap();
    let counted = super::direct(super::Directing {
        bodies: &bodies,
        body,
        plugin: &(),
        machine: &mut counter,
        scratch: &mut plan,
        placed: &[],
        here: 0,
        forwarding: true,
        widening: true,
        turning: true,
        ending: true,
    })
    .unwrap();
    assert_eq!(directed, 20);
    assert_eq!(counted, directed);
    assert_eq!(counter.directives, directed);
    assert_eq!(recorder.directives.len(), 20);
    for (index, expected) in instructions.iter().enumerate() {
        assert_eq!(
            Program::at(
                &bodies,
                Site {
                    record: 0,
                    index: index as u32
                }
            )
            .as_ref(),
            Some(expected)
        );
        let recorded = match recorder.directives[index] {
            Directive::PacketDataLoad8Abs(operands) => {
                OpCode::PacketDataLoad8Abs(operands)
            }
            Directive::PacketDataLoad16BeAbs(operands) => {
                OpCode::PacketDataLoad16BeAbs(operands)
            }
            Directive::PacketDataLoad32BeAbs(operands) => {
                OpCode::PacketDataLoad32BeAbs(operands)
            }
            Directive::PacketDataLoad8Ind(operands) => {
                OpCode::PacketDataLoad8Ind(operands)
            }
            Directive::PacketDataLoad16BeInd(operands) => {
                OpCode::PacketDataLoad16BeInd(operands)
            }
            Directive::PacketDataLoad32BeInd(operands) => {
                OpCode::PacketDataLoad32BeInd(operands)
            }
            Directive::PacketMacLoad8Abs(operands) => {
                OpCode::PacketMacLoad8Abs(operands)
            }
            Directive::PacketMacLoad16BeAbs(operands) => {
                OpCode::PacketMacLoad16BeAbs(operands)
            }
            Directive::PacketMacLoad32BeAbs(operands) => {
                OpCode::PacketMacLoad32BeAbs(operands)
            }
            Directive::PacketMacLoad8Ind(operands) => {
                OpCode::PacketMacLoad8Ind(operands)
            }
            Directive::PacketMacLoad16BeInd(operands) => {
                OpCode::PacketMacLoad16BeInd(operands)
            }
            Directive::PacketMacLoad32BeInd(operands) => {
                OpCode::PacketMacLoad32BeInd(operands)
            }
            Directive::PacketNetworkLoad8Abs(operands) => {
                OpCode::PacketNetworkLoad8Abs(operands)
            }
            Directive::PacketNetworkLoad16BeAbs(operands) => {
                OpCode::PacketNetworkLoad16BeAbs(operands)
            }
            Directive::PacketNetworkLoad32BeAbs(operands) => {
                OpCode::PacketNetworkLoad32BeAbs(operands)
            }
            Directive::PacketNetworkLoad8Ind(operands) => {
                OpCode::PacketNetworkLoad8Ind(operands)
            }
            Directive::PacketNetworkLoad16BeInd(operands) => {
                OpCode::PacketNetworkLoad16BeInd(operands)
            }
            Directive::PacketNetworkLoad32BeInd(operands) => {
                OpCode::PacketNetworkLoad32BeInd(operands)
            }
            Directive::PacketDataStart(operands) => {
                OpCode::PacketDataStart(operands)
            }
            Directive::PacketDataEnd(operands) => {
                OpCode::PacketDataEnd(operands)
            }
            _ => panic!("a packet row lost its operands"),
        };
        assert_eq!(&recorded, expected);
        assert_eq!(
            plan[index].1,
            Shape::Packet(packet::effects(expected.opcode()).unwrap())
        );
    }
}

#[test]
fn unused_packet_results_keep_exit_effects_and_live_inputs() {
    for observation in observations() {
        let program = PacketProgram {
            instructions: vec![
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R20),
                    immediate: 444,
                }),
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R21),
                    immediate: 0x1_0000_0042,
                }),
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R22),
                    immediate: -17,
                }),
                observation,
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R23),
                    immediate: 777,
                }),
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 1,
                }),
                OpCode::Ret(operands::Ret {}),
            ],
        };
        let bodies = optimize(&program);
        let steps = bodies.steps();
        assert!(!steps[0].live, "the overwritten answer is dead");
        assert!(
            steps[1].live,
            "a full-width context must reach its observation"
        );
        assert_eq!(steps[1].immediate, 0x1_0000_0042);
        assert_eq!(
            steps[2].live,
            matches!(
                packet::effects(observation.opcode()).unwrap().reads,
                Reads::ContextAndOffset
            )
        );
        assert!(steps[3].live, "an unused packet observation must survive");
        assert!(
            !steps[4].live,
            "packet success must still permit downstream DCE"
        );
        assert!(
            steps[5].live,
            "success continues to the actual return value"
        );
        assert!(steps[6].live);
        assert_eq!(steps[3].opcode, observation.opcode());
    }
}

#[test]
fn packet_observations_read_context_offset_and_replace_only_answer() {
    for observation in observations() {
        let bodies = Bodies::from_ir(&PacketProgram {
            instructions: vec![observation],
        })
        .unwrap();
        let step = &bodies.steps()[0];
        let effects = packet::effects(step.opcode).unwrap();
        let shape = Shape::Packet(effects);
        let touched = traffic(&Moving {
            directed: Directed {
                shape: &shape,
                step,
            },
            width: 32,
        });
        let expected = (1 << 21)
            | match effects.reads {
                Reads::Context => 0,
                Reads::ContextAndOffset => 1 << 22,
            };
        assert_eq!(touched.reads, expected);
        assert_eq!(touched.writes, 1 << 20);
        assert_eq!(
            passes::writes_cell(step),
            Some(Forwarded {
                bank: Bank::Integer,
                register: Register::R20
            })
        );
        assert!(passes::reads_cell(
            step,
            Forwarded {
                bank: Bank::Integer,
                register: Register::R21
            }
        ));
        assert!(!passes::reads_cell(
            step,
            Forwarded {
                bank: Bank::Float,
                register: Register::R21
            }
        ));
        assert!(polyasm_format::access::access(step.opcode).is_none());
        assert!(super::hands_over(&shape));
        assert!(
            !super::foreign(&shape),
            "packet storage is not guest linear memory"
        );
        assert!(
            !super::surrenders(&shape),
            "explicit operands permit exact liveness"
        );
        assert!(
            !super::ends_a_body(&shape),
            "successful observations continue"
        );
    }
}

#[test]
fn possible_packet_exit_prevents_dropping_prior_linear_stores() {
    let program = PacketProgram {
        instructions: vec![
            OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value: integer(Register::R3),
                base: integer(Register::R4),
                displacement: 0,
            }),
            OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
                answer: integer(Register::R20),
                context: integer(Register::R21),
                displacement: 1024,
            }),
            OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value: integer(Register::R5),
                base: integer(Register::R4),
                displacement: 0,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    };
    let bodies = optimize(&program);
    assert!(
        bodies.steps()[0].live,
        "the first store is observable if the packet read exits"
    );
    assert!(bodies.steps()[1].live);
    assert!(bodies.steps()[2].live);
}

struct RefuseLinearMemory;
impl Guard for RefuseLinearMemory {
    fn name(&self) -> polyasm_format::plugin::Role {
        polyasm_format::plugin::Role::Bounds
    }

    fn admits_access(&self, _touched: Touched) -> bool {
        false
    }

    fn admits_write(&self, _touched: Touched) -> bool {
        false
    }
}
struct RefusePackets;
impl Guard for RefusePackets {
    fn name(&self) -> polyasm_format::plugin::Role {
        polyasm_format::plugin::Role::Bounds
    }

    fn admits_opcode(&self, opcode: Opcode) -> bool {
        packet::effects(opcode).is_none()
    }
}

#[test]
fn packet_space_uses_opcode_admission_without_a_linear_memory_guard() {
    let bodies = Bodies::from_ir(&PacketProgram {
        instructions: observations(),
    })
    .unwrap();
    let mut plan = Vec::new();
    super::plan(super::Planning {
        bodies: &bodies,
        body: &bodies.bodies()[0],
        plugin: &RefuseLinearMemory,
        capabilities: &Capabilities::NATIVE,
        plan: &mut plan,
        ending: true,
    })
    .unwrap();
    assert_eq!(plan.len(), 20);
    assert!(
        plan.iter()
            .all(|(_, shape)| matches!(shape, Shape::Packet(_)))
    );
    super::plan(super::Planning {
        bodies: &bodies,
        body: &bodies.bodies()[0],
        plugin: &RefusePackets,
        capabilities: &Capabilities::NATIVE,
        plan: &mut plan,
        ending: true,
    })
    .unwrap();
    assert!(
        plan.iter()
            .all(|(_, shape)| matches!(shape, Shape::Refused))
    );
}

#[test]
fn packet_recording_requires_an_open_body() {
    let mut recorder = RecordingMachine::<32>::default();
    for observation in observations() {
        assert!(recorder.emit(&observation).is_err());
    }
    assert!(recorder.directives.is_empty());
}

#[test]
fn a_packet_answer_aliasing_both_inputs_keeps_the_old_input_alive() {
    let program = PacketProgram {
        instructions: vec![
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R20),
                immediate: 0x1_0000_0042,
            }),
            OpCode::PacketNetworkLoad16BeInd(
                operands::PacketNetworkLoad16BeInd {
                    answer: integer(Register::R20),
                    context: integer(Register::R20),
                    offset: integer(Register::R20),
                },
            ),
            OpCode::Ret(operands::Ret {}),
        ],
    };
    let bodies = optimize(&program);
    assert!(bodies.steps()[0].live);
    assert!(bodies.steps()[1].live);
    let step = &bodies.steps()[1];
    let shape = Shape::Packet(packet::effects(step.opcode).unwrap());
    let touched = traffic(&Moving {
        directed: Directed {
            shape: &shape,
            step,
        },
        width: 32,
    });
    assert_eq!(touched.reads, 1 << 20);
    assert_eq!(touched.writes, 1 << 20);
}

#[test]
fn context_mutation_cannot_merge_or_move_packet_observations() {
    for observation in observations() {
        let program = PacketProgram {
            instructions: vec![
                observation,
                OpCode::CallIndirectHost(operands::CallIndirectHost {
                    syscall: 17,
                }),
                observation,
                OpCode::Ret(operands::Ret {}),
            ],
        };
        let bodies = optimize(&program);
        assert_eq!(bodies.steps().len(), 4);
        assert!(bodies.steps().iter().all(|step| step.live));
        assert_eq!(
            Program::at(
                &bodies,
                Site {
                    record: 0,
                    index: 0
                }
            ),
            Some(observation)
        );
        assert_eq!(
            Program::at(
                &bodies,
                Site {
                    record: 0,
                    index: 1
                }
            ),
            Some(program.instructions[1])
        );
        assert_eq!(
            Program::at(
                &bodies,
                Site {
                    record: 0,
                    index: 2
                }
            ),
            Some(observation)
        );
    }
}
