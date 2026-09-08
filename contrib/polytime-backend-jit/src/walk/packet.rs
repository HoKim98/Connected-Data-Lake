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
        OpCode::PacketDataRange(operands::PacketDataRange {
            answer,
            start: context,
            end: offset,
            length: 0xffff_fffe,
        }),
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
    assert_eq!(directed as usize, instructions.len());
    assert_eq!(counted, directed);
    assert_eq!(counter.directives, directed);
    assert_eq!(recorder.directives.len(), instructions.len());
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
            Directive::PacketDataRange(operands) => {
                OpCode::PacketDataRange(operands)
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
                Reads::ContextAndOffset | Reads::StartAndEnd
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
                Reads::ContextAndOffset | Reads::StartAndEnd => 1 << 22,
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
    assert_eq!(plan.len(), bodies.steps().len());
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

#[test]
fn packet_range_keeps_unsigned_lengths_and_aliased_pointer_inputs() {
    // This checks the JIT contract, not whether arbitrary register contents
    // form a valid packet environment. That validation belongs to a machine.
    for answer in [Register::R0, Register::R20, Register::R31] {
        for start in [Register::R0, Register::R20, Register::R31] {
            for end in [Register::R0, Register::R20, Register::R31] {
                for length in [0, 14, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
                    let expected =
                        OpCode::PacketDataRange(operands::PacketDataRange {
                            answer: integer(answer),
                            start: integer(start),
                            end: integer(end),
                            length,
                        });
                    let program = PacketProgram {
                        instructions: vec![
                            expected,
                            OpCode::Ret(operands::Ret {}),
                        ],
                    };
                    for options in
                        [ShapeOptions::inert(), ShapeOptions::default()]
                    {
                        let mut bodies = Bodies::from_ir(&program).unwrap();
                        passes::run(passes::Passing {
                            bodies: &mut bodies,
                            options: &options,
                            metrics: &mut Metrics::default(),
                        });
                        let step = &bodies.steps()[0];
                        assert!(step.live);
                        assert_eq!(step.aux, length);
                        assert!(step.transfers());
                        assert!(!step.reads_target());
                        assert!(!step.closes());
                        assert_eq!(
                            bodies.at(Site {
                                record: 0,
                                index: 0,
                            }),
                            Some(expected),
                        );
                        let shape = Shape::Packet(
                            packet::effects(step.opcode).unwrap(),
                        );
                        let touched = traffic(&Moving {
                            directed: Directed {
                                shape: &shape,
                                step,
                            },
                            width: 32,
                        });
                        assert_eq!(
                            touched.reads,
                            (1 << start.number()) | (1 << end.number()),
                        );
                        assert_eq!(touched.writes, 1 << answer.number(),);
                        assert_eq!(
                            packet::effects(step.opcode).unwrap().control,
                            packet::Control::ContinueWithRangeProof,
                        );
                        let seating =
                            polyasm_format::width::seated(step.opcode).unwrap();
                        assert!(!seating.is_signed());
                        assert_eq!(seating.extended(0xffff_ffff_ffff_ff00), 0);
                        assert_eq!(seating.extended(0xffff_ffff_ffff_ff01), 1);
                    }
                }
            }
        }
    }
}

#[test]
fn packet_range_keeps_boundary_definitions_when_answer_aliases_an_input() {
    for answer in [Register::R20, Register::R21, Register::R22] {
        let program = PacketProgram {
            instructions: vec![
                OpCode::PacketDataStart(operands::PacketDataStart {
                    answer: integer(Register::R20),
                    context: integer(Register::R0),
                }),
                OpCode::PacketDataEnd(operands::PacketDataEnd {
                    answer: integer(Register::R21),
                    context: integer(Register::R0),
                }),
                OpCode::PacketDataRange(operands::PacketDataRange {
                    answer: integer(answer),
                    start: integer(Register::R20),
                    end: integer(Register::R21),
                    length: 14,
                }),
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 1,
                }),
                OpCode::Ret(operands::Ret {}),
            ],
        };
        let bodies = optimize(&program);
        assert!(bodies.steps().iter().all(|step| step.live));
        let reopened = Bodies::from_ir(&bodies).unwrap();
        for (index, expected) in program.instructions.iter().enumerate() {
            assert_eq!(
                reopened.at(Site {
                    record: 0,
                    index: u32::try_from(index).unwrap(),
                }),
                Some(*expected),
            );
        }
    }
}

#[test]
fn packet_range_protects_the_same_pointer_after_spills_and_boolean_branches() {
    let program = PacketProgram {
        instructions: vec![
            OpCode::PacketDataStart(operands::PacketDataStart {
                answer: integer(Register::R20),
                context: integer(Register::R0),
            }),
            OpCode::PacketDataEnd(operands::PacketDataEnd {
                answer: integer(Register::R21),
                context: integer(Register::R0),
            }),
            OpCode::Xmov(operands::Xmov {
                into: integer(Register::R22),
                from: integer(Register::R20),
            }),
            OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value: integer(Register::R22),
                base: integer(Register::R26),
                displacement: 0,
            }),
            OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                value: integer(Register::R23),
                base: integer(Register::R26),
                displacement: 0,
            }),
            OpCode::PacketDataRange(operands::PacketDataRange {
                answer: integer(Register::R24),
                start: integer(Register::R23),
                end: integer(Register::R21),
                length: 14,
            }),
            OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value: integer(Register::R24),
                base: integer(Register::R26),
                displacement: 8,
            }),
            OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                value: integer(Register::R25),
                base: integer(Register::R26),
                displacement: 8,
            }),
            OpCode::BrIfXeq32I8(operands::BrIfXeq32I8 {
                lhs: integer(Register::R25),
                rhs: 0,
                target: 11,
            }),
            OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
                value: integer(Register::R0),
                base: integer(Register::R23),
                displacement: 12,
            }),
            OpCode::Ret(operands::Ret {}),
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 1,
            }),
            OpCode::Ret(operands::Ret {}),
        ],
    };
    for options in [ShapeOptions::inert(), ShapeOptions::default()] {
        let mut bodies = Bodies::from_ir(&program).unwrap();
        passes::run(passes::Passing {
            bodies: &mut bodies,
            options: &options,
            metrics: &mut Metrics::default(),
        });
        let live: Vec<_> =
            bodies.steps().iter().filter(|step| step.live).collect();
        assert!(live.windows(2).all(|pair| pair[0].pc < pair[1].pc));
        let predicate = live.iter().find(|step| step.pc == 5).unwrap();
        let branch = live.iter().find(|step| step.pc == 8).unwrap();
        let protected_load = live.iter().find(|step| step.pc == 9).unwrap();
        assert_eq!(predicate.opcode, Opcode::PacketDataRange);
        assert_eq!(predicate.aux, 14);
        assert_eq!(predicate.regs[1], protected_load.regs[1]);
        assert_eq!(protected_load.opcode, Opcode::XLoad8U32O64);
        assert_eq!(protected_load.immediate, 12);
        assert_eq!(branch.opcode, Opcode::BrIfXeq32I8);
        assert_eq!(branch.aux, 0);
        let failure = &bodies.steps()[branch.target.unwrap() as usize];
        assert_eq!(failure.opcode, Opcode::Xconst64);
        assert_eq!(failure.immediate, 1);
        assert!(failure.landed);
        assert_eq!(
            live.iter()
                .filter(|step| step.opcode == Opcode::PacketDataStart)
                .count(),
            1,
        );
        assert!(live.iter().all(|step| !matches!(
            step.opcode,
            Opcode::XLoad32LeO64 | Opcode::XStore32LeO64,
        )));
        let mut recorder = RecordingMachine::<32> {
            capabilities: Capabilities::NATIVE,
            ..Default::default()
        };
        let mut plan = Vec::new();
        super::direct(super::Directing {
            bodies: &bodies,
            body: &bodies.bodies()[0],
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
        assert!(
            plan.iter()
                .all(|(_, shape)| !matches!(shape, Shape::Refused))
        );
        let recorded: Vec<_> = recorder
            .directives
            .iter()
            .filter_map(|directive| match directive {
                Directive::PacketDataRange(operands) => Some(operands),
                _ => None,
            })
            .collect();
        assert_eq!(recorded.len(), 1);
        assert_eq!(Some(recorded[0].start.register), protected_load.regs[1]);
        assert_eq!(recorded[0].length, 14);
    }
}

#[test]
fn packet_range_wire_opening_and_replacement_retain_all_named_fields() {
    use polyasm_format::{
        container::{Container, Header, encode_container},
        executable::{
            CallingConvention, DefinedFunction, Function, Image,
            InstructionRecord, InstructionStream, Linkage, encode,
        },
    };

    for length in [0_u32, 14, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
        let expected = operands::PacketDataRange {
            answer: integer(Register::R19),
            start: integer(Register::R29),
            end: integer(Register::R30),
            length,
        };
        let mut wire = vec![
            expected.answer.register.number(),
            expected.start.register.number(),
            expected.end.register.number(),
        ];
        wire.extend_from_slice(&length.to_le_bytes());
        let stream = InstructionStream::try_encoded(&[
            InstructionRecord {
                opcode: Opcode::PacketDataRange,
                advance: 9,
                operand_offset: 2,
                operands: wire,
            },
            InstructionRecord {
                opcode: Opcode::Ret,
                advance: 2,
                operand_offset: 2,
                operands: vec![],
            },
        ])
        .unwrap();
        let mut image = Image::empty(Some(0));
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: "packet_range".into(),
            params: vec![],
            relocations: vec![],
            returns: vec![],
            stream,
        }));
        let bytes = encode_container(Container {
            domain: &[],
            header: Header {
                entry: Some(0),
                function_count: 1,
                memory_bytes: 4096,
                source_count: 0,
            },
            sections: &[encode(&image).unwrap()],
        })
        .unwrap();
        let mut opened = Bodies::open(&bytes).unwrap();
        let site = Site {
            record: 0,
            index: 0,
        };
        assert_eq!(opened.at(site), Some(OpCode::PacketDataRange(expected)));
        assert_eq!(opened.steps()[0].aux, length);
        let mut reopened = Bodies::from_ir(&opened).unwrap();
        let replacement = operands::PacketDataRange {
            answer: integer(Register::R2),
            start: integer(Register::R9),
            end: integer(Register::R17),
            length: u32::MAX - length,
        };
        for bodies in [&mut opened, &mut reopened] {
            bodies
                .replace(site, &OpCode::PacketDataRange(replacement))
                .unwrap();
            assert_eq!(
                bodies.at(site),
                Some(OpCode::PacketDataRange(replacement))
            );
            assert_eq!(bodies.steps()[0].aux, replacement.length);
            let mut recorder = RecordingMachine::<32> {
                capabilities: Capabilities::NATIVE,
                ..Default::default()
            };
            super::direct(super::Directing {
                bodies,
                body: &bodies.bodies()[0],
                plugin: &(),
                machine: &mut recorder,
                scratch: &mut Vec::new(),
                placed: &[],
                here: 0,
                forwarding: true,
                widening: true,
                turning: true,
                ending: true,
            })
            .unwrap();
            assert_eq!(
                recorder.directives[0],
                Directive::PacketDataRange(replacement),
            );
        }
    }
}

struct PacketCallProgram {
    caller: PacketProgram,
    predicate: PacketProgram,
}

impl Program for PacketCallProgram {
    fn entry(&self) -> Option<u32> {
        Some(0)
    }

    fn records(&self) -> u32 {
        2
    }

    fn record(&self, ordinal: u32) -> Option<Record> {
        let source = match ordinal {
            0 => &self.caller,
            1 => &self.predicate,
            _ => return None,
        };
        source.record(0).map(|record| Record {
            ordinal,
            pc: ordinal * 4096,
            ..record
        })
    }

    fn record_name(&self, ordinal: u32) -> &str {
        match ordinal {
            0 => "packet_caller",
            1 => "packet_predicate",
            _ => "",
        }
    }

    fn length(&self, ordinal: u32) -> u32 {
        self.record(ordinal).map_or(0, |record| record.steps)
    }

    fn at(&self, site: Site) -> Option<OpCode<'_>> {
        let source = match site.record {
            0 => &self.caller,
            1 => &self.predicate,
            _ => return None,
        };
        source.at(Site { record: 0, ..site })
    }

    fn counter(&self, site: Site) -> Option<u32> {
        self.at(site).map(|_| site.record * 4096 + site.index)
    }

    fn callee(&self, site: Site) -> Option<u32> {
        match self.at(site)? {
            OpCode::Call2(operands) => Some(operands.record),
            _ => None,
        }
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

#[test]
fn packet_range_and_original_pointer_survive_a_separate_predicate_call() {
    let range = operands::PacketDataRange {
        answer: integer(Register::R0),
        start: integer(Register::R0),
        end: integer(Register::R1),
        length: 14,
    };
    let call = operands::Call2 {
        argument0: integer(Register::R20),
        argument1: integer(Register::R21),
        record: 1,
    };
    let program = PacketCallProgram {
        caller: PacketProgram {
            instructions: vec![
                OpCode::PacketDataStart(operands::PacketDataStart {
                    answer: integer(Register::R20),
                    context: integer(Register::R0),
                }),
                OpCode::PacketDataEnd(operands::PacketDataEnd {
                    answer: integer(Register::R21),
                    context: integer(Register::R0),
                }),
                OpCode::Call2(call),
                OpCode::BrIfXeq32I8(operands::BrIfXeq32I8 {
                    lhs: integer(Register::R0),
                    rhs: 0,
                    target: 6,
                }),
                OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
                    value: integer(Register::R0),
                    base: integer(Register::R20),
                    displacement: 12,
                }),
                OpCode::Ret(operands::Ret {}),
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R0),
                    immediate: 1,
                }),
                OpCode::Ret(operands::Ret {}),
            ],
        },
        predicate: PacketProgram {
            instructions: vec![
                OpCode::PacketDataRange(range),
                OpCode::Ret(operands::Ret {}),
            ],
        },
    };
    for options in [ShapeOptions::inert(), ShapeOptions::default()] {
        let mut bodies = Bodies::from_ir(&program).unwrap();
        passes::run(passes::Passing {
            bodies: &mut bodies,
            options: &options,
            metrics: &mut Metrics::default(),
        });
        assert_eq!(
            bodies.at(Site {
                record: 0,
                index: 2
            }),
            Some(OpCode::Call2(call)),
        );
        assert_eq!(
            bodies.at(Site {
                record: 1,
                index: 0
            }),
            Some(OpCode::PacketDataRange(range)),
        );
        assert!(bodies.steps().iter().all(|step| step.live));
        let mut recorder = RecordingMachine::<32> {
            capabilities: Capabilities::NATIVE,
            ..Default::default()
        };
        for body in bodies.bodies() {
            let mut plan = Vec::new();
            super::direct(super::Directing {
                bodies: &bodies,
                body,
                plugin: &(),
                machine: &mut recorder,
                scratch: &mut plan,
                placed: &[
                    polytime_core::placement::Placed::Machine(0),
                    polytime_core::placement::Placed::Machine(0),
                ],
                here: 0,
                forwarding: true,
                widening: true,
                turning: true,
                ending: true,
            })
            .unwrap();
            assert!(
                plan.iter()
                    .all(|(_, shape)| !matches!(shape, Shape::Refused))
            );
        }
        assert_eq!(
            recorder.record(1).unwrap(),
            &[
                Directive::Label { step: 0 },
                Directive::PacketDataRange(range),
                Directive::Directed {
                    opcode: Opcode::Ret,
                    reached: None
                },
            ],
        );
    }
}
