//! Dedicated byte reversal survives every hardware-neutral emission boundary.

use super::*;
use crate::analysis::{
    Metrics, ShapeOptions, passes,
    recording::{Directive, RecordingMachine},
};
use alloc::vec;
use polyasm_format::{
    bank::IntegerFile,
    error::{Error, ErrorKind},
    ir::{Record, Site},
    operands::{self, OpCode},
    register::Banked,
    result::Result as FormatResult,
};

struct ByteSwapProgram {
    instructions: Vec<OpCode<'static>>,
}

impl Program for ByteSwapProgram {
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
        "byte-swap"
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

#[test]
fn all_register_pairs_keep_one_distinct_byte_reversal_and_exact_traffic() {
    for into in Register::EVERY {
        for from in Register::EVERY {
            let opcode = OpCode::Bswap16(operands::Bswap16 {
                into: integer(into),
                from: integer(from),
            });
            let program = ByteSwapProgram {
                instructions: vec![opcode, OpCode::Ret(operands::Ret {})],
            };
            let bodies = Bodies::from_ir(&program).unwrap();
            let reopened = Bodies::from_ir(&bodies).unwrap();
            assert_eq!(
                reopened.at(Site {
                    record: 0,
                    index: 0
                }),
                Some(opcode)
            );
            let step = &bodies.steps()[0];
            let moved = traffic(&Moving {
                directed: Directed {
                    shape: &Shape::Unary,
                    step,
                },
                width: Register::WIDTH,
            });
            assert_eq!(moved.reads, 1 << from.number());
            assert_eq!(moved.writes, 1 << into.number());
            assert!(!step.transfers());
            assert!(!step.closes());
            assert!(crate::schema::schema(step.opcode).unary);
            let mut recorder = RecordingMachine::<32> {
                capabilities: Capabilities::NATIVE,
                ..Default::default()
            };
            let mut counter = Counting {
                capabilities: Capabilities::NATIVE,
                ..Default::default()
            };
            let mut plan = Vec::new();
            let directed = direct(Directing {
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
            assert!(matches!(plan[0].1, Shape::Unary));
            let counted = direct(Directing {
                bodies: &bodies,
                body: &bodies.bodies()[0],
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
            assert_eq!(directed, 2);
            assert_eq!(counted, directed);
            assert_eq!(counter.directives, directed);
            assert_eq!(
                recorder.directives[0],
                Directive::Directed {
                    opcode: Opcode::Bswap16,
                    reached: None,
                }
            );
            assert_eq!(recorder.directives.len(), 2);
        }
    }
}

#[test]
fn byte_reversal_seats_zero_upper_bits_without_preserving_pointer_provenance() {
    for into in Register::EVERY {
        for from in Register::EVERY {
            let bodies = Bodies::from_ir(&ByteSwapProgram {
                instructions: vec![
                    OpCode::Bswap16(operands::Bswap16 {
                        into: integer(into),
                        from: integer(from),
                    }),
                    OpCode::Ret(operands::Ret {}),
                ],
            })
            .unwrap();
            let step = &bodies.steps()[0];
            let directed = Directed {
                shape: &Shape::Unary,
                step,
            };
            assert!(widening(&directed));
            for prior in [Known::Stack(14), Known::Number(-1), Known::Nothing] {
                let known = [prior; Register::WIDTH];
                assert_eq!(
                    carries(&Carrying {
                        directed,
                        frame_bytes: 64,
                        known: &known,
                    }),
                    Known::Nothing
                );
            }
            let plan = [(0, Shape::Unary), (1, Shape::Return)];
            let mut narrow = Vec::new();
            narrowed(Narrowing {
                walking: Walking {
                    bodies: &bodies,
                    plan: &plan,
                    width: Register::WIDTH,
                },
                narrow: &mut narrow,
            })
            .unwrap();
            assert_eq!(narrow, [0, 1 << into.number()]);
            let seated = polyasm_format::width::seated(step.opcode).unwrap();
            assert_eq!(seated.bits(), 16);
            assert!(!seated.is_signed());
            assert_eq!(seated.extended(u64::MAX), 0xffff);
        }
    }
}

#[test]
fn byte_reversal_narrowing_at_a_join_requires_both_edges_to_zero_the_answer() {
    for alternative in [
        OpCode::Bswap16(operands::Bswap16 {
            into: integer(Register::R3),
            from: integer(Register::R2),
        }),
        OpCode::Xmov(operands::Xmov {
            into: integer(Register::R3),
            from: integer(Register::R2),
        }),
    ] {
        let bodies = Bodies::from_ir(&ByteSwapProgram {
            instructions: vec![
                OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
                    lhs: integer(Register::R0),
                    rhs: 0,
                    target: 3,
                }),
                OpCode::Bswap16(operands::Bswap16 {
                    into: integer(Register::R3),
                    from: integer(Register::R1),
                }),
                OpCode::Jump(operands::Jump { target: 4 }),
                alternative,
                OpCode::Ret(operands::Ret {}),
            ],
        })
        .unwrap();
        let other_shape = match alternative {
            OpCode::Bswap16(_) => Shape::Unary,
            OpCode::Xmov(_) => Shape::Move,
            _ => unreachable!(),
        };
        let plan = [
            (0, Shape::Branch),
            (1, Shape::Unary),
            (2, Shape::Jump),
            (3, other_shape),
            (4, Shape::Return),
        ];
        let mut narrow = Vec::new();
        narrowed(Narrowing {
            walking: Walking {
                bodies: &bodies,
                plan: &plan,
                width: Register::WIDTH,
            },
            narrow: &mut narrow,
        })
        .unwrap();
        assert_eq!(
            narrow[4],
            match alternative {
                OpCode::Bswap16(_) => 1 << Register::R3.number(),
                OpCode::Xmov(_) => 0,
                _ => unreachable!(),
            }
        );
    }
}

#[test]
fn shaping_keeps_a_live_byte_reversal_after_poisoned_definitions() {
    for into in [Register::R0, Register::R20, Register::R31] {
        for from in [Register::R0, Register::R20, Register::R31] {
            for options in [ShapeOptions::inert(), ShapeOptions::default()] {
                let mut bodies = Bodies::from_ir(&ByteSwapProgram {
                    instructions: vec![
                        OpCode::Xconst64(operands::Xconst64 {
                            into: integer(from),
                            immediate: -65528,
                        }),
                        OpCode::Bswap16(operands::Bswap16 {
                            into: integer(into),
                            from: integer(from),
                        }),
                        OpCode::Xmov(operands::Xmov {
                            into: integer(Register::R0),
                            from: integer(into),
                        }),
                        OpCode::Ret(operands::Ret {}),
                    ],
                })
                .unwrap();
                passes::run(passes::Passing {
                    bodies: &mut bodies,
                    options: &options,
                    metrics: &mut Metrics::default(),
                });
                let swaps: Vec<_> = bodies
                    .steps()
                    .iter()
                    .filter(|step| step.live && step.opcode == Opcode::Bswap16)
                    .collect();
                assert_eq!(swaps.len(), 1);
                assert!(!bodies.steps().iter().any(|step| step.live
                    && matches!(
                        step.opcode,
                        Opcode::Bswap32 | Opcode::Bswap64
                    )));
            }
        }
    }
}
