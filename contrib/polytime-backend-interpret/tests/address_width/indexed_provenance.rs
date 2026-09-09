//! Pointer spill/reload identities must follow the executed indexed address.

use super::*;

#[test]
fn indexed_pointer_spills_and_reloads_keep_packet_proofs_and_operand_aliases() {
    for wide in [false, true] {
        for (indexed_store, indexed_load) in
            [(false, true), (true, false), (true, true)]
        {
            for destination in [Register::R0, Register::R4, Register::R5] {
                for proof in [false, true] {
                    for shape in
                        [ShapeOptions::inert(), ShapeOptions::default()]
                    {
                        let mut instructions = boundaries();
                        if proof {
                            instructions.push(OpCode::PacketDataRange(
                                operands::PacketDataRange {
                                    answer: integer(Register::R3),
                                    start: integer(Register::R1),
                                    end: integer(Register::R2),
                                    length: 8,
                                },
                            ));
                        }
                        let value = integer(Register::R1);
                        let base = integer(Register::R4);
                        let index = integer(Register::R5);
                        instructions.push(match (indexed_store, wide) {
                            (true, false) => {
                                OpCode::XStore64LeX32(operands::XStore64LeX32 {
                                    value,
                                    base,
                                    index,
                                    scale: 2,
                                    displacement: -4,
                                })
                            }
                            (true, true) => {
                                OpCode::XStore64LeX64(operands::XStore64LeX64 {
                                    value,
                                    base,
                                    index,
                                    scale: 2,
                                    displacement: -4,
                                })
                            }
                            (false, false) => {
                                OpCode::XStore64LeO32(operands::XStore64LeO32 {
                                    value,
                                    base,
                                    displacement: 8,
                                })
                            }
                            (false, true) => {
                                OpCode::XStore64LeO64(operands::XStore64LeO64 {
                                    value,
                                    base,
                                    displacement: 8,
                                })
                            }
                        });
                        let value = integer(destination);
                        instructions.push(match (indexed_load, wide) {
                            (true, false) => {
                                OpCode::XLoad64LeX32(operands::XLoad64LeX32 {
                                    value,
                                    base,
                                    index,
                                    scale: 2,
                                    displacement: -4,
                                })
                            }
                            (true, true) => {
                                OpCode::XLoad64LeX64(operands::XLoad64LeX64 {
                                    value,
                                    base,
                                    index,
                                    scale: 2,
                                    displacement: -4,
                                })
                            }
                            (false, false) => {
                                OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
                                    value,
                                    base,
                                    displacement: 8,
                                })
                            }
                            (false, true) => {
                                OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                                    value,
                                    base,
                                    displacement: 8,
                                })
                            }
                        });
                        instructions.push(OpCode::XLoad64LeO64(
                            operands::XLoad64LeO64 {
                                value: integer(Register::R0),
                                base: value,
                                displacement: 0,
                            },
                        ));
                        let program = program(Program {
                            instructions: &instructions,
                            observe: Some(Register::R0),
                            shape,
                        });
                        let packet_address = HIGH + 64;
                        let spill_address = if wide { HIGH + 272 } else { 272 };
                        let mut lent = Lent {
                            packet_address: Some(packet_address),
                            ..Default::default()
                        };
                        lent.registers[4] = HIGH + 264;
                        lent.registers[5] = if wide { 3 } else { HIGH + 3 };
                        lent.registers[6] = PACKET_CONTEXT.value;
                        lent.windows.extend([
                            Window {
                                base: spill_address,
                                bytes: vec![0; 8],
                                writable: true,
                            },
                            // Numerically identical ordinary memory cannot
                            // substitute for the packet identity or proof.
                            Window {
                                base: packet_address,
                                bytes: vec![0x41; 8],
                                writable: true,
                            },
                        ]);
                        let result = execute(Execution {
                            program: &program,
                            environment: &mut lent,
                        });
                        assert_eq!(
                            result.is_ok(),
                            proof,
                            "wide={wide} indexed_store={indexed_store} indexed_load={indexed_load} destination={destination:?} proof={proof}"
                        );
                        if proof {
                            assert_eq!(
                                lent.registers[0],
                                u64::from_le_bytes([0x96; 8])
                            );
                        } else {
                            assert_eq!(
                                *result.unwrap_err().kind(),
                                ErrorKind::InvalidInput
                            );
                        }
                        assert_eq!(
                            lent.windows[0].bytes,
                            packet_address.to_le_bytes()
                        );
                        assert_eq!(
                            lent.reads
                                .iter()
                                .map(|read| read.at)
                                .collect::<Vec<_>>(),
                            [spill_address]
                        );
                        assert_eq!(
                            lent.writes
                                .iter()
                                .map(|write| write.at)
                                .collect::<Vec<_>>(),
                            [spill_address]
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn indexed_writes_invalidate_only_overlapping_pointer_snapshots() {
    for wide in [false, true] {
        for offset in [0, 7, 8, 16] {
            for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                let packet_address = HIGH + 64;
                let spill_address = if wide { HIGH + 256 } else { 256 };
                let base = integer(Register::R4);
                let value = integer(Register::R1);
                let mut instructions = boundaries();
                instructions.push(if wide {
                    OpCode::XStore64LeO64(operands::XStore64LeO64 {
                        value,
                        base,
                        displacement: 0,
                    })
                } else {
                    OpCode::XStore64LeO32(operands::XStore64LeO32 {
                        value,
                        base,
                        displacement: 0,
                    })
                });
                instructions.push(if wide {
                    OpCode::XStore8X64(operands::XStore8X64 {
                        value: integer(Register::R8),
                        base,
                        index: integer(Register::R5),
                        scale: 2,
                        displacement: offset - 8,
                    })
                } else {
                    OpCode::XStore8X32(operands::XStore8X32 {
                        value: integer(Register::R8),
                        base,
                        index: integer(Register::R5),
                        scale: 2,
                        displacement: offset - 8,
                    })
                });
                instructions.push(if wide {
                    OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                        value,
                        base,
                        displacement: 0,
                    })
                } else {
                    OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
                        value,
                        base,
                        displacement: 0,
                    })
                });
                instructions.push(OpCode::PacketDataRange(
                    operands::PacketDataRange {
                        answer: integer(Register::R3),
                        start: value,
                        end: integer(Register::R2),
                        length: 8,
                    },
                ));
                let program = program(Program {
                    instructions: &instructions,
                    observe: Some(Register::R3),
                    shape,
                });
                let mut lent = Lent {
                    packet_address: Some(packet_address),
                    ..Default::default()
                };
                lent.registers[4] = HIGH + 256;
                lent.registers[5] = if wide { 2 } else { HIGH + 2 };
                lent.registers[6] = PACKET_CONTEXT.value;
                // The overlap writes the same byte: only provenance, not
                // the numerical pointer, distinguishes an intact snapshot.
                lent.registers[8] = if offset < 8 {
                    u64::from(packet_address.to_le_bytes()[offset as usize])
                } else {
                    99
                };
                lent.windows.push(Window {
                    base: spill_address,
                    bytes: vec![0; 24],
                    writable: true,
                });
                let result = execute(Execution {
                    program: &program,
                    environment: &mut lent,
                });
                assert_eq!(
                    result.is_ok(),
                    offset >= 8,
                    "wide={wide} offset={offset}"
                );
                if offset >= 8 {
                    assert_eq!(lent.registers[0], 1);
                } else {
                    assert_eq!(
                        *result.unwrap_err().kind(),
                        ErrorKind::InvalidInput
                    );
                }
                assert_eq!(
                    &lent.windows[0].bytes[..8],
                    &packet_address.to_le_bytes()
                );
            }
        }
    }
}
