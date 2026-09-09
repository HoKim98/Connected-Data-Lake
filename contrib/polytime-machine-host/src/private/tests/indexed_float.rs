//! Real decoder, JIT walk and native execution of indexed float pairs.

use super::*;

const TEMP: Register = Register::R20;
const BASE: Register = Register::R21;
const INDEX: Register = Register::R22;
const ANSWER: Register = Register::R24;
const ADDRESS: Register = Register::R25;
const BITS: Register = Register::R26;
const SAVED: Register = Register::R27;
const EXPECTED: Register = Register::R29;
const COUNTER: Register = Register::R17;
const LIMIT: Register = Register::R18;
const CONDITION: Register = Register::R19;

fn plain(opcode: Opcode, registers: &[Register]) -> Row {
    Row {
        opcode,
        registers: registers.to_vec(),
        ..Row::returning()
    }
}

fn indexed(
    opcode: Opcode,
    into: Register,
    index: Register,
    scale: u8,
    displacement: i32,
) -> Row {
    let mut suffix = vec![scale];
    suffix.extend_from_slice(&displacement.to_le_bytes());
    Row {
        opcode,
        registers: vec![into, BASE, index],
        suffix,
        ..Row::returning()
    }
}

fn verify(rows: &mut Vec<Row>, register: Register, expected: u64) {
    rows.extend([
        constant(Constant {
            register: EXPECTED,
            value: expected,
        }),
        plain(Opcode::Xeq64, &[CONDITION, register, EXPECTED]),
        Row {
            opcode: Opcode::BrIf,
            ..branch(Branching {
                condition: CONDITION,
                target: rows.len() + 5,
            })
        },
        constant(Constant {
            register: Register::R0,
            value: 99,
        }),
        Row::returning(),
    ]);
}

fn finish(rows: &mut Vec<Row>) {
    rows.push(constant(Constant {
        register: Register::R0,
        value: 42,
    }));
    rows.push(Row::returning());
}

#[test]
fn indexed_float_pairs_execute_exact_bits_and_preserve_live_integer_results() {
    let mut rows = Vec::new();
    for address_width in [32, 64] {
        for width in [32, 64] {
            for scale in 0..4 {
                for displacement in [-3_i32, 5] {
                    for bits in [
                        0,
                        1,
                        0x8000_0000_0000_0000,
                        0x7ff0_0000_0000_0042,
                        0xfff8_0000_1234_5678,
                        0x1234_5678_7f80_0042,
                    ] {
                        for live in [false, true] {
                            let value = if width == 32 {
                                bits & u64::from(u32::MAX)
                            } else {
                                bits
                            };
                            let high = if address_width == 32 {
                                0xdada_7171_0000_0000
                            } else {
                                0
                            };
                            let address = (32_i64
                                + (3 << scale)
                                + i64::from(displacement))
                                as u64;
                            for (register, value) in [
                                (BASE, high | 32),
                                (INDEX, high | 3),
                                (ADDRESS, address),
                                (BITS, bits),
                                (COUNTER, 0),
                                (LIMIT, 2),
                            ] {
                                rows.push(constant(Constant {
                                    register,
                                    value,
                                }));
                            }
                            rows.push(Row {
                                opcode: Opcode::XStore64LeO32,
                                registers: vec![BITS, ADDRESS],
                                suffix: 0_i32.to_le_bytes().to_vec(),
                                ..Row::returning()
                            });
                            let header = rows.len();
                            let opcode = match (address_width, width) {
                                (32, 32) => Opcode::XLoad32LeX32,
                                (32, 64) => Opcode::XLoad64LeX32,
                                (64, 32) => Opcode::XLoad32LeX64,
                                _ => Opcode::XLoad64LeX64,
                            };
                            rows.push(indexed(
                                opcode,
                                TEMP,
                                INDEX,
                                scale,
                                displacement,
                            ));
                            rows.push(plain(
                                if width == 32 {
                                    Opcode::BitcastFloatFromInt32
                                } else {
                                    Opcode::BitcastFloatFromInt64
                                },
                                &[TEMP, TEMP],
                            ));
                            if live {
                                rows.push(plain(Opcode::Xmov, &[SAVED, TEMP]));
                            }
                            // The integer and floating cells share a register
                            // number; this integer write must leave the float.
                            rows.push(plain(Opcode::Xzero, &[TEMP]));
                            rows.push(plain(
                                Opcode::BitcastIntFromFloat64,
                                &[ANSWER, TEMP],
                            ));
                            verify(&mut rows, ANSWER, value);
                            if live {
                                verify(&mut rows, SAVED, value);
                            }
                            rows.push(Row {
                                opcode: Opcode::Xadd64U8,
                                registers: vec![COUNTER, COUNTER],
                                suffix: vec![1],
                                ..Row::returning()
                            });
                            rows.push(plain(
                                Opcode::Xult64,
                                &[CONDITION, COUNTER, LIMIT],
                            ));
                            rows.push(Row {
                                opcode: Opcode::BrIf,
                                ..branch(Branching {
                                    condition: CONDITION,
                                    target: header,
                                })
                            });
                        }
                    }
                }
            }
        }
    }
    finish(&mut rows);
    run(Running {
        records: vec![rows],
        expected: Some(42),
        name: "indexed float exact bits, live temp and later backward branches",
    });
}

#[test]
fn indexed_float_pairs_keep_address_only_readers_and_bitcast_entry_edges() {
    let mut rows = Vec::new();
    rows.push(constant(Constant {
        register: TEMP,
        value: u64::MAX,
    }));
    rows.push(plain(Opcode::BitcastFloatFromInt64, &[TEMP, TEMP]));
    rows.push(constant(Constant {
        register: TEMP,
        value: 0xfedc_ba98_7f80_0042,
    }));
    rows.push(plain(Opcode::BitcastFloatFromInt32, &[TEMP, TEMP]));
    rows.push(plain(Opcode::BitcastIntFromFloat64, &[ANSWER, TEMP]));
    verify(&mut rows, ANSWER, 0x7f80_0042);
    for (register, value) in
        [(BASE, 32), (INDEX, 3), (ADDRESS, 56), (BITS, 3), (TEMP, 9)]
    {
        rows.push(constant(Constant { register, value }));
    }
    rows.push(Row {
        opcode: Opcode::XStore64LeO32,
        registers: vec![BITS, ADDRESS],
        suffix: 0_i32.to_le_bytes().to_vec(),
        ..Row::returning()
    });
    rows.push(indexed(Opcode::XLoad64LeX32, TEMP, INDEX, 3, 0));
    rows.push(plain(Opcode::BitcastFloatFromInt64, &[TEMP, TEMP]));
    // TEMP is read only as the next load's index, then overwritten. Liveness
    // must retain that address use when deciding whether the first pair fuses.
    rows.push(indexed(Opcode::XLoad64LeX32, ANSWER, TEMP, 3, 0));
    rows.push(plain(Opcode::Xzero, &[TEMP]));
    verify(&mut rows, ANSWER, 3);

    let loaded = 0x7ff0_0000_0000_0042;
    let bypassed = 0xfff8_0000_1234_5678;
    rows.push(constant(Constant {
        register: BITS,
        value: loaded,
    }));
    rows.push(Row {
        opcode: Opcode::XStore64LeO32,
        registers: vec![BITS, ADDRESS],
        suffix: 0_i32.to_le_bytes().to_vec(),
        ..Row::returning()
    });
    rows.push(constant(Constant {
        register: COUNTER,
        value: 0,
    }));
    rows.push(constant(Constant {
        register: LIMIT,
        value: 2,
    }));
    let header = rows.len();
    rows.push(constant(Constant {
        register: TEMP,
        value: bypassed,
    }));
    let enter = rows.len();
    rows.push(Row {
        opcode: Opcode::BrIf,
        ..branch(Branching {
            condition: COUNTER,
            target: enter + 2,
        })
    });
    rows.push(indexed(Opcode::XLoad64LeX32, TEMP, INDEX, 3, 0));
    rows.push(plain(Opcode::BitcastFloatFromInt64, &[TEMP, TEMP]));
    rows.push(plain(Opcode::Xzero, &[TEMP]));
    rows.push(plain(Opcode::BitcastIntFromFloat64, &[ANSWER, TEMP]));
    let choose = rows.len();
    rows.push(Row {
        opcode: Opcode::BrIf,
        ..branch(Branching {
            condition: COUNTER,
            target: 0,
        })
    });
    verify(&mut rows, ANSWER, loaded);
    let leave = rows.len();
    rows.push(Row {
        opcode: Opcode::Jump,
        suffix: vec![0; 4],
        branch: Some(0),
        ..Row::returning()
    });
    rows[choose].branch = Some(rows.len());
    verify(&mut rows, ANSWER, bypassed);
    rows[leave].branch = Some(rows.len());
    rows.push(Row {
        opcode: Opcode::Xadd64U8,
        registers: vec![COUNTER, COUNTER],
        suffix: vec![1],
        ..Row::returning()
    });
    rows.push(plain(Opcode::Xult64, &[CONDITION, COUNTER, LIMIT]));
    rows.push(Row {
        opcode: Opcode::BrIf,
        ..branch(Branching {
            condition: CONDITION,
            target: header,
        })
    });
    finish(&mut rows);
    run(Running {
        records: vec![rows],
        expected: Some(42),
        name: "indexed float address-only reads and bitcast entry",
    });
}

fn framed(opcode: Opcode, mask: u32) -> Row {
    Row {
        opcode,
        suffix: polyasm_format::saved::carried(
            polyasm_format::saved::FrameSave {
                extent_bytes: 64,
                preserved_mask: mask,
            },
        )
        .unwrap()
        .to_le_bytes()
        .to_vec(),
        ..Row::returning()
    }
}

fn memory(opcode: Opcode, value: Register, address: Register) -> Row {
    Row {
        opcode,
        registers: vec![value, address],
        suffix: 0_i32.to_le_bytes().to_vec(),
        ..Row::returning()
    }
}

#[test]
fn frame_restores_preserve_caller_bits_stack_bounds_and_float_returns() {
    let stack = polyasm_format::executable::STACK_POINTER;
    let before = 0x4567_89ab_cdef_0123;
    let guard = 0xdada_7171_8899_aabb;
    let mut caller = Vec::new();
    let mut callees = Vec::new();
    for through in [Register::R16, TEMP, Register::R31] {
        for address_width in [32, 64] {
            for width in [32, 64] {
                for mode in 0..3 {
                    for bits in [
                        0x7ff0_0000_0000_0042,
                        0xfedc_ba98_7f80_0042,
                        0x8000_0000_8000_0000,
                    ] {
                        let high = if address_width == 32 {
                            0x89ab_cdef_0000_0000
                        } else {
                            0
                        };
                        let value = if width == 32 {
                            bits & u64::from(u32::MAX)
                        } else {
                            bits
                        };
                        for (register, value) in [
                            (BASE, high | 32),
                            (INDEX, high | 3),
                            (ADDRESS, 56),
                            (BITS, bits),
                            (stack, 224),
                            (through, before),
                        ] {
                            caller.push(constant(Constant { register, value }));
                        }
                        caller.push(memory(
                            Opcode::XStore64LeO32,
                            BITS,
                            ADDRESS,
                        ));
                        for address in [152, 232] {
                            caller.extend([
                                constant(Constant {
                                    register: ADDRESS,
                                    value: address,
                                }),
                                constant(Constant {
                                    register: BITS,
                                    value: guard,
                                }),
                                memory(Opcode::XStore64LeO32, BITS, ADDRESS),
                            ]);
                        }
                        let restored = mode != 1;
                        let mask = if restored {
                            polyasm_format::saved::naming(through).unwrap()
                        } else {
                            0
                        };
                        let opcode = match (address_width, width) {
                            (32, 32) => Opcode::XLoad32LeX32,
                            (32, 64) => Opcode::XLoad64LeX32,
                            (64, 32) => Opcode::XLoad32LeX64,
                            _ => Opcode::XLoad64LeX64,
                        };
                        let mut callee = vec![
                            framed(Opcode::PushFrameSave, mask),
                            plain(Opcode::Xmov, &[Register::R6, stack]),
                            indexed(opcode, through, INDEX, 3, 0),
                            plain(
                                if width == 32 {
                                    Opcode::BitcastFloatFromInt32
                                } else {
                                    Opcode::BitcastFloatFromInt64
                                },
                                &[through, through],
                            ),
                        ];
                        if mode == 2 {
                            // A real integer use before restoration must keep
                            // the otherwise transient load result observable.
                            callee.push(plain(
                                Opcode::Xmov,
                                &[Register::R7, through],
                            ));
                        }
                        callee.extend([
                            framed(Opcode::PopFrameRestore, mask),
                            plain(Opcode::Fmov, &[Register::R0, through]),
                            Row::returning(),
                        ]);
                        callees.push(callee);
                        caller.push(call(callees.len() as u32));
                        caller.push(plain(
                            Opcode::BitcastIntFromFloat64,
                            &[ANSWER, Register::R0],
                        ));
                        verify(&mut caller, ANSWER, value);
                        verify(
                            &mut caller,
                            through,
                            if restored { before } else { value },
                        );
                        verify(&mut caller, stack, 224);
                        verify(&mut caller, Register::R6, 160);
                        if mode == 2 {
                            verify(&mut caller, Register::R7, value);
                        }
                        for address in [152, 232] {
                            caller.push(constant(Constant {
                                register: ADDRESS,
                                value: address,
                            }));
                            caller.push(memory(
                                Opcode::XLoad64LeO32,
                                ANSWER,
                                ADDRESS,
                            ));
                            verify(&mut caller, ANSWER, guard);
                        }
                    }
                }
            }
        }
    }
    finish(&mut caller);
    let mut records = vec![caller];
    records.extend(callees);
    run(Running {
        records,
        expected: Some(42),
        name: "indexed float through frame restore, caller high bits and stack bounds",
    });
}
