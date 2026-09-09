//! Execution oracles for loop values competing with cold register traffic.

use super::*;

const WIDE: Register = Register::R20;
const MIXED: Register = Register::R21;
const COUNTER: Register = Register::R22;
const STEP: Register = Register::R23;
const HIGH: Register = Register::R24;
const BOUND: Register = Register::R25;
const STOP: Register = Register::R26;
const CONDITION: Register = Register::R27;
const ORACLE: Register = Register::R30;
const WIDE_SEED: u64 = 0xfedc_ba98_7654_3210;
const MIXED_SEED: u64 = 0x89ab_cdef_ffff_fffa;
const WIDE_STEP: u64 = 0x0100_0000_ffff_fffd;
const HIGH_BITS: u64 = 0x4567_89ab_0000_0000;

fn binary(opcode: Opcode, into: Register, lhs: Register, rhs: Register) -> Row {
    Row {
        opcode,
        registers: vec![into, lhs, rhs],
        ..Row::returning()
    }
}

fn add_byte(register: Register, value: u8) -> Row {
    Row {
        opcode: Opcode::Xadd64U8,
        registers: vec![register, register],
        suffix: vec![value],
        ..Row::returning()
    }
}

fn check(rows: &mut Vec<Row>, register: Register, expected: u64) {
    rows.extend([
        constant(Constant {
            register: ORACLE,
            value: expected,
        }),
        binary(Opcode::Xeq64, CONDITION, register, ORACLE),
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

struct Loop {
    iterations: u64,
    stop: u64,
    calls: bool,
}

fn exercise(case: Loop) {
    let mut rows = Vec::new();
    // Keep a large static cold census observable after the loop. Private
    // restores provide values whose arithmetic cannot simply become one
    // constant, and the snapshots avoid keeping these registers loop-live.
    for (index, register) in Register::EVERY[1..9].iter().copied().enumerate() {
        let slot = Slot {
            index: 100 + index as u16,
        };
        rows.extend([
            constant(Constant {
                register,
                value: WIDE_SEED + index as u64,
            }),
            spill(Spilling {
                value: register,
                slot,
            }),
            restore(Restoring {
                answer: register,
                slot,
            }),
        ]);
        for _ in 0..20 {
            rows.push(add_byte(register, 3));
        }
        rows.push(spill(Spilling {
            value: register,
            slot,
        }));
    }
    for (register, value) in [
        (WIDE, WIDE_SEED),
        (MIXED, MIXED_SEED),
        (COUNTER, 0),
        (STEP, WIDE_STEP),
        (HIGH, HIGH_BITS),
        (BOUND, case.iterations),
        (STOP, case.stop),
    ] {
        rows.push(constant(Constant { register, value }));
    }
    let header = rows.len();
    rows.push(binary(Opcode::Xeq64, CONDITION, COUNTER, BOUND));
    let exhausted = rows.len();
    rows.push(Row {
        opcode: Opcode::BrIf,
        ..branch(Branching {
            condition: CONDITION,
            target: 0,
        })
    });
    rows.extend([
        binary(Opcode::Xadd64, WIDE, WIDE, STEP),
        binary(Opcode::Xadd32, MIXED, MIXED, COUNTER),
        // Consume the narrow result at full width before restoring high
        // bits, so stale upper bits cannot hide behind the final overwrite.
        binary(Opcode::Xadd64, WIDE, WIDE, MIXED),
        binary(Opcode::Xadd64, MIXED, MIXED, HIGH),
        add_byte(COUNTER, 1),
    ]);
    if case.calls {
        rows.push(call(1));
    }
    rows.push(binary(Opcode::Xeq64, CONDITION, COUNTER, STOP));
    let early = rows.len();
    rows.push(Row {
        opcode: Opcode::BrIf,
        ..branch(Branching {
            condition: CONDITION,
            target: 0,
        })
    });
    rows.push(Row {
        opcode: Opcode::Jump,
        suffix: vec![0; 4],
        branch: Some(header),
        ..Row::returning()
    });
    let exit = rows.len();
    rows[exhausted].branch = Some(exit);
    rows[early].branch = Some(exit);

    let mut wide = WIDE_SEED;
    let mut mixed = MIXED_SEED;
    let mut count = 0;
    while count < case.iterations {
        wide = wide.wrapping_add(WIDE_STEP);
        mixed = u64::from((mixed as u32).wrapping_add(count as u32));
        wide = wide.wrapping_add(mixed);
        mixed += HIGH_BITS;
        count += 1;
        if case.calls {
            wide = wide.wrapping_add(7);
        }
        if count == case.stop {
            break;
        }
    }
    check(&mut rows, WIDE, wide);
    check(&mut rows, MIXED, mixed);
    check(&mut rows, COUNTER, count);
    for (index, register) in Register::EVERY[1..9].iter().copied().enumerate() {
        rows.push(restore(Restoring {
            answer: register,
            slot: Slot {
                index: 100 + index as u16,
            },
        }));
        check(&mut rows, register, WIDE_SEED + index as u64 + 60);
    }
    rows.extend([
        constant(Constant {
            register: Register::R0,
            value: 42,
        }),
        Row::returning(),
    ]);
    let mut records = vec![rows];
    if case.calls {
        let mut callee = vec![add_byte(WIDE, 7)];
        for register in Register::EVERY[9..20].iter().copied() {
            callee.push(constant(Constant {
                register,
                value: !WIDE_SEED,
            }));
        }
        callee.push(Row::returning());
        records.push(callee);
    }
    run(Running {
        records,
        expected: Some(42),
        name: "loop carry, mixed widths, cold traffic and call updates",
    });
}

#[test]
fn loop_residence_keeps_full_width_carries_and_clears_narrow_writes() {
    for iterations in [0, 1, 17] {
        exercise(Loop {
            iterations,
            stop: u64::MAX,
            calls: false,
        });
    }
}

#[test]
fn loop_residence_observes_callee_updates_before_an_early_exit() {
    exercise(Loop {
        iterations: 17,
        stop: 5,
        calls: true,
    });
}
