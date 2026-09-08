//! Full-width native oracles for byte reversal across register seats and calls.

use super::{
    Branching, Constant, Restoring, Row, Running, SLOT, Spilling, VALUE,
    branch, call, constant, restore, run, spill,
};
use alloc::{vec, vec::Vec};
use polyasm_format::{executable::Opcode, register::Register};

#[test]
fn all_register_aliases_reverse_only_the_low_two_bytes_on_three_cpus() {
    for upper in [
        0,
        0xffff_ffff_ffff_0000,
        0x8000_0000_0000_0000,
        0x1234_5678_9abc_0000,
    ] {
        let mut rows = Vec::new();
        for source in Register::EVERY {
            for destination in Register::EVERY {
                let low = (u16::from(source.number()) << 8)
                    | u16::from(destination.number());
                let oracle = if destination == Register::R31 {
                    Register::R30
                } else {
                    Register::R31
                };
                rows.extend([
                    constant(Constant {
                        register: destination,
                        value: 0xa55a_5aa5_dead_beef,
                    }),
                    constant(Constant {
                        register: source,
                        value: upper | u64::from(low),
                    }),
                    Row {
                        opcode: Opcode::Bswap16,
                        registers: vec![destination, source],
                        ..Row::returning()
                    },
                    constant(Constant {
                        register: oracle,
                        value: u64::from(low.swap_bytes()),
                    }),
                    Row {
                        opcode: Opcode::Xeq64,
                        registers: vec![Register::R0, destination, oracle],
                        ..Row::returning()
                    },
                    Row {
                        opcode: Opcode::BrIf,
                        ..branch(Branching {
                            condition: Register::R0,
                            target: rows.len() + 8,
                        })
                    },
                    constant(Constant {
                        register: Register::R0,
                        value: 99,
                    }),
                    Row::returning(),
                ]);
            }
        }
        rows.extend([
            constant(Constant {
                register: Register::R0,
                value: 42,
            }),
            Row::returning(),
        ]);
        run(Running {
            records: vec![rows],
            expected: Some(42),
            name: "Bswap16 full-width equality over all register aliases",
        });
    }
}

#[test]
fn byte_reversal_between_calls_keeps_private_values_and_record_offsets() {
    run(Running {
        records: vec![
            vec![
                constant(Constant {
                    register: Register::R0,
                    value: VALUE,
                }),
                spill(Spilling {
                    value: Register::R0,
                    slot: SLOT,
                }),
                Row {
                    opcode: Opcode::Bswap16,
                    registers: vec![Register::R0, Register::R0],
                    ..Row::returning()
                },
                call(1),
                restore(Restoring {
                    answer: Register::R3,
                    slot: SLOT,
                }),
                constant(Constant {
                    register: Register::R4,
                    value: VALUE,
                }),
                Row {
                    opcode: Opcode::Xeq64,
                    registers: vec![Register::R0, Register::R3, Register::R4],
                    ..Row::returning()
                },
                branch(Branching {
                    condition: Register::R0,
                    target: 13,
                }),
                Row {
                    opcode: Opcode::Bswap16,
                    registers: vec![Register::R1, Register::R1],
                    ..Row::returning()
                },
                constant(Constant {
                    register: Register::R4,
                    value: u64::from((!VALUE as u16).swap_bytes()),
                }),
                Row {
                    opcode: Opcode::Xeq64,
                    registers: vec![Register::R0, Register::R1, Register::R4],
                    ..Row::returning()
                },
                branch(Branching {
                    condition: Register::R0,
                    target: 13,
                }),
                constant(Constant {
                    register: Register::R0,
                    value: 42,
                }),
                Row::returning(),
            ],
            vec![
                constant(Constant {
                    register: Register::R0,
                    value: !VALUE,
                }),
                spill(Spilling {
                    value: Register::R0,
                    slot: SLOT,
                }),
                Row {
                    opcode: Opcode::Bswap16,
                    registers: vec![Register::R0, Register::R0],
                    ..Row::returning()
                },
                restore(Restoring {
                    answer: Register::R1,
                    slot: SLOT,
                }),
                Row::returning(),
            ],
        ],
        expected: Some(42),
        name: "Bswap16 between record calls and private snapshots",
    });
}
