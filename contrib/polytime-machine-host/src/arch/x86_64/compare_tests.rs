//! Exact branch decisions and register preservation with resident operands.

use super::*;
use ::polytime_core::machine::{Residence, Seat};

fn branch(
    emission: &mut NativeEmitter<'_>,
    narrow: bool,
    condition: usize,
    lhs: Guest,
    rhs: Guest,
) -> Result<()> {
    macro_rules! emit {
        ($method:ident, $kind:ident) => {
            emission.$method(&carried::$kind {
                lhs: guest(lhs),
                rhs: guest(rhs),
                target: 1,
            })
        };
    }
    match (narrow, condition) {
        (true, 0) => emit!(emit_BrIfXeq32, BrIfXeq32),
        (true, 1) => emit!(emit_BrIfXneq32, BrIfXneq32),
        (true, 2) => emit!(emit_BrIfXslt32, BrIfXslt32),
        (true, 3) => emit!(emit_BrIfXslteq32, BrIfXslteq32),
        (true, 4) => emit!(emit_BrIfXsgt32, BrIfXsgt32),
        (true, 5) => emit!(emit_BrIfXsgteq32, BrIfXsgteq32),
        (true, 6) => emit!(emit_BrIfXult32, BrIfXult32),
        (true, 7) => emit!(emit_BrIfXulteq32, BrIfXulteq32),
        (true, 8) => emit!(emit_BrIfXugt32, BrIfXugt32),
        (true, 9) => emit!(emit_BrIfXugteq32, BrIfXugteq32),
        (false, 0) => emit!(emit_BrIfXeq64, BrIfXeq64),
        (false, 1) => emit!(emit_BrIfXneq64, BrIfXneq64),
        (false, 2) => emit!(emit_BrIfXslt64, BrIfXslt64),
        (false, 3) => emit!(emit_BrIfXslteq64, BrIfXslteq64),
        (false, 4) => emit!(emit_BrIfXsgt64, BrIfXsgt64),
        (false, 5) => emit!(emit_BrIfXsgteq64, BrIfXsgteq64),
        (false, 6) => emit!(emit_BrIfXult64, BrIfXult64),
        (false, 7) => emit!(emit_BrIfXulteq64, BrIfXulteq64),
        (false, 8) => emit!(emit_BrIfXugt64, BrIfXugt64),
        (false, 9) => emit!(emit_BrIfXugteq64, BrIfXugteq64),
        _ => unreachable!(),
    }
}

fn answer(narrow: bool, condition: usize, lhs: u64, rhs: u64) -> bool {
    let (left, right, signed_left, signed_right) = if narrow {
        (
            lhs as u32 as u64,
            rhs as u32 as u64,
            lhs as i32 as i64,
            rhs as i32 as i64,
        )
    } else {
        (lhs, rhs, lhs as i64, rhs as i64)
    };
    match condition {
        0 => left == right,
        1 => left != right,
        2 => signed_left < signed_right,
        3 => signed_left <= signed_right,
        4 => signed_left > signed_right,
        5 => signed_left >= signed_right,
        6 => left < right,
        7 => left <= right,
        8 => left > right,
        9 => left >= right,
        _ => unreachable!(),
    }
}

#[test]
fn resident_comparison_branches_keep_width_order_aliases_and_all_cells() {
    let values = [
        0,
        1,
        u64::MAX,
        0x8000_0000_0000_0000,
        0x7fff_ffff_ffff_ffff,
        0x8000_0000,
        0x7fff_ffff,
        0x1_0000_0001,
    ];
    for narrow in [false, true] {
        for condition in 0..10 {
            for mode in 0..4 {
                for (lhs, rhs) in [
                    (Guest::R0, Guest::R1),
                    (Guest::R0, Guest::R0),
                    (Guest::R30, Guest::R31),
                ] {
                    let bytes = spelled(|emission| {
                        emission.private_storage(false);
                        let candidates: Vec<Guest> = match mode {
                            0 => vec![],
                            1 => vec![lhs],
                            2 => vec![rhs],
                            _ => vec![
                                Guest::R8,
                                Guest::R9,
                                Guest::R10,
                                Guest::R11,
                                Guest::R12,
                                Guest::R13,
                                lhs,
                                rhs,
                            ],
                        };
                        let mut seats = Vec::new();
                        for register in candidates {
                            if !seats
                                .iter()
                                .any(|seat: &Seat| seat.register == register)
                            {
                                seats.push(Seat {
                                    register,
                                    touches: 100,
                                    writes: 100,
                                    unwritten: false,
                                    crosses: true,
                                });
                            }
                        }
                        emission.resident(Residence { seats: &seats })?;
                        emission.emit_Xadd64U8(&carried::Xadd64U8 {
                            into: guest(lhs),
                            from: guest(lhs),
                            immediate: 3,
                        })?;
                        if rhs != lhs {
                            emission.emit_Xadd64U8(&carried::Xadd64U8 {
                                into: guest(rhs),
                                from: guest(rhs),
                                immediate: 5,
                            })?;
                        }
                        branch(emission, narrow, condition, lhs, rhs)?;
                        emission.emit_Xconst64(&carried::Xconst64 {
                            into: guest(Guest::R29),
                            immediate: 0,
                        })?;
                        emission.emit_Jump(&carried::Jump { target: 2 })?;
                        emission.emit_label(Labeled { step: 1 })?;
                        emission.emit_Xconst64(&carried::Xconst64 {
                            into: guest(Guest::R29),
                            immediate: 1,
                        })?;
                        emission.emit_label(Labeled { step: 2 })?;
                        emission.emit_Ret(&carried::Ret {})
                    })
                    .expect("resident branch");
                    for left in values {
                        for right in values {
                            let mut file = vec![
                                0xfeed_9876_dead_beef;
                                crate::file::register_file_bytes(
                                ) / 8
                            ];
                            file[usize::from(lhs.number())] = left;
                            file[usize::from(rhs.number())] = right;
                            let mut expected = file.clone();
                            expected[usize::from(lhs.number())] = expected
                                [usize::from(lhs.number())]
                            .wrapping_add(3);
                            if lhs != rhs {
                                expected[usize::from(rhs.number())] = expected
                                    [usize::from(rhs.number())]
                                .wrapping_add(5);
                            }
                            expected[29] = u64::from(answer(
                                narrow,
                                condition,
                                expected[usize::from(lhs.number())],
                                expected[usize::from(rhs.number())],
                            ));
                            let mut linear = [0xa5; 64];
                            assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
                            assert_eq!(
                                file, expected,
                                "narrow={narrow}, condition={condition}, mode={mode}, lhs={lhs:?}, rhs={rhs:?}, left={left:x}, right={right:x}"
                            );
                            assert_eq!(linear, [0xa5; 64]);
                        }
                    }
                }
            }
        }
    }
}
