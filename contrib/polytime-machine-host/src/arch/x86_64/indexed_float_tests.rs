//! Exact bits and unchanged banks for optional indexed floating reads.

use super::*;
use ::polyasm_format::width::Width;
use ::polytime_core::machine::{FloatingIndexedLoad, Residence, Seat};

#[test]
fn indexed_float_reads_preserve_payloads_widths_and_both_banks() {
    let patterns: [u64; 8] = [
        0,
        1,
        0x8000_0000_0000_0000,
        0x7ff0_0000_0000_0042,
        0x7ff8_1234_5678_9abc,
        0xffff_ffff_7f80_0042,
        0x1234_5678_8000_0000,
        u64::MAX,
    ];
    let float_base = crate::file::Region::Floating.slot() as usize;
    for address_width in [Width::Low, Width::Whole] {
        for value_width in [Width::Low, Width::Whole] {
            for integer_resident in [false, true] {
                for float_resident in [false, true] {
                    for known_narrow_index in [false, true] {
                        for into in [Guest::R0, Guest::R11, Guest::R30] {
                            for scale in 0..4 {
                                for displacement in [-9, 0, 17] {
                                    let bytes = spelled(|emission| {
                                        if integer_resident {
                                            emission.private_storage(false);
                                            let seats = [
                                                Guest::R4,
                                                Guest::R5,
                                                Guest::R6,
                                                Guest::R7,
                                                Guest::R0,
                                                Guest::R1,
                                            ]
                                            .map(|register| Seat {
                                                register,
                                                touches: 100,
                                                writes: 100,
                                                unwritten: false,
                                                crosses: true,
                                            });
                                            emission.resident(Residence {
                                                seats: &seats,
                                            })?;
                                        }
                                        if float_resident {
                                            offer_float_seats(emission)?;
                                        }
                                        if known_narrow_index {
                                            emission.emit_Xadd32U8(
                                                &carried::Xadd32U8 {
                                                    into: guest(Guest::R1),
                                                    from: guest(Guest::R1),
                                                    immediate: 0,
                                                },
                                            )?;
                                        }
                                        assert!(
                                            emission.floating_indexed_load(
                                                FloatingIndexedLoad {
                                                    into,
                                                    base: Guest::R0,
                                                    index: Guest::R1,
                                                    address_width,
                                                    value_width,
                                                    scale,
                                                    displacement,
                                                }
                                            )?
                                        );
                                        emission.emit_BitcastIntFromFloat64(
                                            &carried::BitcastIntFromFloat64 {
                                                into: guest(Guest::R29),
                                                from: floating(into),
                                            },
                                        )?;
                                        emission.emit_Ret(&carried::Ret {})
                                    })
                                    .expect("indexed floating read");
                                    for value in patterns {
                                        let mut file =
                                            vec![
                                                0xfeed_1234_dead_beef;
                                                crate::file::register_file_bytes(
                                                )
                                                    / 8
                                            ];
                                        let high =
                                            if address_width == Width::Low {
                                                0xa5a5_5a5a_0000_0000
                                            } else {
                                                0
                                            };
                                        file[0] = high | 32;
                                        file[1] = high | 3;
                                        let mut expected = file.clone();
                                        if known_narrow_index {
                                            expected[1] = 3;
                                        }
                                        let answer =
                                            if value_width == Width::Low {
                                                value as u32 as u64
                                            } else {
                                                value
                                            };
                                        expected[float_base
                                            + usize::from(into.number())] =
                                            answer;
                                        expected[29] = answer;
                                        let mut linear = [0xa5; 128];
                                        let address =
                                            (32 + (3 << scale) + displacement)
                                                as usize;
                                        linear[address..address + 8]
                                            .copy_from_slice(
                                                &value.to_le_bytes(),
                                            );
                                        let before = linear;
                                        assert_eq!(
                                            ran(&bytes, &mut file, &mut linear),
                                            0
                                        );
                                        assert_eq!(
                                            file, expected,
                                            "address={address_width:?} value={value_width:?} intseat={integer_resident} floatseat={float_resident} known={known_narrow_index} into={into:?} scale={scale} disp={displacement} bits={value:x}"
                                        );
                                        assert_eq!(linear, before);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
