//! Execute resident arithmetic against width-explicit Rust integer oracles.

use super::*;
use ::polytime_core::machine::{Residence, Seat};

#[path = "offset_tests.rs"]
mod offset_tests;

#[path = "offset_store_tests.rs"]
mod offset_store_tests;

fn offer(
    emission: &mut NativeEmitter<'_>,
    mode: u8,
    lhs: Guest,
    rhs: Guest,
    destination: Guest,
) -> Result<()> {
    emission.private_storage(false);
    let candidates: &[Guest] = match mode {
        0 => &[],
        1 => &[destination],
        _ => &[Guest::R10, Guest::R11, Guest::R12, lhs, rhs, destination],
    };
    let mut seats = Vec::new();
    for &register in candidates {
        if !seats.iter().any(|seat: &Seat| seat.register == register) {
            seats.push(Seat {
                register,
                touches: 100,
                writes: 100,
                unwritten: false,
                crosses: true,
            });
        }
    }
    emission.resident(Residence { seats: &seats })
}

const VALUES: [u64; 8] = [
    0,
    1,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x89ab_cdef_ffff_ffff,
    0x8000_0000_0000_0000,
    u64::MAX,
];

#[test]
fn direct_zero_extensions_cover_every_native_seat_and_alias() {
    let registers = [
        Guest::R0,
        Guest::R1,
        Guest::R2,
        Guest::R3,
        Guest::R4,
        Guest::R5,
        Guest::R6,
        Guest::R7,
    ];
    let seats = registers.map(|register| Seat {
        register,
        touches: 100,
        writes: 100,
        unwritten: false,
        crosses: true,
    });
    for word in [false, true] {
        for source in registers {
            for destination in registers {
                let bytes = spelled(|emission| {
                    emission.private_storage(false);
                    emission.resident(Residence { seats: &seats })?;
                    if word {
                        emission.emit_Zext16(&carried::Zext16 {
                            into: guest(destination),
                            from: guest(source),
                        })?;
                    } else {
                        emission.emit_Zext8(&carried::Zext8 {
                            into: guest(destination),
                            from: guest(source),
                        })?;
                    }
                    emission.emit_Xmov(&carried::Xmov {
                        into: guest(Guest::R29),
                        from: guest(destination),
                    })?;
                    emission.emit_Ret(&carried::Ret {})
                })
                .unwrap();
                for value in VALUES
                    .into_iter()
                    .chain([0xfedc_ba98_8000_8080, 0x1234_5678_0000_ffff])
                {
                    let mut file = vec![
                        0xfeed_9876_dead_beef;
                        crate::file::register_file_bytes() / 8
                    ];
                    for (index, register) in registers.iter().enumerate() {
                        file[usize::from(register.number())] =
                            0x8877_6655_4433_2211_u64
                                .rotate_left(index as u32 * 8);
                    }
                    file[usize::from(source.number())] = value;
                    let mut expected = file.clone();
                    let result = if word {
                        u64::from(value as u16)
                    } else {
                        u64::from(value as u8)
                    };
                    expected[usize::from(destination.number())] = result;
                    expected[29] = result;
                    let mut linear = [0xa5; 64];
                    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
                    assert_eq!(
                        file, expected,
                        "word={word}, source={source:?}, into={destination:?}, value={value:x}"
                    );
                    assert_eq!(linear, [0xa5; 64]);
                }
            }
        }
    }
}

#[test]
fn resident_zero_extensions_and_moves_keep_aliases_and_full_results() {
    for bits in [8, 16, 32, 64] {
        for mode in 0..3 {
            for source in [Guest::R0, Guest::R11, Guest::R31] {
                for destination in [source, Guest::R1, Guest::R30] {
                    let bytes = spelled(|emission| {
                        offer(emission, mode, source, Guest::R2, destination)?;
                        if destination != source {
                            emission.emit_Zext8(&carried::Zext8 {
                                into: guest(destination),
                                from: guest(destination),
                            })?;
                        }
                        macro_rules! emit {
                            ($method:ident, $kind:ident) => {
                                emission.$method(&carried::$kind {
                                    into: guest(destination),
                                    from: guest(source),
                                })?
                            };
                        }
                        match bits {
                            8 => emit!(emit_Zext8, Zext8),
                            16 => emit!(emit_Zext16, Zext16),
                            32 => emit!(emit_Zext32, Zext32),
                            _ => emit!(emit_Xmov, Xmov),
                        }
                        emission.emit_Xadd64U8(&carried::Xadd64U8 {
                            into: guest(Guest::R29),
                            from: guest(destination),
                            immediate: 17,
                        })?;
                        emission.emit_Ret(&carried::Ret {})
                    })
                    .expect("resident moves and zero extensions");
                    for value in VALUES
                        .into_iter()
                        .chain([0xfedc_ba98_8000_8080, 0x1234_5678_0000_ffff])
                    {
                        let result = match bits {
                            8 => value as u8 as u64,
                            16 => value as u16 as u64,
                            32 => value as u32 as u64,
                            _ => value,
                        };
                        let mut file = vec![
                            0xfeed_9876_dead_beef;
                            crate::file::register_file_bytes()
                                / 8
                        ];
                        file[usize::from(source.number())] = value;
                        let mut expected = file.clone();
                        expected[usize::from(destination.number())] = result;
                        expected[29] = result.wrapping_add(17);
                        assert_eq!(ran(&bytes, &mut file, &mut [0; 64]), 0);
                        assert_eq!(
                            file, expected,
                            "bits={bits}, mode={mode}, source={source:?}, into={destination:?}, value={value:x}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn resident_moves_reconcile_callee_changes_and_narrow_index_widths() {
    let mut mapped = VirtualMemory::anonymous(PAGE).unwrap();
    let callee = spelled(|emission| {
        emission.emit_Xconst64(&carried::Xconst64 {
            into: guest(Guest::R0),
            immediate: 0xfedc_ba98_0000_0008_u64 as i64,
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .unwrap();
    for (cell, byte) in mapped.as_mut_slice().iter_mut().zip(callee) {
        *cell = MaybeUninit::new(byte);
    }
    let executable = mapped.into_executable().unwrap();
    for narrow_source in [false, true] {
        let bytes = spelled(|emission| {
            offer(emission, 2, Guest::R0, Guest::R1, Guest::R30)?;
            emission.emit_Xmov(&carried::Xmov {
                into: guest(Guest::R30),
                from: guest(Guest::R0),
            })?;
            emission.emit_CallIndirect(&carried::CallIndirect {
                target: guest(Guest::R3),
            })?;
            emission.emit_Xmov(&carried::Xmov {
                into: guest(Guest::R28),
                from: guest(Guest::R30),
            })?;
            if narrow_source {
                emission.emit_Zext32(&carried::Zext32 {
                    into: guest(Guest::R0),
                    from: guest(Guest::R0),
                })?;
            }
            emission.emit_Xmov(&carried::Xmov {
                into: guest(Guest::R1),
                from: guest(Guest::R0),
            })?;
            emission.emit_Zext8(&carried::Zext8 {
                into: guest(Guest::R30),
                from: guest(Guest::R30),
            })?;
            // A full-width copy replaces the destination's prior narrow
            // proof. The following low-address indexed load must see8 even
            // when the copied cell also contains nonzero high pointer bits.
            emission.emit_Xmov(&carried::Xmov {
                into: guest(Guest::R30),
                from: guest(Guest::R1),
            })?;
            emission.emit_XLoad8U32X32(&carried::XLoad8U32X32 {
                value: guest(Guest::R27),
                base: guest(Guest::R2),
                index: guest(Guest::R30),
                scale: 0,
                displacement: 0,
            })?;
            emission.emit_Ret(&carried::Ret {})
        })
        .unwrap();
        let mut file =
            vec![0xfeed_9876_dead_beef; crate::file::register_file_bytes() / 8];
        file[0] = 0x89ab_cdef_0000_002a;
        file[2] = 8;
        file[NativeMachineOptions::default().indirect_dispatch_slot as usize] =
            executable.as_ptr() as usize as u64;
        let mut expected = file.clone();
        expected[28] = file[0];
        expected[0] = if narrow_source {
            8
        } else {
            0xfedc_ba98_0000_0008
        };
        expected[1] = expected[0];
        expected[30] = expected[0];
        expected[27] = 0x6e;
        let mut linear = [0xa5; 64];
        linear[16] = 0x6e;
        let original = linear;
        assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
        assert_eq!(file, expected, "narrow source={narrow_source}");
        assert_eq!(linear, original);
    }
}

#[test]
fn resident_constants_preserve_signed_narrow_and_full_width_values() {
    for narrow in [false, true] {
        for mode in 0..3 {
            for destination in [Guest::R0, Guest::R11, Guest::R30, Guest::R31] {
                for bits in [
                    0,
                    1,
                    0x7fff_ffff,
                    0x8000_0000,
                    0xffff_ffff,
                    0x1_0000_0000,
                    0x1234_5678_9abc_def0,
                    0xffff_ffff_8000_0000,
                    0x8000_0000_0000_0000,
                    u64::MAX,
                ] {
                    let bytes = spelled(|emission| {
                        offer(
                            emission,
                            mode,
                            Guest::R0,
                            Guest::R1,
                            destination,
                        )?;
                        // Seed a narrow-value proof, which the wider write
                        // must invalidate when its high bits become nonzero.
                        emission.emit_Xadd32U8(&carried::Xadd32U8 {
                            into: guest(destination),
                            from: guest(destination),
                            immediate: 0,
                        })?;
                        if narrow {
                            emission.emit_Xconst32(&carried::Xconst32 {
                                into: guest(destination),
                                immediate: bits as i32,
                            })?;
                        } else {
                            emission.emit_Xconst64(&carried::Xconst64 {
                                into: guest(destination),
                                immediate: bits as i64,
                            })?;
                        }
                        emission.emit_Xadd64U8(&carried::Xadd64U8 {
                            into: guest(Guest::R29),
                            from: guest(destination),
                            immediate: 1,
                        })?;
                        emission.emit_Ret(&carried::Ret {})
                    })
                    .expect("direct constants after a narrow-value proof");
                    let result = if narrow {
                        bits as i32 as i64 as u64
                    } else {
                        bits
                    };
                    let mut file = vec![
                        0xfeed_9876_dead_beef;
                        crate::file::register_file_bytes() / 8
                    ];
                    let mut expected = file.clone();
                    expected[usize::from(destination.number())] = result;
                    expected[29] = result.wrapping_add(1);
                    assert_eq!(ran(&bytes, &mut file, &mut [0; 64]), 0);
                    assert_eq!(
                        file, expected,
                        "narrow={narrow}, mode={mode}, into={destination:?}, bits={bits:x}"
                    );
                }
            }
        }
    }
}

#[test]
fn resident_data_addresses_keep_linked_u32_bits_and_placement_bounds() {
    use ::polytime_core::portable::link::{
        DataOrdinal, DataPlacement, LinkedAddress,
    };
    const PLACEMENTS: [DataPlacement; 3] = [
        DataPlacement {
            record: DataOrdinal { ordinal: 7 },
            start: LinkedAddress { address: 0x1000 },
            end: LinkedAddress { address: 0x1040 },
            writable: false,
        },
        DataPlacement {
            record: DataOrdinal { ordinal: 11 },
            start: LinkedAddress {
                address: 0x7fff_fff0,
            },
            end: LinkedAddress {
                address: 0x8000_0030,
            },
            writable: false,
        },
        DataPlacement {
            record: DataOrdinal { ordinal: 17 },
            start: LinkedAddress {
                address: 0xffff_ffbf,
            },
            end: LinkedAddress {
                address: 0xffff_ffff,
            },
            writable: true,
        },
    ];
    for mode in 0..3 {
        for destination in [Guest::R0, Guest::R30] {
            for placement in PLACEMENTS {
                for offset in [0, 1, 16, 63, 64] {
                    let bytes = spelled(|emission| {
                        emission.bind_data(crate::NativeDataBindings { placements: &PLACEMENTS });
                        offer(emission, mode, Guest::R0, Guest::R1, destination)?;
                        emission.emit_DataAddress(&carried::DataAddress {
                            into: guest(destination), target_index: placement.record.ordinal, target_offset: offset,
                        })?;
                        emission.emit_Xadd64U8(&carried::Xadd64U8 {
                            into: guest(Guest::R29), from: guest(destination), immediate: 1,
                        })?;
                        emission.emit_Ret(&carried::Ret {})
                    }).expect("a linked data address through the end of its placement");
                    let address =
                        u64::from(placement.start.address) + u64::from(offset);
                    let mut file = vec![
                        0xfeed_9876_dead_beef;
                        crate::file::register_file_bytes() / 8
                    ];
                    let mut expected = file.clone();
                    expected[usize::from(destination.number())] = address;
                    expected[29] = address + 1;
                    assert_eq!(ran(&bytes, &mut file, &mut [0; 64]), 0);
                    assert_eq!(
                        file, expected,
                        "mode={mode}, into={destination:?}, address={address:x}"
                    );
                }
            }
            for (index, offset) in [(99, 0), (7, 65), (17, 65), (17, u32::MAX)]
            {
                assert!(
                    spelled(|emission| {
                        emission.bind_data(crate::NativeDataBindings {
                            placements: &PLACEMENTS,
                        });
                        offer(
                            emission,
                            mode,
                            Guest::R0,
                            Guest::R1,
                            destination,
                        )?;
                        emission.emit_DataAddress(&carried::DataAddress {
                            into: guest(destination),
                            target_index: index,
                            target_offset: offset,
                        })
                    })
                    .is_none(),
                    "invalid placement or overflowing address {index}+{offset}"
                );
            }
        }
    }
}

#[test]
fn resident_bitcasts_preserve_exact_bits_across_banks_and_widths() {
    let values = [
        0,
        1,
        u64::MAX,
        0x8000_0000_0000_0000,
        0x7ff0_0000_0000_0001,
        0xfff0_0000_0000_0001,
        0x7ff8_1234_5678_9abc,
        0xdead_beef_7f80_0001,
        0xdead_beef_ff80_0001,
        0xdead_beef_8000_0000,
        0xfeed_9876_1234_5678,
    ];
    let base = crate::file::Region::Floating.slot() as usize;
    for into_float in [false, true] {
        for narrow in [false, true] {
            for mode in 0..4 {
                for integer in [Guest::R0, Guest::R11, Guest::R30, Guest::R31] {
                    for float in [Guest::R0, Guest::R11, Guest::R31] {
                        let bytes = spelled(|emission| {
                            if mode & 1 != 0 {
                                emission.private_storage(false);
                                // The transferred integer is in the high
                                // sixth R15 seat, including guest R30/R31.
                                let seats = [Guest::R4, Guest::R5, Guest::R6, Guest::R7, Guest::R8, integer]
                                    .map(|register| Seat { register, touches: 100, writes: 100, unwritten: false, crosses: true });
                                emission.resident(Residence { seats: &seats })?;
                            }
                            if mode & 2 != 0 { offer_float_seats(emission)?; }
                            if into_float {
                                if narrow {
                                    emission.emit_BitcastFloatFromInt32(&carried::BitcastFloatFromInt32 {
                                        into: floating(float), from: guest(integer),
                                    })?;
                                } else {
                                    emission.emit_BitcastFloatFromInt64(&carried::BitcastFloatFromInt64 {
                                        into: floating(float), from: guest(integer),
                                    })?;
                                }
                                emission.emit_BitcastIntFromFloat64(&carried::BitcastIntFromFloat64 {
                                    into: guest(Guest::R29), from: floating(float),
                                })?;
                            } else {
                                if narrow {
                                    emission.emit_BitcastIntFromFloat32(&carried::BitcastIntFromFloat32 {
                                        into: guest(integer), from: floating(float),
                                    })?;
                                } else {
                                    emission.emit_BitcastIntFromFloat64(&carried::BitcastIntFromFloat64 {
                                        into: guest(integer), from: floating(float),
                                    })?;
                                }
                                emission.emit_BitcastFloatFromInt64(&carried::BitcastFloatFromInt64 {
                                    into: floating(Guest::R29), from: guest(integer),
                                })?;
                            }
                            emission.emit_Ret(&carried::Ret {})
                        }).expect("resident bitcasts with different and identical bank indices");
                        for value in values {
                            let mut file = vec![
                                0xfeed_9876_dead_beef;
                                crate::file::register_file_bytes(
                                ) / 8
                            ];
                            let int_cell = usize::from(integer.number());
                            let float_cell = base + usize::from(float.number());
                            file[if into_float {
                                int_cell
                            } else {
                                float_cell
                            }] = value;
                            let result = if narrow {
                                u64::from(value as u32)
                            } else {
                                value
                            };
                            let mut expected = file.clone();
                            expected[if into_float {
                                float_cell
                            } else {
                                int_cell
                            }] = result;
                            expected[if into_float { 29 } else { base + 29 }] =
                                result;
                            let mut linear = [0xa5; 64];
                            assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
                            assert_eq!(
                                file, expected,
                                "into_float={into_float}, narrow={narrow}, mode={mode}, integer={integer:?}, float={float:?}, value={value:x}"
                            );
                            assert_eq!(linear, [0xa5; 64]);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn indexed_resident_loads_preserve_aliases_address_width_and_other_cells() {
    for narrow_address in [false, true] {
        for narrow_value in [false, true] {
            for mode in 0..3 {
                for known_narrow_index in [false, true] {
                    for destination in
                        [Guest::R0, Guest::R1, Guest::R2, Guest::R30]
                    {
                        for scale in 0..4 {
                            for displacement in [-9, 0, 17] {
                                let bytes = spelled(|emission| {
                                    offer(
                                        emission,
                                        mode,
                                        Guest::R0,
                                        Guest::R1,
                                        destination,
                                    )?;
                                    if known_narrow_index {
                                        emission.emit_Xadd32U8(
                                            &carried::Xadd32U8 {
                                                into: guest(Guest::R1),
                                                from: guest(Guest::R1),
                                                immediate: 0,
                                            },
                                        )?;
                                    }
                                    macro_rules! emit {
                                        ($method:ident, $kind:ident) => {
                                            emission.$method(
                                                &carried::$kind {
                                                    value: guest(destination),
                                                    base: guest(Guest::R0),
                                                    index: guest(Guest::R1),
                                                    scale,
                                                    displacement,
                                                },
                                            )?
                                        };
                                    }
                                    match (narrow_address, narrow_value) {
                                        (false, false) => emit!(
                                            emit_XLoad64LeX64,
                                            XLoad64LeX64
                                        ),
                                        (false, true) => emit!(
                                            emit_XLoad32LeX64,
                                            XLoad32LeX64
                                        ),
                                        (true, false) => emit!(
                                            emit_XLoad64LeX32,
                                            XLoad64LeX32
                                        ),
                                        (true, true) => emit!(
                                            emit_XLoad32LeX32,
                                            XLoad32LeX32
                                        ),
                                    }
                                    emission.emit_Xadd64U8(
                                        &carried::Xadd64U8 {
                                            into: guest(Guest::R29),
                                            from: guest(destination),
                                            immediate: 17,
                                        },
                                    )?;
                                    emission.emit_Ret(&carried::Ret {})
                                })
                                .expect("indexed resident aliases");
                                let mut file = vec![
                                    0xfeed_9876_dead_beef;
                                    crate::file::register_file_bytes()
                                        / 8
                                ];
                                let high = if narrow_address {
                                    0xabcd_9876_0000_0000
                                } else {
                                    0
                                };
                                file[0] = high | 32;
                                file[1] = high | 3;
                                let mut linear: Vec<u8> = (0..128)
                                    .map(|i| (i * 73 + 191) as u8)
                                    .collect();
                                let before = linear.clone();
                                let address =
                                    (32 + (3 << scale) + displacement) as usize;
                                let result = if narrow_value {
                                    u32::from_le_bytes(
                                        linear[address..address + 4]
                                            .try_into()
                                            .unwrap(),
                                    ) as u64
                                } else {
                                    u64::from_le_bytes(
                                        linear[address..address + 8]
                                            .try_into()
                                            .unwrap(),
                                    )
                                };
                                let mut expected = file.clone();
                                if known_narrow_index {
                                    expected[1] = 3;
                                }
                                expected[usize::from(destination.number())] =
                                    result;
                                expected[29] = result.wrapping_add(17);
                                assert_eq!(
                                    ran(&bytes, &mut file, &mut linear),
                                    0
                                );
                                assert_eq!(
                                    file, expected,
                                    "address32={narrow_address}, value32={narrow_value}, mode={mode}, known={known_narrow_index}, dest={destination:?}, scale={scale}, disp={displacement}"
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

#[test]
fn integer_binary_aliases_preserve_width_overflow_and_other_cells() {
    for narrow in [false, true] {
        for operation in 0..3 {
            for mode in 0..3 {
                for (lhs, rhs) in [
                    (Guest::R0, Guest::R1),
                    (Guest::R0, Guest::R0),
                    (Guest::R31, Guest::R1),
                ] {
                    for destination in [lhs, rhs, Guest::R2, Guest::R30] {
                        let bytes = spelled(|emission| {
                            offer(emission, mode, lhs, rhs, destination)?;
                            macro_rules! emit {
                                ($method:ident, $kind:ident) => {
                                    emission.$method(&carried::$kind {
                                        into: guest(destination),
                                        lhs: guest(lhs),
                                        rhs: guest(rhs),
                                    })?
                                };
                            }
                            match (narrow, operation) {
                                (true, 0) => emit!(emit_Xadd32, Xadd32),
                                (false, 0) => emit!(emit_Xadd64, Xadd64),
                                (true, 1) => emit!(emit_XBxor32, XBxor32),
                                (false, 1) => emit!(emit_XBxor64, XBxor64),
                                (true, _) => emit!(emit_XBand32, XBand32),
                                (false, _) => emit!(emit_XBand64, XBand64),
                            }
                            // Read all 64 bits through the ordinary emitter
                            // after the direct write invalidates its history.
                            emission.emit_Xadd64U8(&carried::Xadd64U8 {
                                into: guest(Guest::R29),
                                from: guest(destination),
                                immediate: 17,
                            })?;
                            emission.emit_Ret(&carried::Ret {})
                        })
                        .expect("resident binary aliases");
                        for left in VALUES {
                            for right in VALUES {
                                let mut file = vec![
                                    0xfeed_9876_dead_beef;
                                    crate::file::register_file_bytes()
                                        / 8
                                ];
                                file[usize::from(lhs.number())] = left;
                                file[usize::from(rhs.number())] = right;
                                let a = file[usize::from(lhs.number())];
                                let b = file[usize::from(rhs.number())];
                                let full = match operation {
                                    0 => a.wrapping_add(b),
                                    1 => a ^ b,
                                    _ => a & b,
                                };
                                let result = if narrow {
                                    full as u32 as u64
                                } else {
                                    full
                                };
                                let mut expected = file.clone();
                                expected[usize::from(destination.number())] =
                                    result;
                                expected[29] = result.wrapping_add(17);
                                let mut linear = [0xa5; 64];
                                assert_eq!(
                                    ran(&bytes, &mut file, &mut linear),
                                    0
                                );
                                assert_eq!(
                                    file, expected,
                                    "narrow={narrow}, op={operation}, mode={mode}, lhs={lhs:?}, rhs={rhs:?}, into={destination:?}, a={a:x}, b={b:x}"
                                );
                                assert_eq!(linear, [0xa5; 64]);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn integer_constants_and_shifts_preserve_full_results() {
    for narrow in [false, true] {
        // Add/sub use unsigned constants; masks and xor use signed constants.
        // Immediate values above i32::MAX force the full-width fallback for
        // 64-bit addition/subtraction rather than sign-extending imm32.
        for operation in 0..10 {
            let immediates: &[u32] = if !matches!(operation, 6 | 7) {
                &[0, 1, 127, 128, 255, 0x7fff_ffff, 0x8000_0000, u32::MAX]
            } else {
                &[0, 1, 7, 8, 31, 32, 33, 63, 64]
            };
            for &immediate in immediates {
                if matches!(operation, 4 | 5 | 8 | 9) && immediate > 255 {
                    continue;
                }
                for mode in 0..3 {
                    for destination in [Guest::R0, Guest::R2, Guest::R30] {
                        let bytes = spelled(|emission| {
                            offer(
                                emission,
                                mode,
                                Guest::R0,
                                Guest::R1,
                                destination,
                            )?;
                            macro_rules! emit {
                                ($method:ident, $kind:ident, $value:expr) => {
                                    emission.$method(&carried::$kind {
                                        into: guest(destination),
                                        from: guest(Guest::R0),
                                        immediate: $value,
                                    })?
                                };
                            }
                            macro_rules! shift {
                                ($method:ident, $kind:ident) => {
                                    emission.$method(&carried::$kind {
                                        into: guest(destination),
                                        from: guest(Guest::R0),
                                        by: immediate as u8,
                                    })?
                                };
                            }
                            match (narrow, operation) {
                                (true, 0) => {
                                    emit!(emit_Xadd32U32, Xadd32U32, immediate)
                                }
                                (false, 0) => {
                                    emit!(emit_Xadd64U32, Xadd64U32, immediate)
                                }
                                (true, 1) => {
                                    emit!(emit_Xsub32U32, Xsub32U32, immediate)
                                }
                                (false, 1) => {
                                    emit!(emit_Xsub64U32, Xsub64U32, immediate)
                                }
                                (true, 2) => emit!(
                                    emit_Xband32S32,
                                    Xband32S32,
                                    immediate
                                ),
                                (false, 2) => emit!(
                                    emit_Xband64S32,
                                    Xband64S32,
                                    immediate
                                ),
                                (true, 3) => emit!(
                                    emit_Xbxor32S32,
                                    Xbxor32S32,
                                    immediate
                                ),
                                (false, 3) => emit!(
                                    emit_Xbxor64S32,
                                    Xbxor64S32,
                                    immediate
                                ),
                                (true, 4) => emit!(
                                    emit_Xadd32U8,
                                    Xadd32U8,
                                    immediate as u8
                                ),
                                (false, 4) => emit!(
                                    emit_Xadd64U8,
                                    Xadd64U8,
                                    immediate as u8
                                ),
                                (true, 5) => emit!(
                                    emit_Xsub32U8,
                                    Xsub32U8,
                                    immediate as u8
                                ),
                                (false, 5) => emit!(
                                    emit_Xsub64U8,
                                    Xsub64U8,
                                    immediate as u8
                                ),
                                (true, 6) => shift!(emit_Xshr32UU6, Xshr32UU6),
                                (false, 6) => shift!(emit_Xshr64UU6, Xshr64UU6),
                                (true, 7) => shift!(emit_Xshl32U6, Xshl32U6),
                                (false, 7) => shift!(emit_Xshl64U6, Xshl64U6),
                                (true, 8) => emit!(
                                    emit_Xband32S8,
                                    Xband32S8,
                                    immediate as i8
                                ),
                                (false, 8) => emit!(
                                    emit_Xband64S8,
                                    Xband64S8,
                                    immediate as i8
                                ),
                                (true, _) => emit!(
                                    emit_Xbxor32S8,
                                    Xbxor32S8,
                                    immediate as i8
                                ),
                                (false, _) => emit!(
                                    emit_Xbxor64S8,
                                    Xbxor64S8,
                                    immediate as i8
                                ),
                            }
                            emission.emit_Xmov(&carried::Xmov {
                                into: guest(Guest::R29),
                                from: guest(destination),
                            })?;
                            emission.emit_Ret(&carried::Ret {})
                        })
                        .expect("resident immediate and shift aliases");
                        for value in VALUES {
                            let full = match operation {
                                0 | 4 => {
                                    value.wrapping_add(u64::from(immediate))
                                }
                                1 | 5 => {
                                    value.wrapping_sub(u64::from(immediate))
                                }
                                2 => value & (immediate as i32 as i64 as u64),
                                3 => value ^ (immediate as i32 as i64 as u64),
                                8 => value & (immediate as i8 as i64 as u64),
                                9 => value ^ (immediate as i8 as i64 as u64),
                                6 if narrow => u64::from(
                                    (value as u32).wrapping_shr(immediate),
                                ),
                                6 => value.wrapping_shr(immediate),
                                _ if narrow => u64::from(
                                    (value as u32).wrapping_shl(immediate),
                                ),
                                _ => value.wrapping_shl(immediate),
                            };
                            let result =
                                if narrow { full as u32 as u64 } else { full };
                            let mut file = vec![
                                0xfeed_9876_dead_beef;
                                crate::file::register_file_bytes(
                                ) / 8
                            ];
                            file[0] = value;
                            let mut expected = file.clone();
                            expected[usize::from(destination.number())] =
                                result;
                            expected[29] = result;
                            assert_eq!(ran(&bytes, &mut file, &mut [0; 64]), 0);
                            assert_eq!(
                                file, expected,
                                "narrow={narrow}, op={operation}, imm={immediate:x}, mode={mode}, into={destination:?}, value={value:x}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn integer_in_place_constants_clear_narrow_high_bits() {
    for narrow in [false, true] {
        for addition in [false, true] {
            for mode in [1, 2] {
                for destination in [Guest::R0, Guest::R30] {
                    for immediate in [0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX]
                    {
                        let bytes = spelled(|emission| {
                            offer(
                                emission,
                                mode,
                                Guest::R0,
                                Guest::R1,
                                destination,
                            )?;
                            macro_rules! emit {
                                ($method:ident, $kind:ident) => {
                                    emission.$method(&carried::$kind {
                                        lhs: guest(destination),
                                        rhs: immediate,
                                    })?
                                };
                            }
                            match (narrow, addition) {
                                (true, false) => {
                                    emit!(emit_Xand32U32, Xand32U32)
                                }
                                (false, false) => {
                                    emit!(emit_Xand64U32, Xand64U32)
                                }
                                (true, true) => {
                                    emit!(emit_Xacc32U32, Xacc32U32)
                                }
                                (false, true) => {
                                    emit!(emit_Xacc64U32, Xacc64U32)
                                }
                            }
                            emission.emit_Xmov(&carried::Xmov {
                                into: guest(Guest::R29),
                                from: guest(destination),
                            })?;
                            emission.emit_Ret(&carried::Ret {})
                        })
                        .expect("in-place resident constants");
                        for value in VALUES {
                            let full = if addition {
                                value.wrapping_add(u64::from(immediate))
                            } else {
                                value & u64::from(immediate)
                            };
                            let result =
                                if narrow { full as u32 as u64 } else { full };
                            let mut file = vec![
                                0xfeed_9876_dead_beef;
                                crate::file::register_file_bytes(
                                ) / 8
                            ];
                            file[usize::from(destination.number())] = value;
                            let mut expected = file.clone();
                            expected[usize::from(destination.number())] =
                                result;
                            expected[29] = result;
                            assert_eq!(ran(&bytes, &mut file, &mut [0; 64]), 0);
                            assert_eq!(
                                file, expected,
                                "narrow={narrow}, add={addition}, immediate={immediate:x}, mode={mode}, into={destination:?}, value={value:x}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn integer_direct_writes_reconcile_calls_and_stack_pointer_frame_reads() {
    let registers = [
        Guest::R4,
        Guest::R5,
        Guest::R6,
        Guest::R7,
        Guest::R8,
        Guest::R30,
    ];
    let seats = registers.map(|register| Seat {
        register,
        touches: 100,
        writes: 100,
        unwritten: false,
        crosses: true,
    });
    let callee = spelled(|emission| {
        emission.emit_Xadd64U32(&carried::Xadd64U32 {
            into: guest(Guest::R4),
            from: guest(Guest::R4),
            immediate: u32::MAX,
        })?;
        emission.emit_Xconst64(&carried::Xconst64 {
            into: guest(Guest::R5),
            immediate: -1,
        })?;
        emission.emit_Xadd64U8(&carried::Xadd64U8 {
            into: guest(Guest::R30),
            from: guest(Guest::R30),
            immediate: 8,
        })?;
        // R10 is the caller-saved native register used by the first seat.
        // A call must reload its canonical guest value after any ABI-valid
        // callee clobber, independently of the callee's chosen residences.
        for byte in [0x49, 0xba, 0x55, 0xaa, 0x55, 0xaa, 0x55, 0xaa, 0x55, 0xaa]
        {
            emission
                .assembler
                .byte(super::super::Byte { value: byte })?;
        }
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a callee updating canonical integer cells");
    let mut memory = VirtualMemory::anonymous(PAGE).expect("callee memory");
    for (cell, byte) in memory.as_mut_slice().iter_mut().zip(callee) {
        *cell = MaybeUninit::new(byte);
    }
    let executable = memory.into_executable().expect("executable callee");
    let caller = spelled(|emission| {
        emission.private_storage(false);
        emission.resident(Residence { seats: &seats })?;
        emission.emit_label(Labeled { step: 0 })?;
        emission.emit_XBxor32(&carried::XBxor32 {
            into: guest(Guest::R4),
            lhs: guest(Guest::R4),
            rhs: guest(Guest::R5),
        })?;
        emission.emit_Xadd32(&carried::Xadd32 {
            into: guest(Guest::R5),
            lhs: guest(Guest::R5),
            rhs: guest(Guest::R6),
        })?;
        emission.emit_Xand32U32(&carried::Xand32U32 {
            lhs: guest(Guest::R6),
            rhs: 0xffff,
        })?;
        emission.emit_Xshr32UU6(&carried::Xshr32UU6 {
            into: guest(Guest::R7),
            from: guest(Guest::R7),
            by: 32,
        })?;
        emission.emit_Xshl64U6(&carried::Xshl64U6 {
            into: guest(Guest::R8),
            from: guest(Guest::R8),
            by: 64,
        })?;
        emission.emit_Xadd32U8(&carried::Xadd32U8 {
            into: guest(Guest::R30),
            from: guest(Guest::R30),
            immediate: 16,
        })?;
        emission.emit_CallIndirect(&carried::CallIndirect {
            target: guest(Guest::R3),
        })?;
        emission.emit_Xadd64(&carried::Xadd64 {
            into: guest(Guest::R4),
            lhs: guest(Guest::R4),
            rhs: guest(Guest::R5),
        })?;
        emission.emit_Xadd64U8(&carried::Xadd64U8 {
            into: guest(Guest::R30),
            from: guest(Guest::R30),
            immediate: 16,
        })?;
        emission.emit_PushFrame(&carried::PushFrame {})?;
        emission.emit_XmovFp(&carried::XmovFp {
            into: guest(Guest::R28),
        })?;
        emission.emit_XLoad64LeO32(&carried::XLoad64LeO32 {
            value: guest(Guest::R27),
            base: guest(Guest::R28),
            displacement: 0,
        })?;
        emission.emit_PopFrame(&carried::PopFrame {})?;
        emission.emit_Xsub32U8(&carried::Xsub32U8 {
            into: guest(Guest::R2),
            from: guest(Guest::R2),
            immediate: 1,
        })?;
        emission.emit_BrIf(&carried::BrIf {
            condition: guest(Guest::R2),
            target: 0,
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("direct resident arithmetic around calls and frame reads");
    let mut file =
        vec![0x89ab_cdef_ffff_ffff; crate::file::register_file_bytes() / 8];
    file[2] = 4;
    file[30] = 0xfedc_ba98_0000_0040;
    file[NativeMachineOptions::default().indirect_dispatch_slot as usize] =
        executable.as_ptr() as usize as u64;
    let mut expected = file.clone();
    let mut linear = [0_u8; 512];
    for (index, byte) in linear.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(73);
    }
    let original = linear;
    for _ in 0..4 {
        expected[4] = u64::from((expected[4] ^ expected[5]) as u32);
        expected[5] = u64::from(expected[5].wrapping_add(expected[6]) as u32);
        expected[6] &= 0xffff;
        expected[7] = u64::from(expected[7] as u32);
        expected[30] = u64::from(expected[30].wrapping_add(16) as u32);
        expected[4] = expected[4].wrapping_add(u64::from(u32::MAX));
        expected[5] = u64::MAX;
        expected[30] += 8;
        expected[4] = expected[4].wrapping_add(expected[5]);
        expected[30] += 16;
        expected[28] = expected[30];
        let address = expected[30] as usize;
        expected[27] = u64::from_le_bytes(
            linear[address..address + 8].try_into().unwrap(),
        );
        expected[2] -= 1;
    }
    assert_eq!(ran(&caller, &mut file, &mut linear), 0);
    assert_eq!(file, expected);
    assert_eq!(linear, original);
}

#[path = "narrow_tests.rs"]
mod narrow_tests;

#[path = "or_tests.rs"]
mod or_tests;
