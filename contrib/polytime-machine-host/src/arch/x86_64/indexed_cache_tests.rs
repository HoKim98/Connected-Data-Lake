//! Adjacent indexed reads keep address widths, exact payloads and boundaries.

use super::*;
use ::polyasm_format::width::Width;
use ::polytime_core::machine::{FloatingIndexedLoad, Residence, Seat};

fn seats(
    emission: &mut NativeEmitter<'_>,
    integer: bool,
    floats: bool,
) -> Result<()> {
    if integer {
        emission.private_storage(false);
        let offered = [
            Guest::R0,
            Guest::R1,
            Guest::R2,
            Guest::R3,
            Guest::R4,
            Guest::R5,
            Guest::R6,
            Guest::R7,
        ]
        .map(|register| Seat {
            register,
            touches: 100,
            writes: 100,
            unwritten: false,
            crosses: true,
        });
        emission.resident(Residence { seats: &offered })?;
    }
    if floats {
        offer_float_seats(emission)?;
    }
    Ok(())
}

fn load(
    emission: &mut NativeEmitter<'_>,
    into: Guest,
    base: Guest,
    index: Guest,
    address_width: Width,
    value_width: Width,
    scale: u8,
    displacement: i32,
) -> Result<()> {
    assert!(emission.floating_indexed_load(FloatingIndexedLoad {
        into,
        base,
        index,
        address_width,
        value_width,
        scale,
        displacement
    })?);
    Ok(())
}

fn initial() -> Vec<u64> {
    (0..crate::file::register_file_bytes() / 8)
        .map(|i| 0xfedc_ba98_7654_3210_u64.wrapping_add(i as u64 * 0x0101_0101))
        .collect()
}

fn narrow(value: u64, width: Width) -> u64 {
    if width == Width::Low {
        value as u32 as u64
    } else {
        value
    }
}

#[test]
fn adjacent_index_cache_preserves_exact_bits_and_full_files() {
    let float_base = crate::file::Region::Floating.slot() as usize;
    let patterns = [
        0,
        0x8000_0000_0000_0000,
        0x7ff0_0000_0000_0042,
        0x7ff8_1234_5678_9abc,
        0xfedc_ba98_7f80_0042,
        u64::MAX,
    ];
    for address in [Width::Low, Width::Whole] {
        for value in [Width::Low, Width::Whole] {
            for integers in [false, true] {
                for floats in [false, true] {
                    for alias in [false, true] {
                        for scale in 0..4 {
                            let second =
                                if alias { Guest::R0 } else { Guest::R30 };
                            let build = |barrier| {
                                spelled(|emission| {
                                    seats(emission, integers, floats)?;
                                    load(
                                        emission,
                                        Guest::R0,
                                        Guest::R0,
                                        Guest::R1,
                                        address,
                                        value,
                                        scale,
                                        -3,
                                    )?;
                                    if barrier {
                                        emission
                                            .emit_label(Labeled { step: 1 })?;
                                    }
                                    load(
                                        emission,
                                        second,
                                        Guest::R2,
                                        Guest::R1,
                                        address,
                                        value,
                                        scale,
                                        5,
                                    )?;
                                    emission.emit_Ret(&carried::Ret {})
                                })
                                .unwrap()
                            };
                            let cached = build(false);
                            let separated = build(true);
                            if !integers || address == Width::Low {
                                assert!(
                                    cached.len() < separated.len(),
                                    "adjacent RAX copy must disappear: address={address:?}, value={value:?}, integers={integers}, floats={floats}, alias={alias}, scale={scale}"
                                );
                            } else {
                                assert_eq!(
                                    cached.len(),
                                    separated.len(),
                                    "a native full-width index needs no RAX cache"
                                );
                            }
                            for bits in patterns {
                                let mut file = initial();
                                let high = if address == Width::Low {
                                    0xa5a5_5a5a_0000_0000
                                } else {
                                    0
                                };
                                file[0] = high | 32;
                                file[1] = high | 3;
                                file[2] = high | 128;
                                let mut expected = file.clone();
                                expected[float_base] = narrow(bits, value);
                                expected[float_base
                                    + usize::from(second.number())] =
                                    narrow(!bits, value);
                                let mut memory = [0xa5; 256];
                                let first = 32 + (3 << scale) - 3;
                                let next = 128 + (3 << scale) + 5;
                                memory[first..first + 8]
                                    .copy_from_slice(&bits.to_le_bytes());
                                memory[next..next + 8]
                                    .copy_from_slice(&(!bits).to_le_bytes());
                                let before = memory;
                                for code in [&cached, &separated] {
                                    let mut actual = file.clone();
                                    assert_eq!(
                                        ran(code, &mut actual, &mut memory),
                                        0
                                    );
                                    assert_eq!(
                                        actual, expected,
                                        "address={address:?}, value={value:?}, integers={integers}, floats={floats}, alias={alias}, scale={scale}, bits={bits:x}"
                                    );
                                    assert_eq!(memory, before);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Copy, Clone, Debug)]
enum Interruption {
    Width,
    Index,
    Arithmetic,
    Bitcast,
    Call,
}

#[test]
fn index_cache_rejects_changed_width_index_and_clobbering_rows() {
    let float_base = crate::file::Region::Floating.slot() as usize;
    // The real call changes the index and destroys RAX after publishing it.
    let callee = spelled(|emission| {
        emission.emit_Xconst64(&carried::Xconst64 {
            into: guest(Guest::R1),
            immediate: 5,
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .unwrap();
    let mut mapped = VirtualMemory::anonymous(PAGE).unwrap();
    for (cell, byte) in mapped.as_mut_slice().iter_mut().zip(callee) {
        *cell = MaybeUninit::new(byte);
    }
    let executable = mapped.into_executable().unwrap();
    for integers in [false, true] {
        for floats in [false, true] {
            for value in [Width::Low, Width::Whole] {
                for interruption in [
                    Interruption::Width,
                    Interruption::Index,
                    Interruption::Arithmetic,
                    Interruption::Bitcast,
                    Interruption::Call,
                ] {
                    let build = |barrier| {
                        spelled(|emission| {
                            seats(emission, integers, floats)?;
                            if matches!(interruption, Interruption::Call) {
                                emission
                                    .emit_PushFrame(&carried::PushFrame {})?;
                            }
                            load(
                                emission,
                                Guest::R0,
                                Guest::R0,
                                Guest::R1,
                                Width::Low,
                                value,
                                2,
                                -3,
                            )?;
                            match interruption {
                                Interruption::Arithmetic => emission
                                    .emit_Xadd64U8(&carried::Xadd64U8 {
                                        into: guest(Guest::R1),
                                        from: guest(Guest::R1),
                                        immediate: 2,
                                    })?,
                                Interruption::Bitcast => emission
                                    .emit_BitcastIntFromFloat64(
                                        &carried::BitcastIntFromFloat64 {
                                            into: guest(Guest::R1),
                                            from: floating(Guest::R0),
                                        },
                                    )?,
                                Interruption::Call => emission
                                    .emit_CallIndirect(
                                        &carried::CallIndirect {
                                            target: guest(Guest::R7),
                                        },
                                    )?,
                                _ => (),
                            }
                            if barrier {
                                emission.emit_label(Labeled { step: 1 })?;
                            }
                            let width = if matches!(
                                interruption,
                                Interruption::Width
                            ) {
                                Width::Whole
                            } else {
                                Width::Low
                            };
                            let index = if matches!(
                                interruption,
                                Interruption::Index
                            ) {
                                Guest::R3
                            } else {
                                Guest::R1
                            };
                            load(
                                emission,
                                Guest::R1,
                                Guest::R2,
                                index,
                                width,
                                value,
                                3,
                                5,
                            )?;
                            if matches!(interruption, Interruption::Call) {
                                emission
                                    .emit_PopFrame(&carried::PopFrame {})?;
                            }
                            emission.emit_Ret(&carried::Ret {})
                        })
                        .unwrap()
                    };
                    let code = build(false);
                    let separated = build(true);
                    assert_eq!(
                        code.len(),
                        separated.len(),
                        "cache must be unavailable after {interruption:?}, integers={integers}, floats={floats}, value={value:?}"
                    );
                    let mut file = initial();
                    file[0] = 32;
                    file[1] = 3;
                    file[2] = 128;
                    file[3] = 5;
                    file[NativeMachineOptions::default().indirect_dispatch_slot
                        as usize] = executable.as_ptr() as usize as u64;
                    let mut expected = file.clone();
                    expected[float_base] = 5;
                    if matches!(
                        interruption,
                        Interruption::Arithmetic
                            | Interruption::Bitcast
                            | Interruption::Call
                    ) {
                        expected[1] = 5;
                    }
                    let next_index =
                        if matches!(interruption, Interruption::Width) {
                            3
                        } else {
                            5
                        };
                    let bits = 0x7ff0_1234_7f80_0042_u64;
                    expected[float_base + 1] = narrow(bits, value);
                    let mut memory = [0xa5; 256];
                    memory[41..49].copy_from_slice(&5_u64.to_le_bytes());
                    let next = 128 + next_index * 8 + 5;
                    memory[next..next + 8].copy_from_slice(&bits.to_le_bytes());
                    let before = memory;
                    for emitted in [&code, &separated] {
                        let mut actual = file.clone();
                        assert_eq!(ran(emitted, &mut actual, &mut memory), 0);
                        assert_eq!(
                            actual, expected,
                            "{interruption:?}, integers={integers}, floats={floats}, value={value:?}"
                        );
                        assert_eq!(memory, before);
                    }
                }
            }
        }
    }
}

#[test]
fn branch_entry_to_second_indexed_read_never_inherits_a_cached_index() {
    let float_base = crate::file::Region::Floating.slot() as usize;
    for floats in [false, true] {
        let code = spelled(|emission| {
            seats(emission, true, floats)?;
            emission.emit_BrIf(&carried::BrIf {
                condition: guest(Guest::R7),
                target: 1,
            })?;
            load(
                emission,
                Guest::R0,
                Guest::R0,
                Guest::R1,
                Width::Low,
                Width::Whole,
                2,
                0,
            )?;
            emission.emit_label(Labeled { step: 1 })?;
            load(
                emission,
                Guest::R1,
                Guest::R2,
                Guest::R1,
                Width::Low,
                Width::Whole,
                3,
                -3,
            )?;
            emission.emit_Ret(&carried::Ret {})
        })
        .unwrap();
        for taken in [false, true] {
            let mut file = initial();
            file[0] = 32;
            file[1] = 0xfedc_ba98_0000_0003;
            file[2] = 128;
            file[7] = u64::from(taken);
            let mut expected = file.clone();
            let first = 0x7ff0_0000_0000_0042_u64;
            let second = 0xfff0_0000_0000_0093_u64;
            if !taken {
                expected[float_base] = first;
            }
            expected[float_base + 1] = second;
            let mut memory = [0xa5; 256];
            memory[44..52].copy_from_slice(&first.to_le_bytes());
            memory[149..157].copy_from_slice(&second.to_le_bytes());
            let before = memory;
            assert_eq!(ran(&code, &mut file, &mut memory), 0);
            assert_eq!(file, expected, "floats={floats}, taken={taken}");
            assert_eq!(memory, before);
        }
    }
}

#[test]
fn integer_indexed_consumer_preserves_aliases_and_retires_cached_index() {
    let float_base = crate::file::Region::Floating.slot() as usize;
    for address in [Width::Low, Width::Whole] {
        for value in [Width::Low, Width::Whole] {
            for into in [Guest::R0, Guest::R1, Guest::R4, Guest::R30] {
                let build = |barrier| {
                    spelled(|emission| {
                        emission.private_storage(false);
                        let offered = [into].map(|register| Seat {
                            register,
                            touches: 100,
                            writes: 100,
                            unwritten: false,
                            crosses: true,
                        });
                        emission.resident(Residence { seats: &offered })?;
                        offer_float_seats(emission)?;
                        load(
                            emission,
                            Guest::R0,
                            Guest::R0,
                            Guest::R1,
                            address,
                            Width::Whole,
                            2,
                            0,
                        )?;
                        if barrier {
                            emission.emit_label(Labeled { step: 1 })?;
                        }
                        macro_rules! read {
                            ($method:ident, $kind:ident) => {
                                emission.$method(&carried::$kind {
                                    value: guest(into),
                                    base: guest(Guest::R2),
                                    index: guest(Guest::R1),
                                    scale: 3,
                                    displacement: -3,
                                })?
                            };
                        }
                        match (address, value) {
                            (Width::Low, Width::Low) => {
                                read!(emit_XLoad32LeX32, XLoad32LeX32)
                            }
                            (Width::Low, Width::Whole) => {
                                read!(emit_XLoad64LeX32, XLoad64LeX32)
                            }
                            (Width::Whole, Width::Low) => {
                                read!(emit_XLoad32LeX64, XLoad32LeX64)
                            }
                            (Width::Whole, Width::Whole) => {
                                read!(emit_XLoad64LeX64, XLoad64LeX64)
                            }
                            _ => unreachable!(),
                        }
                        // In the index/destination alias case the following
                        // read must use the newly loaded index, never old RAX.
                        load(
                            emission,
                            Guest::R1,
                            Guest::R3,
                            Guest::R1,
                            Width::Low,
                            Width::Whole,
                            1,
                            1,
                        )?;
                        emission.emit_Ret(&carried::Ret {})
                    })
                    .unwrap()
                };
                let cached = build(false);
                let separated = build(true);
                if into != Guest::R1 || address == Width::Low {
                    assert!(
                        cached.len() < separated.len(),
                        "integer consumer should reuse adjacent RAX: address={address:?}, value={value:?}, into={into:?}"
                    );
                }
                let mut file = initial();
                let high = if address == Width::Low {
                    0xfedc_ba98_0000_0000
                } else {
                    0
                };
                file[0] = high | 32;
                file[1] = high | 3;
                file[2] = high | 128;
                file[3] = 256;
                let bits = if address == Width::Low {
                    0xaabb_ccdd_0000_0005_u64
                } else {
                    5
                };
                let first = 0x7ff0_0000_0000_0042_u64;
                let last = 0xfff0_0000_0000_0093_u64;
                let mut expected = file.clone();
                expected[usize::from(into.number())] = narrow(bits, value);
                expected[float_base] = first;
                expected[float_base + 1] = last;
                let mut memory = [0xa5; 512];
                memory[44..52].copy_from_slice(&first.to_le_bytes());
                memory[149..157].copy_from_slice(&bits.to_le_bytes());
                let next = 256 + (expected[1] as u32 as usize) * 2 + 1;
                memory[next..next + 8].copy_from_slice(&last.to_le_bytes());
                let before = memory;
                for code in [&cached, &separated] {
                    let mut actual = file.clone();
                    assert_eq!(ran(code, &mut actual, &mut memory), 0);
                    assert_eq!(
                        actual, expected,
                        "address={address:?}, value={value:?}, into={into:?}"
                    );
                    assert_eq!(memory, before);
                }
            }
        }
    }
}
