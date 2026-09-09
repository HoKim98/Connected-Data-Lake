//! Linked data literals can shorten an adjacent address, preserving all cells.

use super::*;
use ::polyasm_format::width::Width;
use ::polytime_core::{
    machine::{FloatingIndexedLoad, Residence, Seat},
    portable::link::{DataOrdinal, DataPlacement, LinkedAddress},
};

const PLACEMENTS: [DataPlacement; 3] = [
    DataPlacement {
        record: DataOrdinal { ordinal: 7 },
        start: LinkedAddress { address: 64 },
        end: LinkedAddress { address: 128 },
        writable: false,
    },
    DataPlacement {
        record: DataOrdinal { ordinal: 8 },
        start: LinkedAddress {
            address: 0x8000_0000,
        },
        end: LinkedAddress {
            address: 0x8000_0040,
        },
        writable: false,
    },
    DataPlacement {
        record: DataOrdinal { ordinal: 9 },
        start: LinkedAddress {
            address: 0xffff_ffc0,
        },
        end: LinkedAddress { address: u32::MAX },
        writable: true,
    },
];

fn offer(
    emission: &mut NativeEmitter<'_>,
    base_resident: bool,
    float: bool,
    into: Guest,
) -> Result<()> {
    emission.private_storage(false);
    let mut registers = vec![into];
    if base_resident && !registers.contains(&Guest::R0) {
        registers.push(Guest::R0);
    }
    let offered: Vec<_> = registers
        .into_iter()
        .map(|register| Seat {
            register,
            touches: 100,
            writes: 100,
            unwritten: false,
            crosses: true,
        })
        .collect();
    emission.resident(Residence { seats: &offered })?;
    if float {
        offer_float_seats(emission)?;
    }
    emission.bind_data(crate::NativeDataBindings {
        placements: &PLACEMENTS,
    });
    Ok(())
}

fn address(
    emission: &mut NativeEmitter<'_>,
    record: u32,
    offset: u32,
) -> Result<()> {
    emission.emit_DataAddress(&carried::DataAddress {
        into: guest(Guest::R0),
        target_index: record,
        target_offset: offset,
    })
}

fn read(
    emission: &mut NativeEmitter<'_>,
    float: bool,
    into: Guest,
    index: Guest,
    narrow_address: bool,
    narrow_value: bool,
    scale: u8,
    displacement: i32,
) -> Result<()> {
    if float {
        assert!(emission.floating_indexed_load(FloatingIndexedLoad {
            into,
            base: Guest::R0,
            index,
            address_width: if narrow_address {
                Width::Low
            } else {
                Width::Whole
            },
            value_width: if narrow_value {
                Width::Low
            } else {
                Width::Whole
            },
            scale,
            displacement,
        })?);
        return Ok(());
    }
    macro_rules! emit {
        ($method:ident, $kind:ident) => {
            emission.$method(&carried::$kind {
                value: guest(into),
                base: guest(Guest::R0),
                index: guest(index),
                scale,
                displacement,
            })
        };
    }
    match (narrow_address, narrow_value) {
        (true, true) => emit!(emit_XLoad32LeX32, XLoad32LeX32),
        (true, false) => emit!(emit_XLoad64LeX32, XLoad64LeX32),
        (false, true) => emit!(emit_XLoad32LeX64, XLoad32LeX64),
        (false, false) => emit!(emit_XLoad64LeX64, XLoad64LeX64),
    }
}

fn file() -> Vec<u64> {
    (0..crate::file::register_file_bytes() / 8)
        .map(|i| 0xfedc_ba98_7654_3210_u64.wrapping_add(i as u64 * 0x0101_0101))
        .collect()
}

// The native linear-memory ABI is a base plus the full computed address.
// Rebase a small lent window to exercise huge guest offsets without a huge
// host mapping. The sole load must reach window[32], with both canaries intact.
fn run_at(
    code: &[u8],
    file: &mut [u64],
    memory: &mut [u8],
    guest_address: u64,
) -> u32 {
    let mut mapped = VirtualMemory::anonymous(PAGE).unwrap();
    for (cell, byte) in
        mapped.as_mut_slice().iter_mut().zip(code.iter().copied())
    {
        *cell = MaybeUninit::new(byte);
    }
    let executable = mapped.into_executable().unwrap();
    let entry: extern "C" fn(*mut u64, *mut u8) -> u32 =
        unsafe { transmute(executable.as_ptr()) };
    let base = memory
        .as_mut_ptr()
        .wrapping_add(32)
        .wrapping_sub(guest_address as usize);
    entry(file.as_mut_ptr(), base)
}

#[test]
fn adjacent_data_literal_keeps_linked_bits_widths_scales_and_aliases() {
    let float_base = crate::file::Region::Floating.slot() as usize;
    for float in [false, true] {
        for narrow_address in [false, true] {
            for narrow_value in [false, true] {
                for base_resident in [false, true] {
                    for into in [Guest::R0, Guest::R1, Guest::R4, Guest::R30] {
                        for index in [Guest::R0, Guest::R1] {
                            for scale in 0..4 {
                                for (record, offset, displacement) in
                                    [(7, 32, -9), (7, 0, 17), (8, 0, -1)]
                                {
                                    let linked = u64::from(
                                        PLACEMENTS[(record - 7) as usize]
                                            .start
                                            .address,
                                    ) + u64::from(offset);
                                    let build = |barrier| {
                                        spelled(|emission| {
                                            offer(
                                                emission,
                                                base_resident,
                                                float,
                                                into,
                                            )?;
                                            emission.forwarded(None);
                                            address(emission, record, offset)?;
                                            if barrier {
                                                emission.emit_label(
                                                    Labeled { step: 1 },
                                                )?;
                                            }
                                            emission.forwarded(None);
                                            read(
                                                emission,
                                                float,
                                                into,
                                                index,
                                                narrow_address,
                                                narrow_value,
                                                scale,
                                                displacement,
                                            )?;
                                            emission.emit_Ret(&carried::Ret {})
                                        })
                                        .unwrap()
                                    };
                                    let adjacent = build(false);
                                    let separated = build(true);
                                    assert!(
                                        adjacent.len() < separated.len(),
                                        "literal base preparation must disappear: float={float}, address32={narrow_address}, value32={narrow_value}, base_resident={base_resident}, into={into:?}, index={index:?}, scale={scale}, linked={linked:x}, disp={displacement}"
                                    );
                                    for bits in [
                                        0x7ff0_0000_0000_0042_u64,
                                        0xfedc_ba98_7f80_0042,
                                    ] {
                                        let mut initial = file();
                                        initial[1] = if narrow_address {
                                            0xaabb_ccdd_0000_0003
                                        } else {
                                            3
                                        };
                                        let mut expected = initial.clone();
                                        expected[0] = linked;
                                        let original_index =
                                            if index == Guest::R0 {
                                                linked
                                            } else {
                                                initial[1]
                                            };
                                        let indexed = if narrow_address {
                                            original_index as u32 as u64
                                        } else {
                                            original_index
                                        };
                                        let effective = linked
                                            .wrapping_add(indexed << scale)
                                            .wrapping_add_signed(i64::from(
                                                displacement,
                                            ));
                                        let result = if narrow_value {
                                            bits as u32 as u64
                                        } else {
                                            bits
                                        };
                                        expected[if float {
                                            float_base
                                        } else {
                                            0
                                        } + usize::from(
                                            into.number(),
                                        )] = result;
                                        let mut memory = [0xa5; 80];
                                        memory[32..40].copy_from_slice(
                                            &bits.to_le_bytes(),
                                        );
                                        let before = memory;
                                        for code in [&adjacent, &separated] {
                                            let mut actual = initial.clone();
                                            assert_eq!(
                                                run_at(
                                                    code,
                                                    &mut actual,
                                                    &mut memory,
                                                    effective
                                                ),
                                                0
                                            );
                                            assert_eq!(
                                                actual, expected,
                                                "float={float}, address32={narrow_address}, value32={narrow_value}, into={into:?}, index={index:?}, linked={linked:x}"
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
    }
}

#[test]
fn invalid_literal_displacements_and_intervening_steps_keep_original_addressing()
 {
    let float_base = crate::file::Region::Floating.slot() as usize;
    for float in [false, true] {
        for narrow_address in [false, true] {
            for (record, offset, displacement, intervening) in [
                (7, 0, -65, false),
                (9, 63, 0, false),
                (8, 0, i32::MAX, false),
                (7, 32, 5, true),
            ] {
                let linked =
                    u64::from(PLACEMENTS[(record - 7) as usize].start.address)
                        + u64::from(offset);
                let build = |barrier| {
                    spelled(|emission| {
                        offer(emission, true, float, Guest::R4)?;
                        emission.forwarded(None);
                        address(emission, record, offset)?;
                        if intervening {
                            emission.forwarded(None);
                        }
                        if barrier {
                            emission.emit_label(Labeled { step: 1 })?;
                        }
                        emission.forwarded(None);
                        read(
                            emission,
                            float,
                            Guest::R4,
                            Guest::R1,
                            narrow_address,
                            false,
                            3,
                            displacement,
                        )?;
                        emission.emit_Ret(&carried::Ret {})
                    })
                    .unwrap()
                };
                let code = build(false);
                let separated = build(true);
                assert_eq!(
                    code.len(),
                    separated.len(),
                    "record={record}, disp={displacement}, intervening={intervening}, float={float}"
                );
                let mut initial = file();
                initial[1] = if narrow_address {
                    0xaabb_ccdd_0000_0003
                } else {
                    3
                };
                let bits = 0xfff0_0000_0000_0042_u64;
                let mut expected = initial.clone();
                expected[0] = linked;
                expected[if float { float_base + 4 } else { 4 }] = bits;
                let effective = linked
                    .wrapping_add(24)
                    .wrapping_add_signed(i64::from(displacement));
                let mut memory = [0xa5; 80];
                memory[32..40].copy_from_slice(&bits.to_le_bytes());
                let before = memory;
                for code in [&code, &separated] {
                    let mut actual = initial.clone();
                    assert_eq!(
                        run_at(code, &mut actual, &mut memory, effective),
                        0
                    );
                    assert_eq!(actual, expected);
                    assert_eq!(memory, before);
                }
            }
        }
    }
}

#[test]
fn literal_cache_rejects_changed_bases_calls_and_branch_entry() {
    let float_base = crate::file::Region::Floating.slot() as usize;
    let callee = spelled(|emission| {
        emission.emit_Xconst64(&carried::Xconst64 {
            into: guest(Guest::R0),
            immediate: 192,
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .unwrap();
    let mut mapped = VirtualMemory::anonymous(PAGE).unwrap();
    for (cell, byte) in mapped.as_mut_slice().iter_mut().zip(callee) {
        *cell = MaybeUninit::new(byte);
    }
    let executable = mapped.into_executable().unwrap();
    for float in [false, true] {
        for narrow_address in [false, true] {
            // 0: explicit base write; 1: callee writes base; 2: branch skips
            // the DataAddress row, so the incoming base must remain observable.
            for interruption in 0..3 {
                let code = spelled(|emission| {
                    offer(emission, true, float, Guest::R4)?;
                    if interruption == 1 {
                        emission.emit_PushFrame(&carried::PushFrame {})?;
                    }
                    if interruption == 2 {
                        emission.emit_BrIf(&carried::BrIf {
                            condition: guest(Guest::R7),
                            target: 1,
                        })?;
                    }
                    emission.forwarded(None);
                    address(emission, 7, 32)?;
                    match interruption {
                        0 => emission.emit_Xconst64(&carried::Xconst64 {
                            into: guest(Guest::R0),
                            immediate: 192,
                        })?,
                        1 => emission.emit_CallIndirect(
                            &carried::CallIndirect {
                                target: guest(Guest::R7),
                            },
                        )?,
                        _ => emission.emit_label(Labeled { step: 1 })?,
                    }
                    emission.forwarded(None);
                    read(
                        emission,
                        float,
                        Guest::R4,
                        Guest::R1,
                        narrow_address,
                        false,
                        2,
                        -3,
                    )?;
                    if interruption == 1 {
                        emission.emit_PopFrame(&carried::PopFrame {})?;
                    }
                    emission.emit_Ret(&carried::Ret {})
                })
                .unwrap();
                for taken in [false, true] {
                    let mut actual = file();
                    actual[0] = 144;
                    actual[1] = if narrow_address {
                        0xaabb_ccdd_0000_0003
                    } else {
                        3
                    };
                    actual[7] = u64::from(taken);
                    actual[NativeMachineOptions::default()
                        .indirect_dispatch_slot
                        as usize] = executable.as_ptr() as usize as u64;
                    let mut expected = actual.clone();
                    expected[0] = if interruption == 2 {
                        if taken { 144 } else { 96 }
                    } else {
                        192
                    };
                    let bits = 0x7ff0_0000_0000_0042_u64;
                    expected[if float { float_base + 4 } else { 4 }] = bits;
                    let mut memory = [0xa5; 80];
                    memory[32..40].copy_from_slice(&bits.to_le_bytes());
                    let before = memory;
                    assert_eq!(
                        run_at(
                            &code,
                            &mut actual,
                            &mut memory,
                            expected[0] + 9
                        ),
                        0
                    );
                    assert_eq!(
                        actual, expected,
                        "float={float}, address32={narrow_address}, interruption={interruption}, taken={taken}"
                    );
                    assert_eq!(memory, before);
                }
            }
        }
    }
}
