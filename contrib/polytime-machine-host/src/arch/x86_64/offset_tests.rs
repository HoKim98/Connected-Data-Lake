//! Offset loads retain address width, signed displacement and resident state.

use super::*;

fn offset_load(
    emission: &mut NativeEmitter<'_>,
    narrow_address: bool,
    narrow_value: bool,
    destination: Guest,
    base: Guest,
    displacement: i32,
) -> Result<()> {
    macro_rules! emit {
        ($method:ident, $kind:ident) => {
            emission.$method(&carried::$kind {
                value: guest(destination),
                base: guest(base),
                displacement,
            })
        };
    }
    match (narrow_address, narrow_value) {
        (false, false) => emit!(emit_XLoad64LeO64, XLoad64LeO64),
        (false, true) => emit!(emit_XLoad32LeO64, XLoad32LeO64),
        (true, false) => emit!(emit_XLoad64LeO32, XLoad64LeO32),
        (true, true) => emit!(emit_XLoad32LeO32, XLoad32LeO32),
    }
}

#[test]
fn resident_offset_loads_preserve_address_width_aliases_and_signed_offsets() {
    for narrow_address in [false, true] {
        for narrow_value in [false, true] {
            for mode in 0..3 {
                for known_base in [false, true] {
                    for base in [Guest::R0, Guest::R12, Guest::R30] {
                        for destination in [base, Guest::R1, Guest::R30] {
                            for displacement in [
                                i32::MIN,
                                -257,
                                -129,
                                -128,
                                -1,
                                0,
                                1,
                                127,
                                128,
                                257,
                            ] {
                                let bytes = spelled(|emission| {
                                    offer(
                                        emission,
                                        mode,
                                        base,
                                        Guest::R2,
                                        destination,
                                    )?;
                                    if known_base {
                                        emission.emit_Zext32(
                                            &carried::Zext32 {
                                                into: guest(base),
                                                from: guest(base),
                                            },
                                        )?;
                                    }
                                    offset_load(
                                        emission,
                                        narrow_address,
                                        narrow_value,
                                        destination,
                                        base,
                                        displacement,
                                    )?;
                                    emission.emit_Xadd64U8(
                                        &carried::Xadd64U8 {
                                            into: guest(Guest::R29),
                                            from: guest(destination),
                                            immediate: 17,
                                        },
                                    )?;
                                    emission.emit_Ret(&carried::Ret {})
                                })
                                .expect("resident offset load");
                                let mut file = vec![
                                    0xfeed_9876_dead_beef;
                                    crate::file::register_file_bytes()
                                        / 8
                                ];
                                let address = 1024;
                                let base_bits = (address as u64)
                                    .wrapping_sub(displacement as i64 as u64);
                                let high = if narrow_address {
                                    0xabcd_9876_0000_0000
                                } else {
                                    0
                                };
                                file[usize::from(base.number())] =
                                    base_bits | high;
                                let mut linear: Vec<u8> = (0..2048)
                                    .map(|i| (i * 73 + 191) as u8)
                                    .collect();
                                let original = linear.clone();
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
                                if known_base {
                                    expected[usize::from(base.number())] =
                                        u64::from(base_bits as u32);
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
                                    "address32={narrow_address}, value32={narrow_value}, mode={mode}, known={known_base}, base={base:?}, into={destination:?}, displacement={displacement}"
                                );
                                assert_eq!(linear, original);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn wide_offset_loads_add_signed_displacements_without_truncating_the_base() {
    for narrow_value in [false, true] {
        for mode in 0..3 {
            for destination in [Guest::R0, Guest::R1, Guest::R30] {
                for displacement in [129, 257, i32::MAX] {
                    let bytes = spelled(|emission| {
                        offer(
                            emission,
                            mode,
                            Guest::R0,
                            Guest::R2,
                            destination,
                        )?;
                        offset_load(
                            emission,
                            false,
                            narrow_value,
                            destination,
                            Guest::R0,
                            displacement,
                        )?;
                        emission.emit_Ret(&carried::Ret {})
                    })
                    .unwrap();
                    let mut file = vec![
                        0xfeed_9876_dead_beef;
                        crate::file::register_file_bytes() / 8
                    ];
                    file[0] = 64_u64.wrapping_sub(displacement as u64);
                    let mut linear = [0xa5; 128];
                    linear[64..72].copy_from_slice(
                        &0xfedc_ba98_7654_3210_u64.to_le_bytes(),
                    );
                    let original = linear;
                    let mut expected = file.clone();
                    expected[usize::from(destination.number())] =
                        if narrow_value {
                            0x7654_3210
                        } else {
                            0xfedc_ba98_7654_3210
                        };
                    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
                    assert_eq!(
                        file, expected,
                        "value32={narrow_value}, mode={mode}, into={destination:?}, displacement={displacement}"
                    );
                    assert_eq!(linear, original);
                }
            }
        }
    }
}

#[test]
fn offset_loads_forget_pre_call_narrow_proofs_and_reconcile_mutated_cells() {
    for narrow_address in [false, true] {
        let base_bits = if narrow_address {
            0xfedc_ba98_0000_0200
        } else {
            512
        };
        let callee = spelled(|emission| {
            emission.emit_Xconst64(&carried::Xconst64 {
                into: guest(Guest::R0),
                immediate: base_bits as i64,
            })?;
            // The caller's native first seat is call-clobbered as well as
            // its canonical guest cell, so neither old copy is usable.
            for value in
                [0x49, 0xba, 0x55, 0xaa, 0x55, 0xaa, 0x55, 0xaa, 0x55, 0xaa]
            {
                emission
                    .assembler
                    .byte(super::super::super::Byte { value })?;
            }
            emission.emit_Ret(&carried::Ret {})
        })
        .unwrap();
        let mut mapped = VirtualMemory::anonymous(PAGE).unwrap();
        for (cell, byte) in mapped.as_mut_slice().iter_mut().zip(callee) {
            *cell = MaybeUninit::new(byte);
        }
        let executable = mapped.into_executable().unwrap();
        for narrow_value in [false, true] {
            for destination in [Guest::R0, Guest::R1, Guest::R30] {
                let bytes = spelled(|emission| {
                    offer(emission, 2, Guest::R0, Guest::R2, destination)?;
                    emission.emit_Zext32(&carried::Zext32 {
                        into: guest(Guest::R0),
                        from: guest(Guest::R0),
                    })?;
                    emission.emit_CallIndirect(&carried::CallIndirect {
                        target: guest(Guest::R3),
                    })?;
                    offset_load(
                        emission,
                        narrow_address,
                        narrow_value,
                        destination,
                        Guest::R0,
                        -7,
                    )?;
                    emission.emit_Xmov(&carried::Xmov {
                        into: guest(Guest::R29),
                        from: guest(destination),
                    })?;
                    emission.emit_Ret(&carried::Ret {})
                })
                .unwrap();
                let mut file = vec![
                    0xfeed_9876_dead_beef;
                    crate::file::register_file_bytes() / 8
                ];
                file[0] = 64;
                file[NativeMachineOptions::default().indirect_dispatch_slot
                    as usize] = executable.as_ptr() as usize as u64;
                let mut linear = [0xa5; 1024];
                linear[505..513]
                    .copy_from_slice(&0x9876_5432_fedc_ba98_u64.to_le_bytes());
                let original = linear;
                let mut expected = file.clone();
                expected[0] = base_bits;
                let result = if narrow_value {
                    0xfedc_ba98
                } else {
                    0x9876_5432_fedc_ba98
                };
                expected[usize::from(destination.number())] = result;
                expected[29] = result;
                assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
                assert_eq!(
                    file, expected,
                    "address32={narrow_address}, value32={narrow_value}, into={destination:?}"
                );
                assert_eq!(linear, original);
            }
        }
    }
}

#[test]
fn offset_loads_into_the_stack_pointer_preserve_frame_addresses_and_high_bits()
{
    for narrow_value in [false, true] {
        let bytes = spelled(|emission| {
            offer(emission, 2, Guest::R0, Guest::R1, Guest::R30)?;
            emission.emit_Zext32(&carried::Zext32 {
                into: guest(Guest::R0),
                from: guest(Guest::R0),
            })?;
            offset_load(
                emission,
                true,
                narrow_value,
                Guest::R30,
                Guest::R0,
                0,
            )?;
            emission.emit_Xmov(&carried::Xmov {
                into: guest(Guest::R29),
                from: guest(Guest::R30),
            })?;
            emission.emit_PushFrame(&carried::PushFrame {})?;
            emission.emit_XmovFp(&carried::XmovFp {
                into: guest(Guest::R28),
            })?;
            offset_load(emission, true, false, Guest::R1, Guest::R28, 0)?;
            emission.emit_PopFrame(&carried::PopFrame {})?;
            emission.emit_Ret(&carried::Ret {})
        })
        .unwrap();
        let mut file =
            vec![0xfeed_9876_dead_beef; crate::file::register_file_bytes() / 8];
        file[0] = 0xabcd_0000_0000_0100;
        let mut linear = [0xa5; 512];
        linear[256..264]
            .copy_from_slice(&0xfedc_ba98_0000_0050_u64.to_le_bytes());
        linear[80..88]
            .copy_from_slice(&0x0123_4567_89ab_cdef_u64.to_le_bytes());
        let original = linear;
        let mut expected = file.clone();
        expected[0] = 256;
        expected[30] = if narrow_value {
            80
        } else {
            0xfedc_ba98_0000_0050
        };
        expected[29] = expected[30];
        expected[28] = expected[30];
        expected[1] = 0x0123_4567_89ab_cdef;
        assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
        assert_eq!(file, expected, "value32={narrow_value}");
        assert_eq!(linear, original);
    }
}
