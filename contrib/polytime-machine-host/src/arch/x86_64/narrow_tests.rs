//! Byte and word loads preserve extension, address width and call boundaries.

use super::*;

fn narrow_load(
    emission: &mut NativeEmitter<'_>,
    narrow_address: bool,
    byte_value: bool,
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
    match (narrow_address, byte_value) {
        (false, false) => emit!(emit_XLoad16LeU32O64, XLoad16LeU32O64),
        (false, true) => emit!(emit_XLoad8U32O64, XLoad8U32O64),
        (true, false) => emit!(emit_XLoad16LeU32O32, XLoad16LeU32O32),
        (true, true) => emit!(emit_XLoad8U32O32, XLoad8U32O32),
    }
}

#[test]
fn resident_narrow_loads_preserve_address_width_aliases_and_signed_offsets() {
    for narrow_address in [false, true] {
        for byte_value in [false, true] {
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
                                    narrow_load(
                                        emission,
                                        narrow_address,
                                        byte_value,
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
                                let result = if byte_value {
                                    u64::from(linear[address])
                                } else {
                                    u64::from(u16::from_le_bytes(
                                        linear[address..address + 2]
                                            .try_into()
                                            .unwrap(),
                                    ))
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
                                    "address32={narrow_address}, byte={byte_value}, mode={mode}, known={known_base}, base={base:?}, into={destination:?}, displacement={displacement}"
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
fn wide_narrow_loads_add_signed_displacements_without_truncating_the_base() {
    for byte_value in [false, true] {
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
                        narrow_load(
                            emission,
                            false,
                            byte_value,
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
                        if byte_value { 0x10 } else { 0x3210 };
                    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
                    assert_eq!(
                        file, expected,
                        "byte={byte_value}, mode={mode}, into={destination:?}, displacement={displacement}"
                    );
                    assert_eq!(linear, original);
                }
            }
        }
    }
}

#[test]
fn narrow_loads_forget_pre_call_narrow_proofs_and_reconcile_mutated_cells() {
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
        for byte_value in [false, true] {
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
                    narrow_load(
                        emission,
                        narrow_address,
                        byte_value,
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
                let result = if byte_value { 0x98 } else { 0xba98 };
                expected[usize::from(destination.number())] = result;
                expected[29] = result;
                assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
                assert_eq!(
                    file, expected,
                    "address32={narrow_address}, byte={byte_value}, into={destination:?}"
                );
                assert_eq!(linear, original);
            }
        }
    }
}
