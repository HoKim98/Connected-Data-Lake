//! Direct stores preserve both address/value aliases and surrounding memory.

use super::*;

fn offer_store(
    emission: &mut NativeEmitter<'_>,
    mode: u8,
    base: Guest,
    value: Guest,
) -> Result<()> {
    emission.private_storage(false);
    let offered: &[Guest] = match mode {
        0 => &[],
        1 => &[value],
        _ => &[
            Guest::R8,
            Guest::R9,
            Guest::R10,
            Guest::R11,
            Guest::R12,
            Guest::R13,
            base,
            value,
        ],
    };
    let mut seats = Vec::new();
    for &register in offered {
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

fn offset_store(
    emission: &mut NativeEmitter<'_>,
    narrow_address: bool,
    narrow_value: bool,
    value: Guest,
    base: Guest,
    displacement: i32,
) -> Result<()> {
    macro_rules! emit {
        ($method:ident, $kind:ident) => {
            emission.$method(&carried::$kind {
                value: guest(value),
                base: guest(base),
                displacement,
            })
        };
    }
    match (narrow_address, narrow_value) {
        (false, false) => emit!(emit_XStore64LeO64, XStore64LeO64),
        (false, true) => emit!(emit_XStore32LeO64, XStore32LeO64),
        (true, false) => emit!(emit_XStore64LeO32, XStore64LeO32),
        (true, true) => emit!(emit_XStore32LeO32, XStore32LeO32),
    }
}

fn read_back(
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
fn resident_offset_stores_keep_aliases_widths_signed_offsets_and_canaries() {
    for narrow_address in [false, true] {
        for narrow_value in [false, true] {
            let count = if narrow_value { 4 } else { 8 };
            for mode in 0..3 {
                for known_base in [false, true] {
                    for base in [Guest::R0, Guest::R6, Guest::R7, Guest::R30] {
                        for value in [base, Guest::R1, Guest::R30] {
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
                                    offer_store(emission, mode, base, value)?;
                                    if known_base {
                                        emission.emit_Zext32(
                                            &carried::Zext32 {
                                                into: guest(base),
                                                from: guest(base),
                                            },
                                        )?;
                                    }
                                    read_back(
                                        emission,
                                        narrow_address,
                                        narrow_value,
                                        Guest::R29,
                                        base,
                                        displacement,
                                    )?;
                                    offset_store(
                                        emission,
                                        narrow_address,
                                        narrow_value,
                                        value,
                                        base,
                                        displacement,
                                    )?;
                                    read_back(
                                        emission,
                                        narrow_address,
                                        narrow_value,
                                        Guest::R28,
                                        base,
                                        displacement,
                                    )?;
                                    emission.emit_Ret(&carried::Ret {})
                                })
                                .unwrap();
                                for pattern in
                                    [0, 1, 0x89ab_cdef_8000_0001, u64::MAX]
                                {
                                    let mut file = vec![
                                        0xfeed_9876_dead_beef;
                                        crate::file::register_file_bytes()
                                            / 8
                                    ];
                                    let address = 1023;
                                    let base_bits = (address as u64)
                                        .wrapping_sub(
                                            displacement as i64 as u64,
                                        );
                                    file[usize::from(value.number())] = pattern;
                                    file[usize::from(base.number())] = base_bits
                                        | if narrow_address {
                                            0xabcd_9876_0000_0000
                                        } else {
                                            0
                                        };
                                    let mut expected_file = file.clone();
                                    if known_base {
                                        expected_file
                                            [usize::from(base.number())] =
                                            u64::from(base_bits as u32);
                                    }
                                    let stored = expected_file
                                        [usize::from(value.number())];
                                    let mut linear: Vec<u8> = (0..2048)
                                        .map(|i| (i * 73 + 191) as u8)
                                        .collect();
                                    expected_file[29] = if narrow_value {
                                        u64::from(u32::from_le_bytes(
                                            linear[address..address + 4]
                                                .try_into()
                                                .unwrap(),
                                        ))
                                    } else {
                                        u64::from_le_bytes(
                                            linear[address..address + 8]
                                                .try_into()
                                                .unwrap(),
                                        )
                                    };
                                    expected_file[28] = if narrow_value {
                                        u64::from(stored as u32)
                                    } else {
                                        stored
                                    };
                                    let mut expected_linear = linear.clone();
                                    expected_linear[address..address + count]
                                        .copy_from_slice(
                                            &stored.to_le_bytes()[..count],
                                        );
                                    assert_eq!(
                                        ran(&bytes, &mut file, &mut linear),
                                        0
                                    );
                                    assert_eq!(
                                        file, expected_file,
                                        "address32={narrow_address}, value32={narrow_value}, mode={mode}, known={known_base}, base={base:?}, value={value:?}, disp={displacement}, pattern={pattern:x}"
                                    );
                                    assert_eq!(linear, expected_linear);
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
fn wide_offset_stores_preserve_negative_base_bits_and_large_positive_offsets() {
    for narrow_value in [false, true] {
        for mode in 0..3 {
            for value in [Guest::R0, Guest::R1, Guest::R30] {
                for displacement in [129, 257, i32::MAX] {
                    let bytes = spelled(|emission| {
                        offer_store(emission, mode, Guest::R0, value)?;
                        offset_store(
                            emission,
                            false,
                            narrow_value,
                            value,
                            Guest::R0,
                            displacement,
                        )?;
                        emission.emit_Ret(&carried::Ret {})
                    })
                    .unwrap();
                    let mut file = vec![
                        0x9876_5432_fedc_ba98;
                        crate::file::register_file_bytes() / 8
                    ];
                    file[0] = 63_u64.wrapping_sub(displacement as u64);
                    let expected_file = file.clone();
                    let stored = file[usize::from(value.number())];
                    let mut linear = [0xa5; 128];
                    let mut expected_linear = linear;
                    let count = if narrow_value { 4 } else { 8 };
                    expected_linear[63..63 + count]
                        .copy_from_slice(&stored.to_le_bytes()[..count]);
                    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
                    assert_eq!(file, expected_file);
                    assert_eq!(
                        linear, expected_linear,
                        "value32={narrow_value}, mode={mode}, value={value:?}, displacement={displacement}"
                    );
                }
            }
        }
    }
}

#[test]
fn offset_stores_reconcile_callee_values_and_forget_old_narrow_address_proofs()
{
    for narrow_address in [false, true] {
        for same in [false, true] {
            let value = if same { Guest::R0 } else { Guest::R30 };
            let base_bits = if narrow_address {
                0xfedc_ba98_0000_0200
            } else {
                512
            };
            let value_bits = if same {
                base_bits
            } else {
                0x9876_5432_fedc_ba98
            };
            let callee = spelled(|emission| {
                emission.emit_Xconst64(&carried::Xconst64 {
                    into: guest(Guest::R0),
                    immediate: base_bits as i64,
                })?;
                if !same {
                    emission.emit_Xconst64(&carried::Xconst64 {
                        into: guest(value),
                        immediate: value_bits as i64,
                    })?;
                }
                // Exercise native R8/R9 clobbers independently of changes
                // to the canonical cells those seats mirror in the caller.
                for low in [0xb8, 0xb9] {
                    for byte in [
                        0x49, low, 0x55, 0xaa, 0x55, 0xaa, 0x55, 0xaa, 0x55,
                        0xaa,
                    ] {
                        emission
                            .assembler
                            .byte(super::super::super::Byte { value: byte })?;
                    }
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
                let bytes = spelled(|emission| {
                    offer_store(emission, 2, Guest::R0, value)?;
                    emission.emit_Zext32(&carried::Zext32 {
                        into: guest(Guest::R0),
                        from: guest(Guest::R0),
                    })?;
                    emission.emit_CallIndirect(&carried::CallIndirect {
                        target: guest(Guest::R3),
                    })?;
                    offset_store(
                        emission,
                        narrow_address,
                        narrow_value,
                        value,
                        Guest::R0,
                        -7,
                    )?;
                    emission.emit_Xmov(&carried::Xmov {
                        into: guest(Guest::R29),
                        from: guest(value),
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
                let mut expected_file = file.clone();
                expected_file[0] = base_bits;
                expected_file[usize::from(value.number())] = value_bits;
                expected_file[29] = value_bits;
                let mut linear = [0xa5; 1024];
                let mut expected_linear = linear;
                let count = if narrow_value { 4 } else { 8 };
                expected_linear[505..505 + count]
                    .copy_from_slice(&value_bits.to_le_bytes()[..count]);
                assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
                assert_eq!(
                    file, expected_file,
                    "address32={narrow_address}, value32={narrow_value}, same={same}"
                );
                assert_eq!(linear, expected_linear);
            }
        }
    }
}
