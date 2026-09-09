//! Bit-exact disjunctions through resident and canonical integer cells.

use super::*;

#[derive(Clone, Copy, Debug)]
enum Operand {
    Register(Guest),
    Byte(i8),
    Word(u32),
}

fn disjoin(
    emission: &mut NativeEmitter<'_>,
    narrow: bool,
    into: Guest,
    from: Guest,
    operand: Operand,
) -> Result<()> {
    macro_rules! binary {
        ($method:ident, $kind:ident, $rhs:ident) => {
            emission.$method(&carried::$kind {
                into: guest(into),
                lhs: guest(from),
                rhs: guest($rhs),
            })
        };
    }
    macro_rules! immediate {
        ($method:ident, $kind:ident, $immediate:ident) => {
            emission.$method(&carried::$kind {
                into: guest(into),
                from: guest(from),
                immediate: $immediate,
            })
        };
    }
    match (narrow, operand) {
        (true, Operand::Register(rhs)) => binary!(emit_XBor32, XBor32, rhs),
        (false, Operand::Register(rhs)) => binary!(emit_XBor64, XBor64, rhs),
        (true, Operand::Byte(value)) => {
            immediate!(emit_Xbor32S8, Xbor32S8, value)
        }
        (false, Operand::Byte(value)) => {
            immediate!(emit_Xbor64S8, Xbor64S8, value)
        }
        (true, Operand::Word(value)) => {
            immediate!(emit_Xbor32S32, Xbor32S32, value)
        }
        (false, Operand::Word(value)) => {
            immediate!(emit_Xbor64S32, Xbor64S32, value)
        }
    }
}

fn result(narrow: bool, from: u64, operand: Operand, file: &[u64]) -> u64 {
    let rhs = match operand {
        Operand::Register(register) => file[usize::from(register.number())],
        Operand::Byte(value) => value as i64 as u64,
        Operand::Word(value) => value as i32 as i64 as u64,
    };
    let full = from | rhs;
    if narrow { u64::from(full as u32) } else { full }
}

#[test]
fn resident_or_forms_preserve_width_immediate_signs_and_aliases() {
    for narrow in [false, true] {
        for mode in 0..3 {
            for (from, rhs) in [
                (Guest::R0, Guest::R1),
                (Guest::R11, Guest::R31),
                (Guest::R30, Guest::R0),
                (Guest::R0, Guest::R0),
            ] {
                for into in [from, rhs, Guest::R2, Guest::R30] {
                    for operand in [
                        Operand::Register(rhs),
                        Operand::Byte(i8::MIN),
                        Operand::Byte(-1),
                        Operand::Byte(0),
                        Operand::Byte(1),
                        Operand::Byte(i8::MAX),
                        Operand::Word(0),
                        Operand::Word(0x80),
                        Operand::Word(0x7fff_ffff),
                        Operand::Word(0x8000_0000),
                        Operand::Word(0xffff_ff7f),
                        Operand::Word(u32::MAX),
                    ] {
                        let bytes = spelled(|emission| {
                            offer(emission, mode, from, rhs, into)?;
                            disjoin(emission, narrow, into, from, operand)?;
                            emission.emit_Xmov(&carried::Xmov {
                                into: guest(Guest::R29),
                                from: guest(into),
                            })?;
                            emission.emit_Ret(&carried::Ret {})
                        })
                        .unwrap();
                        for left in VALUES {
                            for right in [0, 0xaaaa_5555_1234_4321, u64::MAX] {
                                let mut file = vec![
                                    0xfeed_9876_dead_beef;
                                    crate::file::register_file_bytes()
                                        / 8
                                ];
                                file[usize::from(from.number())] = left;
                                file[usize::from(rhs.number())] = right;
                                let value = result(
                                    narrow,
                                    file[usize::from(from.number())],
                                    operand,
                                    &file,
                                );
                                let mut expected = file.clone();
                                expected[usize::from(into.number())] = value;
                                expected[29] = value;
                                let mut linear = [0xa5; 64];
                                assert_eq!(
                                    ran(&bytes, &mut file, &mut linear),
                                    0
                                );
                                assert_eq!(
                                    file, expected,
                                    "narrow={narrow}, mode={mode}, from={from:?}, rhs={rhs:?}, into={into:?}, operand={operand:?}, left={left:x}, right={right:x}"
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
fn resident_or_reconciles_calls_and_stack_pointer_reads() {
    let callee = spelled(|emission| {
        emission.emit_Xmov(&carried::Xmov {
            into: guest(Guest::R25),
            from: guest(Guest::R0),
        })?;
        emission.emit_Xconst64(&carried::Xconst64 {
            into: guest(Guest::R0),
            immediate: 0xfedc_ba98_0000_0020_u64 as i64,
        })?;
        emission.emit_Xconst64(&carried::Xconst64 {
            into: guest(Guest::R30),
            immediate: 0x1234_5678_0000_0040,
        })?;
        // R8/R9 are now resident registers and remain caller-clobbered.
        for value in [0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9] {
            emission
                .assembler
                .byte(super::super::super::Byte { value })?;
        }
        emission.emit_Ret(&carried::Ret {})
    })
    .unwrap();
    let mut memory = VirtualMemory::anonymous(PAGE).unwrap();
    for (cell, byte) in memory.as_mut_slice().iter_mut().zip(callee) {
        *cell = MaybeUninit::new(byte);
    }
    let executable = memory.into_executable().unwrap();
    let seats = [
        Guest::R0,
        Guest::R1,
        Guest::R2,
        Guest::R3,
        Guest::R4,
        Guest::R5,
        Guest::R6,
        Guest::R30,
    ]
    .map(|register| Seat {
        register,
        touches: 100,
        writes: 100,
        unwritten: false,
        crosses: true,
    });
    for narrow in [false, true] {
        for operand in [
            Operand::Register(Guest::R30),
            Operand::Byte(1),
            Operand::Byte(-128),
            Operand::Word(0x8000_0000),
            Operand::Word(0),
        ] {
            let caller = spelled(|emission| {
                emission.private_storage(false);
                emission.resident(Residence { seats: &seats })?;
                emission.emit_PushFrame(&carried::PushFrame {})?;
                emission.emit_Xbor32S8(&carried::Xbor32S8 {
                    into: guest(Guest::R0),
                    from: guest(Guest::R0),
                    immediate: 1,
                })?;
                // Seed a narrow proof before a callee replaces all 64 bits.
                emission.emit_Xbor32S8(&carried::Xbor32S8 {
                    into: guest(Guest::R30),
                    from: guest(Guest::R30),
                    immediate: 0,
                })?;
                emission.emit_CallIndirect(&carried::CallIndirect {
                    target: guest(Guest::R7),
                })?;
                disjoin(emission, narrow, Guest::R30, Guest::R0, operand)?;
                emission.emit_Xmov(&carried::Xmov {
                    into: guest(Guest::R29),
                    from: guest(Guest::R30),
                })?;
                emission.emit_Zext8(&carried::Zext8 {
                    into: guest(Guest::R30),
                    from: guest(Guest::R30),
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
                emission.emit_PopFrame(&carried::PopFrame {})?;
                emission.emit_Ret(&carried::Ret {})
            })
            .unwrap();
            let mut file = vec![
                0x8877_6655_aabb_ccdd;
                crate::file::register_file_bytes() / 8
            ];
            file[30] = 0xfedc_ba98_0000_0040;
            file[NativeMachineOptions::default().indirect_dispatch_slot
                as usize] = executable.as_ptr() as usize as u64;
            let mut expected = file.clone();
            expected[25] = u64::from(file[0] as u32 | 1);
            expected[0] = 0xfedc_ba98_0000_0020;
            expected[30] = 0x1234_5678_0000_0040;
            expected[29] = result(narrow, expected[0], operand, &expected);
            expected[30] = expected[29] as u8 as u64;
            expected[28] = expected[30];
            let mut linear = [0_u8; 512];
            for (index, value) in linear.iter_mut().enumerate() {
                *value = (index as u8).wrapping_mul(73);
            }
            let original = linear;
            let address = expected[30] as usize;
            expected[27] = u64::from_le_bytes(
                linear[address..address + 8].try_into().unwrap(),
            );
            // Popping the outer frame restores its incoming stack pointer;
            // R28/R29 retain the inner frame address and full OR result.
            expected[30] = file[30];
            assert_eq!(ran(&caller, &mut file, &mut linear), 0);
            assert_eq!(file, expected, "narrow={narrow}, operand={operand:?}");
            assert_eq!(linear, original);
        }
    }
}

#[test]
fn resident_header_or_clears_upper_bits_and_preserves_every_alias() {
    for mode in 0..3 {
        for from in [Guest::R0, Guest::R11, Guest::R31] {
            for into in [from, Guest::R1, Guest::R30] {
                for immediate in [i8::MIN, -1, 0, 1, 2, i8::MAX] {
                    let bytes = spelled(|emission| {
                        offer(emission, mode, from, Guest::R2, into)?;
                        emission.emit_Xbor32S8(&carried::Xbor32S8 {
                            into: guest(into),
                            from: guest(from),
                            immediate,
                        })?;
                        emission.emit_Xmov(&carried::Xmov {
                            into: guest(Guest::R29),
                            from: guest(into),
                        })?;
                        emission.emit_Ret(&carried::Ret {})
                    })
                    .unwrap();
                    for value in VALUES {
                        let mut file = vec![
                            0xfeed_9876_dead_beef;
                            crate::file::register_file_bytes()
                                / 8
                        ];
                        file[usize::from(from.number())] = value;
                        let mut expected = file.clone();
                        let result =
                            u64::from(value as u32 | immediate as i32 as u32);
                        expected[usize::from(into.number())] = result;
                        expected[29] = result;
                        let mut linear = [0xa5; 64];
                        assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
                        assert_eq!(
                            file, expected,
                            "mode={mode}, from={from:?}, into={into:?}, immediate={immediate}, value={value:x}"
                        );
                        assert_eq!(linear, [0xa5; 64]);
                    }
                }
            }
        }
    }
}
