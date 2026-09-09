//! Eight resident integer cells survive calls and counted memory operations.

use super::*;
use crate::native::{NativeIndirectStub, NativeStub, NativeStubTarget};
use ::polytime_core::machine::{Residence, Seat};

const REGISTERS: [Guest; 8] = [
    Guest::R0,
    Guest::R1,
    Guest::R2,
    Guest::R3,
    Guest::R4,
    Guest::R5,
    Guest::R6,
    Guest::R7,
];
const SHADOWS: [Guest; 8] = [
    Guest::R16,
    Guest::R17,
    Guest::R18,
    Guest::R19,
    Guest::R20,
    Guest::R21,
    Guest::R22,
    Guest::R23,
];

fn eight(emission: &mut NativeEmitter<'_>, floats: bool) -> Result<()> {
    emission.private_storage(false);
    let seats = REGISTERS.map(|register| Seat {
        register,
        touches: 100,
        writes: 100,
        unwritten: false,
        crosses: true,
    });
    emission.resident(Residence { seats: &seats })?;
    let held: Vec<_> = emission.assembler.housed.iter().flatten().collect();
    assert_eq!(
        held.len(),
        8,
        "this regression requires all eight actual seats"
    );
    assert!(
        held.iter()
            .any(|seat| seat.register == super::super::Register::R8)
    );
    assert!(
        held.iter()
            .any(|seat| seat.register == super::super::Register::R9)
    );
    if floats {
        offer_float_seats(emission)?;
    }
    Ok(())
}

fn dirty(emission: &mut NativeEmitter<'_>) -> Result<()> {
    for (into, from) in REGISTERS.into_iter().zip(SHADOWS) {
        emission.emit_Xmov(&carried::Xmov {
            into: guest(into),
            from: guest(from),
        })?;
    }
    Ok(())
}

fn advance(emission: &mut NativeEmitter<'_>, extra: u8) -> Result<()> {
    for (index, register) in REGISTERS.into_iter().enumerate() {
        emission.emit_Xadd64U8(&carried::Xadd64U8 {
            into: guest(register),
            from: guest(register),
            immediate: extra + index as u8,
        })?;
    }
    Ok(())
}

fn file() -> Vec<u64> {
    (0..crate::file::register_file_bytes() / 8)
        .map(|index| {
            0xfedc_ba98_ffff_fff0_u64.wrapping_add(index as u64 * 0x0101_0101)
        })
        .collect()
}

fn caller<Row>(row: Row) -> (Vec<u8>, Vec<Pending>, NativeStub)
where
    Row: FnOnce(&mut NativeEmitter<'_>) -> Result<()>,
{
    let mut bytes = [0; LENT];
    let mut linear = [0; LENT];
    let mut file = [0; REGISTER_SET_WIDTH];
    let mut landings = [None; ROOM];
    let mut transfers = [None; ROOM];
    let mut pending = [None; ROOM];
    let (written, stub) = {
        let mut emission = NativeEmitter::create(NativeMachineInput {
            code: &mut bytes,
            capabilities: Capabilities::default(),
            landings: &mut landings,
            linear_memory: &mut linear,
            options: NativeMachineOptions::default(),
            pending_relocations: &mut pending,
            register_file: &mut file,
            waiting_transfers: &mut transfers,
        })
        .unwrap();
        let stub = emission
            .emit_indirect_stub(NativeIndirectStub { indexed_records: 3 })
            .unwrap();
        emission.open(0).unwrap();
        eight(&mut emission, true).unwrap();
        // Match a generated nonleaf caller: its guest frame supplies the
        // native frame-pointer save around calls.
        emission.emit_PushFrame(&carried::PushFrame {}).unwrap();
        row(&mut emission).unwrap();
        (emission.close().unwrap(), stub)
    };
    (
        bytes[..written].to_vec(),
        pending.into_iter().flatten().collect(),
        stub,
    )
}

fn callee(snapshot: bool) -> Vec<u8> {
    let mut bytes = spelled(|emission| {
        eight(emission, false)?;
        if snapshot {
            for (from, into) in REGISTERS[..4].iter().copied().zip(SHADOWS) {
                emission.emit_Xmov(&carried::Xmov {
                    into: guest(into),
                    from: guest(from),
                })?;
            }
        }
        advance(emission, 17)?;
        emission.emit_Ret(&carried::Ret {})
    })
    .unwrap();
    // Record the native entry alignment before the callee's own prologue.
    // The C ABI requires entry RSP modulo16 to equal8. Recording it gives
    // an assertion failure instead of an unaligned SSE access on failure.
    bytes.splice(
        ..0,
        [
            0x48, 0x89, 0xe0, 0x83, 0xe0, 0x0f, // mov rsp,rax; and eax,15
            0x48, 0x89, 0x87, 0xe0, 0x00, 0x00, 0x00, // mov rax,guest R28
        ],
    );
    assert_eq!(bytes.pop(), Some(0xc3));
    // The dispatcher and any native callee may destroy these caller-saved
    // registers after publishing their guest cells. Force that obligation.
    for opcode in [0xb8, 0xb9, 0xba] {
        bytes.extend_from_slice(&[0x49, opcode]);
        bytes.extend_from_slice(&0x0123_4567_89ab_cdef_u64.to_le_bytes());
    }
    bytes.push(0xc3);
    bytes
}

fn invoke(
    code: &[u8],
    pending: &[Pending],
    callee: &[u8],
    stub: &NativeStub,
    file: &mut [u64],
    linear: &mut [u8],
) -> u32 {
    let mut bytes = code.to_vec();
    let callee_at = bytes.len();
    bytes.extend_from_slice(callee);
    let stub_at = bytes.len();
    bytes.extend_from_slice(&stub.code);
    while bytes.len() % 16 != 0 {
        bytes.push(0);
    }
    let index_at = bytes.len();
    bytes.resize(index_at + 48, 0);
    for pending in pending {
        assert_eq!(pending.entered, Entered::Record(1));
        let displacement =
            i32::try_from(callee_at as i64 - pending.transfer.after as i64)
                .unwrap();
        bytes[pending.transfer.patch..pending.transfer.patch + 4]
            .copy_from_slice(&displacement.to_le_bytes());
    }
    for relocation in &stub.relocations {
        assert_eq!(relocation.target, NativeStubTarget::IndirectIndex);
        let at = stub_at + relocation.offset as usize;
        let displacement =
            i32::try_from(index_at as i64 - (at + 4) as i64).unwrap();
        bytes[at..at + 4].copy_from_slice(&displacement.to_le_bytes());
    }
    assert!(bytes.len() <= PAGE);
    let mut memory = VirtualMemory::anonymous(PAGE).unwrap();
    let address = memory.as_mut_slice().as_mut_ptr() as usize;
    for (entry, key) in [0x1000_u64, 0x2000, 0x3000].into_iter().enumerate() {
        let at = index_at + entry * 16;
        bytes[at..at + 8].copy_from_slice(&key.to_le_bytes());
        bytes[at + 8..at + 16]
            .copy_from_slice(&((address + callee_at) as u64).to_le_bytes());
    }
    for (cell, byte) in memory.as_mut_slice().iter_mut().zip(bytes) {
        *cell = MaybeUninit::new(byte);
    }
    let executable = memory.into_executable().unwrap();
    let slot = NativeMachineOptions::default().indirect_dispatch_slot as usize;
    let original = file[slot];
    file[slot] = (address + stub_at) as u64;
    let sentinel = 0x1357_9bdf_fedc_ba98_u64;
    let observed: u64;
    let status: u32;
    // SAFETY: the mapping holds linked records and the real native indirect
    // dispatcher. All entries follow the native ABI and restore owned seats.
    unsafe {
        ::core::arch::asm!(
            "call r11", in("r11") executable.as_ptr(),
            in("rdi") file.as_mut_ptr(), in("rsi") linear.as_mut_ptr(),
            inout("r15") sentinel => observed, lateout("eax") status,
            clobber_abi("C"),
        );
    }
    assert_eq!(observed, sentinel, "external native R15 retains every bit");
    assert_eq!(
        file[slot],
        (address + stub_at) as u64,
        "the runtime dispatcher slot remains intact"
    );
    file[slot] = original;
    status
}

#[test]
fn all_eight_integer_seats_survive_aliased_four_argument_calls() {
    let callee = callee(true);
    for arguments in [
        [Guest::R3, Guest::R2, Guest::R1, Guest::R0],
        [Guest::R7, Guest::R6, Guest::R5, Guest::R4],
        [Guest::R0, Guest::R0, Guest::R0, Guest::R0],
        [Guest::R6, Guest::R1, Guest::R6, Guest::R1],
    ] {
        let (bytes, pending, stub) = caller(|emission| {
            dirty(emission)?;
            emission.emit_Call4(&carried::Call4 {
                argument0: guest(arguments[0]),
                argument1: guest(arguments[1]),
                argument2: guest(arguments[2]),
                argument3: guest(arguments[3]),
                record: 1,
            })?;
            advance(emission, 1)?;
            emission.emit_PopFrame(&carried::PopFrame {})?;
            emission.emit_Ret(&carried::Ret {})
        });
        let mut file = file();
        let mut expected = file.clone();
        let incoming: Vec<_> = SHADOWS
            .map(|register| file[register.number() as usize])
            .to_vec();
        expected[..8].copy_from_slice(&incoming);
        for (index, argument) in arguments.into_iter().enumerate() {
            expected[index] = incoming[argument.number() as usize];
            expected[16 + index] = expected[index];
        }
        for (index, value) in expected[..8].iter_mut().enumerate() {
            *value = value.wrapping_add(18 + 2 * index as u64);
        }
        expected[28] = 8;
        let mut linear = [0x6a; 64];
        assert_eq!(
            invoke(&bytes, &pending, &callee, &stub, &mut file, &mut linear),
            0
        );
        assert_eq!(file, expected, "arguments={arguments:?}");
        assert_eq!(linear, [0x6a; 64]);
    }
}

#[test]
fn all_eight_integer_seats_survive_the_real_indirect_dispatcher() {
    let callee = callee(false);
    let (bytes, pending, stub) = caller(|emission| {
        dirty(emission)?;
        emission.emit_CallIndirect(&carried::CallIndirect {
            target: guest(Guest::R6),
        })?;
        advance(emission, 1)?;
        emission.emit_PopFrame(&carried::PopFrame {})?;
        emission.emit_Ret(&carried::Ret {})
    });
    for target in [0x1000, 0x2000, 0x3000] {
        let mut file = file();
        file[22] = target;
        let mut expected = file.clone();
        for index in 0..8 {
            expected[index] =
                file[16 + index].wrapping_add(18 + 2 * index as u64);
        }
        expected[28] = 8;
        let mut linear = [0xa6; 64];
        assert_eq!(
            invoke(&bytes, &pending, &callee, &stub, &mut file, &mut linear),
            0
        );
        assert_eq!(file, expected, "indirect key={target:x}");
        assert_eq!(linear, [0xa6; 64]);
    }
}

#[test]
fn counted_copies_and_sets_preserve_all_eight_seats_and_memory_canaries() {
    for cached in [false, true] {
        for set in [false, true] {
            let destination = if cached { Guest::R5 } else { Guest::R9 };
            let source = if cached { Guest::R6 } else { Guest::R10 };
            let count = if cached { Guest::R7 } else { Guest::R11 };
            let bytes = spelled(|emission| {
                eight(emission, true)?;
                dirty(emission)?;
                if set {
                    emission.emit_MemorySet(&carried::MemorySet {
                        destination: guest(destination),
                        fill: guest(source),
                        count: guest(count),
                    })?;
                } else {
                    emission.emit_MemoryCopy(&carried::MemoryCopy {
                        destination: guest(destination),
                        source: guest(source),
                        count: guest(count),
                    })?;
                }
                advance(emission, 1)?;
                emission.emit_Ret(&carried::Ret {})
            })
            .unwrap();
            for length in [0, 1, 7, 8, 31, 64, 127, 128, 129, 4096] {
                for (from, into) in [(17, 8193), (8193, 17)] {
                    let mut file = file();
                    for (register, value) in [
                        (destination, into as u64),
                        (
                            source,
                            if set {
                                0xfedc_ba98_7654_32a7
                            } else {
                                from as u64
                            },
                        ),
                        (count, length as u64),
                    ] {
                        file[if cached {
                            16 + register.number() as usize
                        } else {
                            register.number() as usize
                        }] = value;
                    }
                    let mut expected = file.clone();
                    for index in 0..8 {
                        expected[index] =
                            file[16 + index].wrapping_add(index as u64 + 1);
                    }
                    let mut linear: Vec<u8> =
                        (0..16384).map(|i| (i * 37 + i / 251) as u8).collect();
                    let mut memory = linear.clone();
                    if set {
                        memory[into..into + length].fill(0xa7);
                    } else {
                        memory[into..into + length]
                            .copy_from_slice(&linear[from..from + length]);
                    }
                    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
                    assert_eq!(
                        file, expected,
                        "set={set},cached={cached},length={length}"
                    );
                    assert_eq!(
                        linear, memory,
                        "set={set},cached={cached},length={length},source={from},destination={into}"
                    );
                }
            }
        }
    }
}
