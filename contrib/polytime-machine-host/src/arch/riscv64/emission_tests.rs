use alloc::{vec, vec::Vec};
use core::{mem, slice};
use polyasm_format::{
    bank::{FloatFile, IntegerFile, VectorFile},
    operands::carried,
    register::{Banked, Register as Guest},
    syscall::PointerWidth,
    work::Role,
};
use polytime_core::{
    capability::Capabilities,
    machine::{Emitter, Labeled},
};
use wasm_direct_core::buf::Buf;

use super::{
    Assembler, Atomic, AtomicOrdering, Branch, BranchCondition, FloatRegister,
    FloatRegisters, Immediate, IntegerLoad, IntegerRegisters, IntegerStore,
    Link, Register, Resolved, Width,
};
use crate::{
    NativeEmitter, NativeMachineOptions, Waiting,
    file::{Region, register_file_bytes},
    native::{
        Entered, NativeEntryStub, NativeIndirectStub, NativeMachineInput,
        NativeManifestLengthStub, NativeManifestPointerStub, NativeStub,
        NativeStubTarget, Pending,
    },
    sys::linux::virtual_memory::VirtualMemory,
};

const LENT: usize = 16_384;
const ROOM: usize = 8;

fn integer(register: Guest) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn floating(register: Guest) -> Banked<FloatFile> {
    Banked {
        register,
        file: FloatFile,
    }
}

fn vector(register: Guest) -> Banked<VectorFile> {
    Banked {
        register,
        file: VectorFile,
    }
}

fn emitted(
    write: impl FnOnce(&mut Assembler<'_>) -> crate::Result<()>,
) -> Vec<u8> {
    let mut bytes = [0_u8; 512];
    let mut assembler = Assembler {
        into: &mut bytes,
        written: 0,
    };
    write(&mut assembler).expect("RV64 instruction emission should succeed");
    let written = assembler.written;
    drop(assembler);
    bytes[..written].to_vec()
}

fn words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks_exact(4)
        .map(|word| {
            u32::from_le_bytes(
                word.try_into().expect("an RV64 instruction is four bytes"),
            )
        })
        .collect()
}

fn record<Row>(row: Row) -> Vec<u8>
where
    Row: FnOnce(&mut NativeEmitter<'_>) -> crate::Result<()>,
{
    let mut bytes = [u8::default(); LENT];
    let mut linear = [u8::default(); LENT];
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    let mut landings: [Option<usize>; ROOM] = [None; ROOM];
    let mut transfers: [Option<Waiting>; ROOM] = [None; ROOM];
    let mut pending: [Option<Pending>; ROOM] = [None; ROOM];
    let written = {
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
        .expect("an RV64 emission should be created");
        emission.open(0).expect("an RV64 record should open");
        row(&mut emission).expect("an RV64 row should emit");
        emission
            .emit_Ret(&carried::Ret {})
            .expect("an RV64 return should emit");
        emission.close().expect("an RV64 record should close")
    };
    bytes[..written].to_vec()
}

fn stubbed<Row>(row: Row) -> NativeStub
where
    Row: FnOnce(&NativeEmitter<'_>) -> crate::Result<NativeStub>,
{
    stubbed_with_options(NativeMachineOptions::default(), row)
}

fn stubbed_with_options<Row>(
    options: NativeMachineOptions,
    row: Row,
) -> NativeStub
where
    Row: FnOnce(&NativeEmitter<'_>) -> crate::Result<NativeStub>,
{
    let mut bytes = [u8::default(); LENT];
    let mut linear = [u8::default(); LENT];
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    let mut landings: [Option<usize>; ROOM] = [None; ROOM];
    let mut transfers: [Option<Waiting>; ROOM] = [None; ROOM];
    let mut pending: [Option<Pending>; ROOM] = [None; ROOM];
    let emission = NativeEmitter::create(NativeMachineInput {
        code: &mut bytes,
        capabilities: Capabilities::default(),
        landings: &mut landings,
        linear_memory: &mut linear,
        options,
        pending_relocations: &mut pending,
        register_file: &mut file,
        waiting_transfers: &mut transfers,
    })
    .expect("an RV64 emission should be created for a stub");
    row(&emission).expect("an RV64 stub should emit")
}

fn linked_pair(code: &mut [u8], patch: usize, target: usize) {
    let high_end = patch + mem::size_of::<u32>();
    let high_word = u32::from_le_bytes(
        code[patch..high_end]
            .try_into()
            .expect("one complete RV64 AUIPC instruction"),
    );
    assert_eq!(high_word & 0x7f, 0x17);
    let low_end = high_end + mem::size_of::<u32>();
    let low_word = u32::from_le_bytes(
        code[high_end..low_end]
            .try_into()
            .expect("one complete RV64 low instruction"),
    );
    assert!(matches!(low_word & 0x707f, 0x13 | 0x67));
    assert_eq!((high_word >> 7) & 0x1f, (low_word >> 15) & 0x1f);
    let displacement = i64::try_from(target)
        .expect("the RV64 target fits a displacement")
        - i64::try_from(patch).expect("the RV64 patch fits a displacement");
    let high = displacement
        .checked_add(0x800)
        .expect("the RV64 rounded displacement does not overflow")
        >> 12;
    assert!((-(1_i64 << 19)..(1_i64 << 19)).contains(&high));
    let low = displacement - (high << 12);
    assert!((-2048..=2047).contains(&low));
    let patched_high =
        (high_word & 0x0000_0fff) | (((high as u32) & 0x000f_ffff) << 12);
    let patched_low =
        (low_word & 0x000f_ffff) | (((low as u32) & 0x0000_0fff) << 20);
    code[patch..high_end].copy_from_slice(&patched_high.to_le_bytes());
    code[high_end..low_end].copy_from_slice(&patched_low.to_le_bytes());
}

fn linked_jump(code: &mut [u8], patch: usize, target: usize) {
    let end = patch + mem::size_of::<u32>();
    let word = u32::from_le_bytes(
        code[patch..end]
            .try_into()
            .expect("one complete RV64 JAL instruction"),
    );
    assert_eq!(word & 0x7f, 0x6f);
    let displacement = i64::try_from(target)
        .expect("the RV64 target fits a displacement")
        - i64::try_from(patch).expect("the RV64 patch fits a displacement");
    assert_eq!(displacement & 1, 0);
    assert!((-(1_i64 << 20)..=(1_i64 << 20) - 2).contains(&displacement));
    let immediate = displacement as u32;
    let patched = (word & 0x0000_0fff)
        | (((immediate >> 20) & 1) << 31)
        | (((immediate >> 1) & 0x03ff) << 21)
        | (((immediate >> 11) & 1) << 20)
        | (((immediate >> 12) & 0x00ff) << 12);
    code[patch..end].copy_from_slice(&patched.to_le_bytes());
}

fn ran(bytes: &[u8], file: &mut [u64], linear: &mut [u8]) -> u32 {
    let memory = VirtualMemory::anonymous(LENT)
        .expect("an executable RV64 page should map");
    let record_landing;
    {
        // SAFETY: the mapping is uniquely owned and writable until the W^X
        // transition below.
        let room =
            unsafe { slice::from_raw_parts_mut(memory.base(), memory.len()) };
        let mut assembler = Assembler {
            into: room,
            written: 0,
        };
        assembler
            .addi(super::IntegerImmediate {
                destination: Register::Sp,
                source: Register::Sp,
                immediate: -32,
            })
            .expect("the wrapper frame should emit");
        assembler
            .sd(IntegerStore {
                source: Register::Ra,
                base: Register::Sp,
                offset: 24,
            })
            .expect("the wrapper link save should emit");
        assembler
            .sd(IntegerStore {
                source: Register::S1,
                base: Register::Sp,
                offset: 16,
            })
            .expect("the wrapper register-file save should emit");
        assembler
            .sd(IntegerStore {
                source: Register::S2,
                base: Register::Sp,
                offset: 8,
            })
            .expect("the wrapper linear-memory save should emit");
        assembler
            .addi(super::IntegerImmediate {
                destination: Register::S1,
                source: Register::A0,
                immediate: 0,
            })
            .expect("the wrapper register-file argument should emit");
        assembler
            .addi(super::IntegerImmediate {
                destination: Register::S2,
                source: Register::A1,
                immediate: 0,
            })
            .expect("the wrapper linear-memory argument should emit");
        let call = assembler
            .pending_jump(Link::Yes)
            .expect("the wrapper call should emit");
        assembler
            .ld(IntegerLoad {
                destination: Register::Ra,
                base: Register::Sp,
                offset: 24,
            })
            .expect("the wrapper link restore should emit");
        assembler
            .ld(IntegerLoad {
                destination: Register::S1,
                base: Register::Sp,
                offset: 16,
            })
            .expect("the wrapper register-file restore should emit");
        assembler
            .ld(IntegerLoad {
                destination: Register::S2,
                base: Register::Sp,
                offset: 8,
            })
            .expect("the wrapper linear-memory restore should emit");
        assembler
            .addi(super::IntegerImmediate {
                destination: Register::Sp,
                source: Register::Sp,
                immediate: 32,
            })
            .expect("the wrapper frame release should emit");
        assembler.returns().expect("the wrapper return should emit");
        record_landing = assembler.written;
        assembler
            .resolve(Resolved {
                transfer: call,
                landing: record_landing,
            })
            .expect("the wrapper call should resolve");
        let end = record_landing + bytes.len();
        assembler.into[record_landing..end].copy_from_slice(bytes);
    }
    let executable = memory
        .into_executable()
        .expect("the RV64 test page should become executable");
    let entered: unsafe extern "C" fn(*mut u64, *mut u8) -> u32 =
        // SAFETY: the mapping starts with the complete ABI wrapper emitted
        // above and remains executable for the duration of the call.
        unsafe { mem::transmute(executable.as_ptr()) };
    // SAFETY: both pointers remain valid and exclusively borrowed throughout
    // the emitted call.
    unsafe { entered(file.as_mut_ptr(), linear.as_mut_ptr()) }
}

#[test]
fn integer_instructions_match_rv64gc_words() {
    let bytes = emitted(|assembler| {
        assembler.add(IntegerRegisters {
            destination: Register::A0,
            lhs: Register::A1,
            rhs: Register::A2,
        })?;
        assembler.mul(IntegerRegisters {
            destination: Register::T0,
            lhs: Register::T1,
            rhs: Register::T2,
        })?;
        assembler.ld(IntegerLoad {
            destination: Register::T0,
            base: Register::Sp,
            offset: -8,
        })?;
        assembler.sd(IntegerStore {
            source: Register::T0,
            base: Register::Sp,
            offset: 16,
        })
    });
    assert_eq!(
        words(&bytes),
        [0x00c5_8533, 0x0273_02b3, 0xff81_3283, 0x0051_3823]
    );
}

#[test]
fn floating_and_atomic_instructions_match_rv64gc_words() {
    let bytes = emitted(|assembler| {
        assembler.fadd_d(FloatRegisters {
            destination: FloatRegister::Fa0,
            lhs: FloatRegister::Fa1,
            rhs: FloatRegister::Fa2,
        })?;
        assembler.amoadd(Atomic {
            destination: Register::A0,
            address: Register::A2,
            source: Register::A1,
            ordering: AtomicOrdering::AcquireRelease,
            width: Width::Doubleword,
        })?;
        assembler.fence()
    });
    assert_eq!(words(&bytes), [0x02c5_8553, 0x06b6_352f, 0x0ff0_000f]);
}

#[test]
fn branch_and_jump_immediates_resolve_in_little_endian_code() {
    let bytes = emitted(|assembler| {
        let forward = assembler.pending_branch(Branch {
            condition: BranchCondition::Equal,
            lhs: Register::A0,
            rhs: Register::A1,
        })?;
        assembler.nop()?;
        assembler.resolve(Resolved {
            transfer: forward,
            landing: 8,
        })?;

        let jump = assembler.pending_jump(Link::No)?;
        assembler.resolve(Resolved {
            transfer: jump,
            landing: 0,
        })
    });
    assert_eq!(words(&bytes), [0x00b5_0463, 0x0000_0013, 0xff9f_f06f]);
}

#[test]
fn arbitrary_immediate_sequence_reconstructs_every_nibble() {
    const VALUE: u64 = 0xfedc_ba98_7654_3210;
    let bytes = emitted(|assembler| {
        assembler.immediate(Immediate {
            destination: Register::A0,
            value: VALUE,
        })
    });
    let mut register = 0_u64;
    for instruction in words(&bytes) {
        match instruction & 0x7f {
            0x13 if (instruction >> 12) & 7 == 1 => {
                register <<= (instruction >> 20) & 0x3f;
            }
            0x13 if (instruction >> 12) & 7 == 6 => {
                let immediate = u64::from((instruction >> 20) & 0x0fff);
                register |= immediate;
            }
            0x13 => {
                register = u64::from((instruction >> 20) & 0x0fff);
            }
            opcode => panic!("unexpected immediate opcode {opcode:#x}"),
        }
    }
    assert_eq!(register, VALUE);
}

#[test]
fn emitted_rv64_code_executes_integer_and_atomic_instructions() {
    use crate::sys::linux::virtual_memory::VirtualMemory;

    let integer_memory = VirtualMemory::anonymous(4096)
        .expect("an executable test page should map");
    {
        // SAFETY: the mapping is uniquely owned and writable for its complete
        // length until the W^X transition below.
        let bytes = unsafe {
            slice::from_raw_parts_mut(
                integer_memory.base(),
                integer_memory.len(),
            )
        };
        let mut assembler = Assembler {
            into: bytes,
            written: 0,
        };
        assembler
            .immediate(Immediate {
                destination: Register::A0,
                value: 0xfedc_ba98_7654_3210,
            })
            .expect("the first immediate should emit");
        assembler
            .immediate(Immediate {
                destination: Register::A1,
                value: 0x0123_4567_89ab_cdef,
            })
            .expect("the second immediate should emit");
        assembler
            .add(IntegerRegisters {
                destination: Register::A0,
                lhs: Register::A0,
                rhs: Register::A1,
            })
            .expect("the add should emit");
        assembler.returns().expect("the return should emit");
    }
    let integer_executable = integer_memory
        .into_executable()
        .expect("the integer test page should become executable");
    // SAFETY: the mapping begins with a complete RV64 function following the
    // platform C ABI and remains executable for the call's duration.
    let integer_entry: unsafe extern "C" fn() -> u64 =
        unsafe { mem::transmute(integer_executable.as_ptr()) };
    // SAFETY: `integer_entry` was formed from the function emitted above.
    assert_eq!(unsafe { integer_entry() }, u64::MAX);

    let atomic_memory = VirtualMemory::anonymous(4096)
        .expect("an atomic executable test page should map");
    {
        // SAFETY: as above, this is the uniquely owned writable mapping.
        let bytes = unsafe {
            slice::from_raw_parts_mut(atomic_memory.base(), atomic_memory.len())
        };
        let mut assembler = Assembler {
            into: bytes,
            written: 0,
        };
        assembler
            .amoadd(Atomic {
                destination: Register::A2,
                address: Register::A0,
                source: Register::A1,
                ordering: AtomicOrdering::AcquireRelease,
                width: Width::Doubleword,
            })
            .expect("the atomic add should emit");
        assembler
            .addi(super::IntegerImmediate {
                destination: Register::A0,
                source: Register::A2,
                immediate: 0,
            })
            .expect("the atomic answer move should emit");
        assembler.returns().expect("the atomic return should emit");
    }
    let atomic_executable = atomic_memory
        .into_executable()
        .expect("the atomic test page should become executable");
    // SAFETY: the emitted function accepts the address and addend in the
    // first two RV64 C ABI argument registers and returns the prior value.
    let atomic_entry: unsafe extern "C" fn(*mut u64, u64) -> u64 =
        unsafe { mem::transmute(atomic_executable.as_ptr()) };
    let mut value = 41_u64;
    // SAFETY: `value` is naturally aligned and exclusively owned except for
    // the atomic access performed during this call.
    assert_eq!(unsafe { atomic_entry(&mut value, 1) }, 41);
    assert_eq!(value, 42);
}

#[test]
fn record_integer_comparisons_and_low_bits_execute() {
    let bytes = record(|emission| {
        emission.emit_Xslteq64(&carried::Xslteq64 {
            into: integer(Guest::R0),
            lhs: integer(Guest::R4),
            rhs: integer(Guest::R5),
        })?;
        emission.emit_Xulteq64(&carried::Xulteq64 {
            into: integer(Guest::R1),
            lhs: integer(Guest::R4),
            rhs: integer(Guest::R5),
        })?;
        emission.emit_Xslteq32(&carried::Xslteq32 {
            into: integer(Guest::R2),
            lhs: integer(Guest::R6),
            rhs: integer(Guest::R7),
        })?;
        emission.emit_Xlowbits32U6(&carried::Xlowbits32U6 {
            into: integer(Guest::R3),
            from: integer(Guest::R8),
            by: 32,
        })
    });
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    file[usize::from(Guest::R4.number())] = (-7_i64) as u64;
    file[usize::from(Guest::R5.number())] = 3;
    file[usize::from(Guest::R6.number())] = u64::from((-9_i32) as u32);
    file[usize::from(Guest::R7.number())] = u64::from((-9_i32) as u32);
    file[usize::from(Guest::R8.number())] = u64::MAX;
    let mut linear = [u8::default(); 64];
    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(file[usize::from(Guest::R0.number())], 1);
    assert_eq!(file[usize::from(Guest::R1.number())], 0);
    assert_eq!(file[usize::from(Guest::R2.number())], 1);
    assert_eq!(file[usize::from(Guest::R3.number())], 0);
}

#[test]
fn signed_byte_branch_immediates_compare_as_thirty_two_bit_values() {
    let mut bytes = [u8::default(); LENT];
    let mut linear = [u8::default(); LENT];
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    let mut landings: [Option<usize>; ROOM] = [None; ROOM];
    let mut transfers: [Option<Waiting>; ROOM] = [None; ROOM];
    let mut pending: [Option<Pending>; ROOM] = [None; ROOM];
    let written = {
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
        .expect("an RV64 branch emission should be created");
        emission.open(0).expect("the branch record should open");
        emission
            .emit_BrIfXeq32I8(&carried::BrIfXeq32I8 {
                lhs: integer(Guest::R1),
                rhs: u8::MAX,
                target: 1,
            })
            .expect("the signed byte branch should emit");
        emission
            .emit_Xzero(&carried::Xzero {
                into: integer(Guest::R0),
            })
            .expect("the untaken answer should emit");
        emission
            .emit_Jump(&carried::Jump { target: 2 })
            .expect("the untaken arm should leave");
        emission
            .emit_label(Labeled { step: 1 })
            .expect("the taken landing should emit");
        emission
            .emit_Xone(&carried::Xone {
                into: integer(Guest::R0),
            })
            .expect("the taken answer should emit");
        emission
            .emit_label(Labeled { step: 2 })
            .expect("the return landing should emit");
        emission
            .emit_Ret(&carried::Ret {})
            .expect("the branch return should emit");
        emission.close().expect("the branch record should close")
    };
    file[usize::from(Guest::R1.number())] = u64::from(u32::MAX);
    let mut runtime_linear = [u8::default(); 64];
    assert_eq!(ran(&bytes[..written], &mut file, &mut runtime_linear), 0);
    assert_eq!(file[usize::from(Guest::R0.number())], 1);
}

#[test]
fn floating_arithmetic_and_trapping_conversion_execute() {
    let add = record(|emission| {
        emission.emit_Fadd64(&carried::Fadd64 {
            into: floating(Guest::R0),
            lhs: floating(Guest::R1),
            rhs: floating(Guest::R2),
        })
    });
    let floating_base = Region::Floating.offset() / 8;
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    file[floating_base + usize::from(Guest::R1.number())] = 1.25_f64.to_bits();
    file[floating_base + usize::from(Guest::R2.number())] = 2.5_f64.to_bits();
    let mut linear = [u8::default(); 64];
    assert_eq!(ran(&add, &mut file, &mut linear), 0);
    assert_eq!(f64::from_bits(file[floating_base]), 3.75);

    let convert = record(|emission| {
        emission.emit_X32FromF64S(&carried::X32FromF64S {
            into: integer(Guest::R0),
            from: floating(Guest::R1),
        })
    });
    let mut valid = vec![u64::default(); register_file_bytes() / 8];
    valid[floating_base + usize::from(Guest::R1.number())] =
        (-2_147_483_648.5_f64).to_bits();
    assert_eq!(ran(&convert, &mut valid, &mut linear), 0);
    assert_eq!(valid[usize::from(Guest::R0.number())], 0x8000_0000);
    let mut nan = vec![u64::default(); register_file_bytes() / 8];
    nan[floating_base + usize::from(Guest::R1.number())] = f64::NAN.to_bits();
    assert_eq!(ran(&convert, &mut nan, &mut linear), 1);
}

#[test]
fn vector_xor_and_saturating_byte_shifts_execute() {
    let bytes = record(|emission| {
        emission.emit_VectorXorX128(&carried::VectorXorX128 {
            into: vector(Guest::R0),
            lhs: vector(Guest::R1),
            rhs: vector(Guest::R2),
        })?;
        emission.emit_VectorShiftLeft8X128(&carried::VectorShiftLeft8X128 {
            into: vector(Guest::R3),
            lhs: vector(Guest::R1),
            rhs: integer(Guest::R4),
        })?;
        emission.emit_VectorShiftRightSigned8X128(
            &carried::VectorShiftRightSigned8X128 {
                into: vector(Guest::R5),
                lhs: vector(Guest::R1),
                rhs: integer(Guest::R4),
            },
        )
    });
    let source = [
        0x01, 0x02, 0x3f, 0x40, 0x7f, 0x80, 0x81, 0xff, 0x00, 0x10, 0x20, 0x30,
        0x90, 0xa0, 0xb0, 0xc0,
    ];
    let vector_base = Region::Vector.offset() / 8;
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    file[vector_base + usize::from(Guest::R1.number()) * 2] =
        u64::from_le_bytes(source[..8].try_into().expect("eight low bytes"));
    file[vector_base + usize::from(Guest::R1.number()) * 2 + 1] =
        u64::from_le_bytes(source[8..].try_into().expect("eight high bytes"));
    file[vector_base + usize::from(Guest::R2.number()) * 2] = u64::MAX;
    file[vector_base + usize::from(Guest::R2.number()) * 2 + 1] = u64::MAX;
    file[usize::from(Guest::R4.number())] = 1_000;
    let mut linear = [u8::default(); 64];
    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(
        file[vector_base],
        !u64::from_le_bytes(source[..8].try_into().expect("eight low bytes"))
    );
    assert_eq!(
        file[vector_base + 1],
        !u64::from_le_bytes(source[8..].try_into().expect("eight high bytes"))
    );
    assert_eq!(file[vector_base + usize::from(Guest::R3.number()) * 2], 0);
    assert_eq!(
        file[vector_base + usize::from(Guest::R3.number()) * 2 + 1],
        0
    );
    let signed = [
        file[vector_base + usize::from(Guest::R5.number()) * 2].to_le_bytes(),
        file[vector_base + usize::from(Guest::R5.number()) * 2 + 1]
            .to_le_bytes(),
    ]
    .concat();
    assert_eq!(
        signed,
        source
            .iter()
            .map(|byte| if byte & 0x80 == 0 { 0 } else { u8::MAX })
            .collect::<Vec<_>>()
    );
}

#[test]
fn narrow_and_wide_atomics_execute_with_guest_endianness() {
    let bytes = record(|emission| {
        emission.emit_AtomicAddI64Little(&carried::AtomicAddI64Little {
            into: integer(Guest::R0),
            base: integer(Guest::R1),
            displacement: 0,
            operand: integer(Guest::R2),
        })?;
        emission.emit_AtomicSignedMinI8(&carried::AtomicSignedMinI8 {
            into: integer(Guest::R3),
            base: integer(Guest::R4),
            displacement: 0,
            operand: integer(Guest::R5),
        })?;
        emission.emit_AtomicCompareAndSwapI8(
            &carried::AtomicCompareAndSwapI8 {
                into: integer(Guest::R6),
                base: integer(Guest::R7),
                displacement: 0,
                operand: integer(Guest::R8),
            },
        )?;
        emission.emit_AtomicCompareAndSwapI16Big(
            &carried::AtomicCompareAndSwapI16Big {
                into: integer(Guest::R9),
                base: integer(Guest::R10),
                displacement: 0,
                operand: integer(Guest::R11),
            },
        )
    });
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    file[usize::from(Guest::R1.number())] = 0;
    file[usize::from(Guest::R2.number())] = 17;
    file[usize::from(Guest::R4.number())] = 8;
    file[usize::from(Guest::R5.number())] = 0x7f;
    file[usize::from(Guest::R6.number())] = 0x134;
    file[usize::from(Guest::R7.number())] = 16;
    file[usize::from(Guest::R8.number())] = 0x77;
    file[usize::from(Guest::R9.number())] = 0x1234;
    file[usize::from(Guest::R10.number())] = 24;
    file[usize::from(Guest::R11.number())] = 0xabcd;
    let mut storage = [0_u64; 8];
    storage[0] = 25;
    let linear = storage.as_mut_slice().as_mut_ptr().cast::<u8>();
    // SAFETY: `storage` remains live and exclusively borrowed throughout the
    // call, and every selected byte lies in its initialized extent.
    let linear = unsafe {
        slice::from_raw_parts_mut(linear, mem::size_of_val(&storage))
    };
    linear[8] = 0x80;
    linear[16] = 0x34;
    linear[24..26].copy_from_slice(&[0x12, 0x34]);
    assert_eq!(ran(&bytes, &mut file, linear), 0);
    assert_eq!(file[usize::from(Guest::R0.number())], 25);
    assert_eq!(storage[0], 42);
    assert_eq!(linear[8], 0x80);
    assert_eq!(file[usize::from(Guest::R3.number())], 0x80);
    assert_eq!(linear[16], 0x77);
    assert_eq!(file[usize::from(Guest::R6.number())], 0x34);
    assert_eq!(&linear[24..26], &[0xab, 0xcd]);
    assert_eq!(file[usize::from(Guest::R9.number())], 0x1234);
}

#[test]
fn record_calls_preserve_ra_and_propagate_traps() {
    let mut bytes = [u8::default(); LENT];
    let mut linear = [u8::default(); LENT];
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    let mut landings: [Option<usize>; ROOM] = [None; ROOM];
    let mut transfers: [Option<Waiting>; ROOM] = [None; ROOM];
    let mut pending: [Option<Pending>; ROOM] = [None; ROOM];
    let written = {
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
        .expect("an RV64 call emission should be created");
        emission.open(0).expect("the caller should open");
        emission
            .emit_Call(&carried::Call { record: 1 })
            .expect("the ordinary call should emit");
        emission
            .emit_Call(&carried::Call { record: 2 })
            .expect("the trapping call should emit");
        emission
            .emit_Xone(&carried::Xone {
                into: integer(Guest::R0),
            })
            .expect("the post-trap continuation should emit");
        emission
            .emit_Ret(&carried::Ret {})
            .expect("the caller return should emit");
        emission.close().expect("the caller should close");

        emission.open(1).expect("the ordinary callee should open");
        let ordinary = emission.output().current_offset;
        emission
            .emit_Xadd64(&carried::Xadd64 {
                into: integer(Guest::R5),
                lhs: integer(Guest::R3),
                rhs: integer(Guest::R4),
            })
            .expect("the ordinary callee body should emit");
        emission
            .emit_Ret(&carried::Ret {})
            .expect("the ordinary callee return should emit");
        emission.close().expect("the ordinary callee should close");

        emission.open(2).expect("the trapping callee should open");
        let trapping = emission.output().current_offset;
        emission
            .emit_XDiv64U(&carried::XDiv64U {
                into: integer(Guest::R0),
                lhs: integer(Guest::R1),
                rhs: integer(Guest::R2),
            })
            .expect("the trapping callee body should emit");
        emission
            .emit_Ret(&carried::Ret {})
            .expect("the trapping callee return should emit");
        emission.close().expect("the trapping callee should close");

        let ordinary_transfer = emission.pending[0]
            .expect("the ordinary call relocation")
            .transfer;
        let trapping_transfer = emission.pending[1]
            .expect("the trapping call relocation")
            .transfer;
        emission
            .assembler
            .resolve(Resolved {
                transfer: ordinary_transfer,
                landing: ordinary,
            })
            .expect("the ordinary call should link");
        emission
            .assembler
            .resolve(Resolved {
                transfer: trapping_transfer,
                landing: trapping,
            })
            .expect("the trapping call should link");
        emission.output().current_offset
    };
    file[usize::from(Guest::R1.number())] = 42;
    file[usize::from(Guest::R3.number())] = 10;
    file[usize::from(Guest::R4.number())] = 20;
    let mut runtime_linear = [u8::default(); 64];
    assert_eq!(ran(&bytes[..written], &mut file, &mut runtime_linear), 1);
    assert_eq!(file[usize::from(Guest::R5.number())], 30);
    assert_eq!(file[usize::from(Guest::R0.number())], 0);
}

#[test]
fn linked_data_addresses_keep_their_linear_memory_offset() {
    let bytes = record(|emission| {
        emission.bind_data(crate::NativeDataBindings {
            placements: &[::polytime_core::portable::link::DataPlacement {
                record: ::polytime_core::portable::link::DataOrdinal {
                    ordinal: 7,
                },
                start: ::polytime_core::portable::link::LinkedAddress {
                    address: 0xfffe_00e3,
                },
                end: ::polytime_core::portable::link::LinkedAddress {
                    address: 0xfffe_00e3 + 64,
                },
                writable: false,
            }],
        });
        emission.emit(&polyasm_format::operands::OpCode::DataAddress(
            carried::DataAddress {
                into: integer(Guest::R0),
                target_index: 7,
                target_offset: 29,
            },
        ))
    });
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    let mut linear = [u8::default(); 64];
    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(file[usize::from(Guest::R0.number())], 0xfffe_0100);
}

extern "C" fn lower_indirect(value: u64) -> u64 {
    value + 100
}

extern "C" fn upper_indirect(value: u64) -> u64 {
    value + 1_000
}

extern "C" fn large_slot_indirect(value: u64) -> u32 {
    u32::try_from(value).expect("the indirect argument fits") + 17
}

#[test]
fn indirect_call_executes_through_an_arbitrary_large_slot() {
    const DISPATCH_SLOT: u32 = 4_096;

    let dispatch_slot =
        usize::try_from(DISPATCH_SLOT).expect("the dispatch slot fits usize");
    let mut bytes = [u8::default(); LENT];
    let mut linear = [u8::default(); LENT];
    let mut file = vec![u64::default(); dispatch_slot + 1];
    let mut landings: [Option<usize>; ROOM] = [None; ROOM];
    let mut transfers: [Option<Waiting>; ROOM] = [None; ROOM];
    let mut pending: [Option<Pending>; ROOM] = [None; ROOM];
    let options = NativeMachineOptions {
        indirect_dispatch_slot: DISPATCH_SLOT,
        ..NativeMachineOptions::default()
    };
    let written = {
        let mut emission = NativeEmitter::create(NativeMachineInput {
            code: &mut bytes,
            capabilities: Capabilities::default(),
            landings: &mut landings,
            linear_memory: &mut linear,
            options,
            pending_relocations: &mut pending,
            register_file: &mut file,
            waiting_transfers: &mut transfers,
        })
        .expect("an RV64 emission should accept a large dispatch slot");
        assert_eq!(
            emission.output().stub_abi.register_file_bytes,
            (dispatch_slot + 1) * mem::size_of::<u64>(),
        );
        emission.open(0).expect("the indirect record should open");
        emission
            .emit_CallIndirect(&carried::CallIndirect {
                target: integer(Guest::R1),
            })
            .expect("the large-slot indirect call should emit");
        emission
            .emit_Ret(&carried::Ret {})
            .expect("the indirect record return should emit");
        emission.close().expect("the indirect record should close")
    };
    file[usize::from(Guest::R1.number())] = 25;
    file[dispatch_slot] = large_slot_indirect as *const () as usize as u64;
    assert_eq!(ran(&bytes[..written], &mut file, &mut linear), 42);
}

#[test]
fn largest_dispatch_slot_emits_without_address_narrowing() {
    let mut bytes = [u8::default(); LENT];
    let mut linear = [];
    let mut file = [];
    let mut landings: [Option<usize>; ROOM] = [None; ROOM];
    let mut transfers: [Option<Waiting>; ROOM] = [None; ROOM];
    let mut pending: [Option<Pending>; ROOM] = [None; ROOM];
    let options = NativeMachineOptions {
        indirect_dispatch_slot: u32::MAX,
        ..NativeMachineOptions::default()
    };
    let mut emission = NativeEmitter::create(NativeMachineInput {
        code: &mut bytes,
        capabilities: Capabilities::default(),
        landings: &mut landings,
        linear_memory: &mut linear,
        options,
        pending_relocations: &mut pending,
        register_file: &mut file,
        waiting_transfers: &mut transfers,
    })
    .expect("the largest u32 dispatch slot should be representable on RV64");
    let slots = usize::try_from(u64::from(u32::MAX) + 1)
        .expect("all u32 slots fit the RV64 address width");
    assert_eq!(
        emission.output().stub_abi.register_file_bytes,
        slots * mem::size_of::<u64>()
    );
    emission.open(0).expect("the indirect record should open");
    emission
        .emit_CallIndirect(&carried::CallIndirect {
            target: integer(Guest::R1),
        })
        .expect("the largest-slot indirect call should emit");
}

#[test]
fn manifest_stubs_execute_after_their_rv64_relocations_are_linked() {
    let length = stubbed(|emission| {
        emission.emit_manifest_length_stub(NativeManifestLengthStub {
            byte_length: 0xfedc_ba98,
        })
    });
    assert!(length.relocations.is_empty());
    let memory = VirtualMemory::anonymous(LENT)
        .expect("an executable RV64 page should map for the length stub");
    {
        // SAFETY: the mapping is uniquely owned and writable until the W^X
        // transition below.
        let room =
            unsafe { slice::from_raw_parts_mut(memory.base(), memory.len()) };
        room[..length.code.len()].copy_from_slice(&length.code);
    }
    let executable = memory
        .into_executable()
        .expect("the RV64 length-stub page should become executable");
    let entered: unsafe extern "C" fn() -> usize =
        // SAFETY: the mapping starts with the complete RV64 length stub.
        unsafe { mem::transmute(executable.as_ptr()) };
    // SAFETY: `entered` names the complete nullary stub above.
    assert_eq!(unsafe { entered() }, 0xfedc_ba98_usize);

    let mut pointer = stubbed(|emission| {
        emission.emit_manifest_pointer_stub(NativeManifestPointerStub {})
    });
    assert_eq!(pointer.relocations.len(), 1);
    assert_eq!(pointer.relocations[0].target, NativeStubTarget::Manifest);
    let manifest = pointer.code.len().next_multiple_of(16);
    while pointer.code.len() < manifest {
        pointer
            .code
            .extend_from_slice(&0x0000_0013_u32.to_le_bytes());
    }
    pointer.code.push(0xa5);
    linked_pair(
        &mut pointer.code,
        usize::try_from(pointer.relocations[0].offset)
            .expect("the manifest relocation offset fits usize"),
        manifest,
    );
    let memory = VirtualMemory::anonymous(LENT)
        .expect("an executable RV64 page should map for the pointer stub");
    {
        // SAFETY: the mapping is uniquely owned and writable until the W^X
        // transition below.
        let room =
            unsafe { slice::from_raw_parts_mut(memory.base(), memory.len()) };
        room[..pointer.code.len()].copy_from_slice(&pointer.code);
    }
    let executable = memory
        .into_executable()
        .expect("the RV64 pointer-stub page should become executable");
    let entered: unsafe extern "C" fn() -> *const u8 =
        // SAFETY: the mapping starts with the linked RV64 pointer stub.
        unsafe { mem::transmute(executable.as_ptr()) };
    // SAFETY: the stub returns the initialized manifest byte inside its live
    // executable mapping.
    assert_eq!(unsafe { *entered() }, 0xa5);
}

#[test]
fn indirect_stub_executes_every_linked_index_entry() {
    let mut stub = stubbed(|emission| {
        emission.emit_indirect_stub(NativeIndirectStub { indexed_records: 2 })
    });
    assert_eq!(stub.relocations.len(), 1);
    assert_eq!(stub.relocations[0].target, NativeStubTarget::IndirectIndex);
    let index = stub.code.len().next_multiple_of(16);
    while stub.code.len() < index {
        stub.code.extend_from_slice(&0x0000_0013_u32.to_le_bytes());
    }
    for (counter, address) in [
        (3_u64, lower_indirect as *const () as usize as u64),
        (89_u64, upper_indirect as *const () as usize as u64),
    ] {
        stub.code.extend_from_slice(&counter.to_le_bytes());
        stub.code.extend_from_slice(&address.to_le_bytes());
    }
    linked_pair(
        &mut stub.code,
        usize::try_from(stub.relocations[0].offset)
            .expect("the indirect relocation offset fits usize"),
        index,
    );
    let memory = VirtualMemory::anonymous(LENT)
        .expect("an executable RV64 page should map for the indirect stub");
    {
        // SAFETY: the mapping is uniquely owned and writable until the W^X
        // transition below.
        let room =
            unsafe { slice::from_raw_parts_mut(memory.base(), memory.len()) };
        room[..stub.code.len()].copy_from_slice(&stub.code);
    }
    let executable = memory
        .into_executable()
        .expect("the RV64 indirect-stub page should become executable");
    let entered: unsafe extern "C" fn(u64) -> u64 =
        // SAFETY: the linked dispatcher and both C-ABI targets are complete.
        unsafe { mem::transmute(executable.as_ptr()) };
    // SAFETY: both values select a complete matching C-ABI target.
    assert_eq!(unsafe { entered(3) }, 103);
    // SAFETY: as above, the second value selects the second matching target.
    assert_eq!(unsafe { entered(89) }, 1_089);
}

#[test]
fn lifecycle_stub_relocations_name_every_rv64_abi_dependency() {
    let stub = stubbed(|emission| {
        emission.emit_entry_stub(NativeEntryStub {
            heap_record: 7,
            pointer_width: PointerWidth::Bits64,
            record: 11,
            role: Role::Alloc.into(),
            stack_pointer: 0x1234_5678,
        })
    });
    let targets: Vec<_> = stub
        .relocations
        .iter()
        .map(|relocation| relocation.target)
        .collect();
    assert_eq!(
        targets,
        [
            NativeStubTarget::LinearMemoryBase,
            NativeStubTarget::ThreadLocalResolver,
            NativeStubTarget::IntegerRegisterFile,
            NativeStubTarget::ThreadLocalResolver,
            NativeStubTarget::IndirectDispatcher,
            NativeStubTarget::Record(7),
            NativeStubTarget::Record(11),
        ]
    );
}

#[test]
fn lifecycle_stub_executes_with_tls_calls_and_a_large_dispatch_slot() {
    const DISPATCH_SLOT: u32 = 4_096;

    let dispatch_slot =
        usize::try_from(DISPATCH_SLOT).expect("the dispatch slot fits usize");
    let options = NativeMachineOptions {
        indirect_dispatch_slot: DISPATCH_SLOT,
        ..NativeMachineOptions::default()
    };
    let mut stub = stubbed_with_options(options, |emission| {
        emission.emit_entry_stub(NativeEntryStub {
            heap_record: 7,
            pointer_width: PointerWidth::Bits64,
            record: 11,
            role: Role::Start.into(),
            stack_pointer: 48,
        })
    });
    let record = record(|emission| {
        emission.emit_Xmov(&carried::Xmov {
            into: integer(Guest::R2),
            from: integer(Guest::R0),
        })?;
        emission.emit_Xone(&carried::Xone {
            into: integer(Guest::R0),
        })
    });
    while stub.code.len() % 16 != 0 {
        stub.code.extend_from_slice(&0x0000_0013_u32.to_le_bytes());
    }
    let record_offset = stub.code.len();
    stub.code.extend_from_slice(&record);
    let resolver_offset = stub.code.len();
    stub.code.extend_from_slice(&0x0005_3503_u32.to_le_bytes());
    stub.code.extend_from_slice(&0x0000_8067_u32.to_le_bytes());

    let mut linear = [u8::default(); 96];
    let linear_pointer = linear.as_mut_ptr();
    let linear_slot = linear_pointer;
    let mut file = vec![u64::default(); dispatch_slot + 1];
    let file_pointer = file.as_mut_ptr();
    let linear_descriptor = stub.code.len();
    stub.code.extend_from_slice(
        &((&linear_slot as *const *mut u8) as usize as u64).to_le_bytes(),
    );
    let file_descriptor = stub.code.len();
    stub.code
        .extend_from_slice(&(file_pointer as usize as u64).to_le_bytes());

    let offsets = |target| {
        stub.relocations
            .iter()
            .filter(|relocation| relocation.target == target)
            .map(|relocation| {
                usize::try_from(relocation.offset)
                    .expect("a lifecycle relocation offset fits usize")
            })
            .collect::<Vec<_>>()
    };
    let linear_offsets = offsets(NativeStubTarget::LinearMemoryBase);
    let file_offsets = offsets(NativeStubTarget::IntegerRegisterFile);
    let dispatch_offsets = offsets(NativeStubTarget::IndirectDispatcher);
    let resolver_offsets = offsets(NativeStubTarget::ThreadLocalResolver);
    let record_offsets = offsets(NativeStubTarget::Record(11));
    assert_eq!(linear_offsets.len(), 1);
    assert_eq!(file_offsets.len(), 1);
    assert_eq!(dispatch_offsets.len(), 1);
    assert_eq!(resolver_offsets.len(), 2);
    assert_eq!(record_offsets.len(), 1);
    linked_pair(&mut stub.code, linear_offsets[0], linear_descriptor);
    linked_pair(&mut stub.code, file_offsets[0], file_descriptor);
    linked_pair(&mut stub.code, dispatch_offsets[0], resolver_offset);
    for offset in resolver_offsets {
        linked_pair(&mut stub.code, offset, resolver_offset);
    }
    linked_jump(&mut stub.code, record_offsets[0], record_offset);

    let memory = VirtualMemory::anonymous(LENT)
        .expect("an executable RV64 page should map for the lifecycle stub");
    {
        // SAFETY: the mapping is uniquely owned and writable until the W^X
        // transition below.
        let room =
            unsafe { slice::from_raw_parts_mut(memory.base(), memory.len()) };
        room[..stub.code.len()].copy_from_slice(&stub.code);
    }
    let executable = memory
        .into_executable()
        .expect("the RV64 lifecycle-stub page should become executable");
    let entered: unsafe extern "C" fn(*mut u8) -> u32 =
        // SAFETY: every relocation is linked to a matching local target and
        // the entry argument points inside the live linear allocation.
        unsafe { mem::transmute(executable.as_ptr()) };
    // SAFETY: twenty-four lies inside `linear`, which remains live throughout
    // the complete emitted call.
    let input = unsafe { linear_pointer.add(24) };
    // SAFETY: `entered` names the complete linked lifecycle stub above.
    let answer = unsafe { entered(input) };
    assert_eq!(file[usize::from(Guest::R0.number())], 1);
    assert_eq!(file[usize::from(Guest::R2.number())], 24);
    assert_eq!(file[usize::from(Guest::R30.number())], 48);
    // SAFETY: `resolver_offset` lies inside the executable mapping.
    let dispatcher = unsafe { executable.as_ptr().add(resolver_offset) };
    assert_eq!(file[dispatch_slot], dispatcher as usize as u64);
    assert_eq!(answer, 1);
}

#[test]
fn allocation_stub_copies_the_descriptor_and_returns_the_state() {
    const LAYOUT_OFFSET: usize = 16;
    const STATE_OFFSET: usize = 96;

    let options = NativeMachineOptions::default();
    let dispatch_slot = usize::try_from(options.indirect_dispatch_slot)
        .expect("the dispatch slot fits usize");
    let mut stub = stubbed_with_options(options, |emission| {
        emission.emit_entry_stub(NativeEntryStub {
            heap_record: 7,
            pointer_width: PointerWidth::Bits32,
            record: 11,
            role: Role::Alloc.into(),
            stack_pointer: 0x1234,
        })
    });
    let heap = record(|emission| {
        emission.emit_Xmov(&carried::Xmov {
            into: integer(Guest::R4),
            from: integer(Guest::R0),
        })?;
        emission.emit_Xmov(&carried::Xmov {
            into: integer(Guest::R5),
            from: integer(Guest::R1),
        })?;
        emission.emit_Xconst64(&carried::Xconst64 {
            into: integer(Guest::R0),
            immediate: LAYOUT_OFFSET as i64,
        })
    });
    let allocate = record(|emission| {
        emission.emit_Xmov(&carried::Xmov {
            into: integer(Guest::R6),
            from: integer(Guest::R0),
        })?;
        emission.emit_Xconst64(&carried::Xconst64 {
            into: integer(Guest::R0),
            immediate: STATE_OFFSET as i64,
        })
    });
    while stub.code.len() % 16 != 0 {
        stub.code.extend_from_slice(&0x0000_0013_u32.to_le_bytes());
    }
    let heap_offset = stub.code.len();
    stub.code.extend_from_slice(&heap);
    while stub.code.len() % 16 != 0 {
        stub.code.extend_from_slice(&0x0000_0013_u32.to_le_bytes());
    }
    let allocate_offset = stub.code.len();
    stub.code.extend_from_slice(&allocate);
    let resolver_offset = stub.code.len();
    stub.code.extend_from_slice(&0x0005_3503_u32.to_le_bytes());
    stub.code.extend_from_slice(&0x0000_8067_u32.to_le_bytes());

    let mut linear = [u8::default(); 160];
    let expected = [8_usize, 8, 16, 8, 24, 4];
    for (field, value) in expected.iter().copied().enumerate() {
        let begin = LAYOUT_OFFSET + field * mem::size_of::<u32>();
        let end = begin + mem::size_of::<u32>();
        linear[begin..end].copy_from_slice(
            &u32::try_from(value)
                .expect("the guest layout field fits its pointer width")
                .to_le_bytes(),
        );
    }
    let linear_pointer = linear.as_mut_ptr();
    let linear_slot = linear_pointer;
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    let file_pointer = file.as_mut_ptr();
    let linear_descriptor = stub.code.len();
    stub.code.extend_from_slice(
        &((&linear_slot as *const *mut u8) as usize as u64).to_le_bytes(),
    );
    let file_descriptor = stub.code.len();
    stub.code
        .extend_from_slice(&(file_pointer as usize as u64).to_le_bytes());

    let offsets = |target| {
        stub.relocations
            .iter()
            .filter(|relocation| relocation.target == target)
            .map(|relocation| {
                usize::try_from(relocation.offset)
                    .expect("an allocation relocation offset fits usize")
            })
            .collect::<Vec<_>>()
    };
    let linear_offsets = offsets(NativeStubTarget::LinearMemoryBase);
    let file_offsets = offsets(NativeStubTarget::IntegerRegisterFile);
    let dispatch_offsets = offsets(NativeStubTarget::IndirectDispatcher);
    let resolver_offsets = offsets(NativeStubTarget::ThreadLocalResolver);
    let heap_offsets = offsets(NativeStubTarget::Record(7));
    let allocate_offsets = offsets(NativeStubTarget::Record(11));
    assert_eq!(linear_offsets.len(), 1);
    assert_eq!(file_offsets.len(), 1);
    assert_eq!(dispatch_offsets.len(), 1);
    assert_eq!(resolver_offsets.len(), 2);
    assert_eq!(heap_offsets.len(), 1);
    assert_eq!(allocate_offsets.len(), 1);
    linked_pair(&mut stub.code, linear_offsets[0], linear_descriptor);
    linked_pair(&mut stub.code, file_offsets[0], file_descriptor);
    linked_pair(&mut stub.code, dispatch_offsets[0], resolver_offset);
    for offset in resolver_offsets {
        linked_pair(&mut stub.code, offset, resolver_offset);
    }
    linked_jump(&mut stub.code, heap_offsets[0], heap_offset);
    linked_jump(&mut stub.code, allocate_offsets[0], allocate_offset);

    let memory = VirtualMemory::anonymous(LENT)
        .expect("an executable RV64 page should map for the allocation stub");
    {
        // SAFETY: the mapping is uniquely owned and writable until the W^X
        // transition below.
        let room =
            unsafe { slice::from_raw_parts_mut(memory.base(), memory.len()) };
        room[..stub.code.len()].copy_from_slice(&stub.code);
    }
    let executable = memory
        .into_executable()
        .expect("the RV64 allocation-stub page should become executable");
    let entered: unsafe extern "C" fn(*mut usize) -> *mut u8 =
        // SAFETY: every relocation is linked to a matching local target and
        // the output has room for every native layout field.
        unsafe { mem::transmute(executable.as_ptr()) };
    let mut published =
        [usize::default(); ::polytime_core::consts::GUEST_LAYOUT_FIELDS];
    // SAFETY: `entered` names the complete linked allocation stub and
    // `published` remains writable throughout the call.
    let state = unsafe { entered(published.as_mut_ptr()) };
    assert_eq!(published, expected);
    // SAFETY: `STATE_OFFSET` lies inside `linear`.
    assert_eq!(state, unsafe { linear_pointer.add(STATE_OFFSET) });
    assert_eq!(
        file[usize::from(Guest::R4.number())],
        ::polytime_core::consts::guest_layout_bytes(PointerWidth::Bits32)
            as u64
    );
    assert_eq!(
        file[usize::from(Guest::R5.number())],
        ::polytime_core::consts::guest_layout_align(PointerWidth::Bits32)
            as u64
    );
    assert_eq!(file[usize::from(Guest::R6.number())], LAYOUT_OFFSET as u64);
    assert_eq!(file[usize::from(Guest::R30.number())], 0x1234);
    // SAFETY: `resolver_offset` lies inside the executable mapping.
    let dispatcher = unsafe { executable.as_ptr().add(resolver_offset) };
    assert_eq!(file[dispatch_slot], dispatcher as usize as u64);
}

#[test]
fn indirect_records_own_distinct_private_slots() {
    let crate::private::tests::IndirectImage { bytes, callee } =
        crate::private::tests::indirect_image();
    let mut file = vec![0_u64; crate::file::register_file_bytes() / 8];
    let mut linear = [0_u8; 256];

    let memory = VirtualMemory::anonymous(LENT)
        .expect("an executable RV64 page should map");
    let record_landing;
    {
        // SAFETY: the mapping is uniquely owned and writable until the W^X
        // transition below.
        let room =
            unsafe { slice::from_raw_parts_mut(memory.base(), memory.len()) };
        let mut assembler = Assembler {
            into: room,
            written: 0,
        };
        assembler
            .addi(super::IntegerImmediate {
                destination: Register::Sp,
                source: Register::Sp,
                immediate: -32,
            })
            .expect("the wrapper frame should emit");
        assembler
            .sd(IntegerStore {
                source: Register::Ra,
                base: Register::Sp,
                offset: 24,
            })
            .expect("the wrapper link save should emit");
        assembler
            .sd(IntegerStore {
                source: Register::S1,
                base: Register::Sp,
                offset: 16,
            })
            .expect("the wrapper register-file save should emit");
        assembler
            .sd(IntegerStore {
                source: Register::S2,
                base: Register::Sp,
                offset: 8,
            })
            .expect("the wrapper linear-memory save should emit");
        assembler
            .addi(super::IntegerImmediate {
                destination: Register::S1,
                source: Register::A0,
                immediate: 0,
            })
            .expect("the wrapper register-file argument should emit");
        assembler
            .addi(super::IntegerImmediate {
                destination: Register::S2,
                source: Register::A1,
                immediate: 0,
            })
            .expect("the wrapper linear-memory argument should emit");
        let call = assembler
            .pending_jump(Link::Yes)
            .expect("the wrapper call should emit");
        assembler
            .ld(IntegerLoad {
                destination: Register::Ra,
                base: Register::Sp,
                offset: 24,
            })
            .expect("the wrapper link restore should emit");
        assembler
            .ld(IntegerLoad {
                destination: Register::S1,
                base: Register::Sp,
                offset: 16,
            })
            .expect("the wrapper register-file restore should emit");
        assembler
            .ld(IntegerLoad {
                destination: Register::S2,
                base: Register::Sp,
                offset: 8,
            })
            .expect("the wrapper linear-memory restore should emit");
        assembler
            .addi(super::IntegerImmediate {
                destination: Register::Sp,
                source: Register::Sp,
                immediate: 32,
            })
            .expect("the wrapper frame release should emit");
        assembler.returns().expect("the wrapper return should emit");
        record_landing = assembler.written;
        assembler
            .resolve(Resolved {
                transfer: call,
                landing: record_landing,
            })
            .expect("the wrapper call should resolve");
        let end = record_landing + bytes.len();
        assembler.into[record_landing..end].copy_from_slice(&bytes);
    }
    let executable = memory
        .into_executable()
        .expect("the RV64 test page should become executable");
    let entered: unsafe extern "C" fn(*mut u64, *mut u8) -> u32 =
        // SAFETY: the mapping starts with the complete ABI wrapper emitted
        // above and remains executable for the duration of the call.
        unsafe { mem::transmute(executable.as_ptr()) };
    // SAFETY: both pointers remain valid and exclusively borrowed throughout
    // the emitted call.
    file[crate::NativeMachineOptions::default().indirect_dispatch_slot
        as usize] =
        (executable.as_ptr() as usize + record_landing + callee) as u64;
    let status = unsafe { entered(file.as_mut_ptr(), linear.as_mut_ptr()) };
    assert_eq!(
        status,
        crate::NativeMachineOptions::default().status_returned
    );
    assert_eq!(file[usize::from(Guest::R0.number())], 0xfedc_ba98_7654_322a);
    assert_eq!(
        file[usize::from(Guest::R2.number())],
        !0xfedc_ba98_7654_322a
    );
    assert_eq!(file[usize::from(Guest::R5.number())], 0xcdd5);
}

#[test]
fn bswap16_exhaustive_inputs_clear_upper_bits_including_in_place() {
    use polyasm_format::operands::{self, OpCode};
    let returned = crate::NativeMachineOptions::default().status_returned;
    for destination in [Guest::R0, Guest::R1] {
        let bytes = record(|emission| {
            emission.emit(&OpCode::Bswap16(operands::Bswap16 {
                into: Banked {
                    register: destination,
                    file: IntegerFile,
                },
                from: Banked {
                    register: Guest::R1,
                    file: IntegerFile,
                },
            }))
        });
        let mut file = vec![0_u64; crate::file::register_file_bytes() / 8];
        let mut linear = [0_u8; 256];

        let memory = VirtualMemory::anonymous(LENT)
            .expect("an executable RV64 page should map");
        let record_landing;
        {
            // SAFETY: the mapping is uniquely owned and writable until the W^X
            // transition below.
            let room = unsafe {
                slice::from_raw_parts_mut(memory.base(), memory.len())
            };
            let mut assembler = Assembler {
                into: room,
                written: 0,
            };
            assembler
                .addi(super::IntegerImmediate {
                    destination: Register::Sp,
                    source: Register::Sp,
                    immediate: -32,
                })
                .expect("the wrapper frame should emit");
            assembler
                .sd(IntegerStore {
                    source: Register::Ra,
                    base: Register::Sp,
                    offset: 24,
                })
                .expect("the wrapper link save should emit");
            assembler
                .sd(IntegerStore {
                    source: Register::S1,
                    base: Register::Sp,
                    offset: 16,
                })
                .expect("the wrapper register-file save should emit");
            assembler
                .sd(IntegerStore {
                    source: Register::S2,
                    base: Register::Sp,
                    offset: 8,
                })
                .expect("the wrapper linear-memory save should emit");
            assembler
                .addi(super::IntegerImmediate {
                    destination: Register::S1,
                    source: Register::A0,
                    immediate: 0,
                })
                .expect("the wrapper register-file argument should emit");
            assembler
                .addi(super::IntegerImmediate {
                    destination: Register::S2,
                    source: Register::A1,
                    immediate: 0,
                })
                .expect("the wrapper linear-memory argument should emit");
            let call = assembler
                .pending_jump(Link::Yes)
                .expect("the wrapper call should emit");
            assembler
                .ld(IntegerLoad {
                    destination: Register::Ra,
                    base: Register::Sp,
                    offset: 24,
                })
                .expect("the wrapper link restore should emit");
            assembler
                .ld(IntegerLoad {
                    destination: Register::S1,
                    base: Register::Sp,
                    offset: 16,
                })
                .expect("the wrapper register-file restore should emit");
            assembler
                .ld(IntegerLoad {
                    destination: Register::S2,
                    base: Register::Sp,
                    offset: 8,
                })
                .expect("the wrapper linear-memory restore should emit");
            assembler
                .addi(super::IntegerImmediate {
                    destination: Register::Sp,
                    source: Register::Sp,
                    immediate: 32,
                })
                .expect("the wrapper frame release should emit");
            assembler.returns().expect("the wrapper return should emit");
            record_landing = assembler.written;
            assembler
                .resolve(Resolved {
                    transfer: call,
                    landing: record_landing,
                })
                .expect("the wrapper call should resolve");
            let end = record_landing + bytes.len();
            assembler.into[record_landing..end].copy_from_slice(&bytes);
        }
        let executable = memory
            .into_executable()
            .expect("the RV64 test page should become executable");
        let entered: unsafe extern "C" fn(*mut u64, *mut u8) -> u32 =
        // SAFETY: the mapping starts with the complete ABI wrapper emitted
        // above and remains executable for the duration of the call.
        unsafe { mem::transmute(executable.as_ptr()) };
        // SAFETY: both pointers remain valid and exclusively borrowed
        // throughout the emitted call.

        for upper in [
            0,
            0xffff_ffff_ffff_0000,
            0x8000_0000_0000_0000,
            0x1234_5678_9abc_0000,
        ] {
            for low in u16::MIN..=u16::MAX {
                file.fill(0xa55a_5aa5_dead_beef);
                let original = upper | u64::from(low);
                file[usize::from(Guest::R1.number())] = original;
                let status =
                    unsafe { entered(file.as_mut_ptr(), linear.as_mut_ptr()) };
                assert_eq!(status, returned);
                assert_eq!(
                    file[usize::from(destination.number())],
                    u64::from(low.swap_bytes()),
                    "source={original:#018x}, destination={destination:?}"
                );
                for register in Guest::EVERY {
                    if register == destination {
                        continue;
                    }
                    let expected = if register == Guest::R1 {
                        original
                    } else {
                        0xa55a_5aa5_dead_beef
                    };
                    assert_eq!(
                        file[usize::from(register.number())],
                        expected,
                        "untouched {register:?}"
                    );
                }
            }
        }
    }
}
