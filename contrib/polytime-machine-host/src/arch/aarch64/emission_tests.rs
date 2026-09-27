//! Executable canaries for the AArch64 byte stream.

use ::core::{mem::MaybeUninit, slice};

use ::alloc::{vec, vec::Vec};
use ::polyasm_format::{
    bank::{FloatFile, IntegerFile, VectorFile},
    executable::REGISTER_SET_WIDTH,
    operands::carried,
    register::{Banked, Register as Guest},
    syscall::PointerWidth,
    work::Role,
};
use ::polytime_core::{
    Result,
    capability::Capabilities,
    machine::{Emitter, Labeled},
};
use ::wasm_direct_core::buf::{Buf, BufMut};

use crate::{
    NativeEmitter, NativeMachineOptions, Waiting,
    file::{Region, register_file_bytes},
    native::{
        Entered, NativeEntryStub, NativeIndirectStub, NativeMachineInput,
        NativeManifestLengthStub, NativeManifestPointerStub, NativeStub,
        NativeStubTarget, Pending,
    },
    record::Resolved,
    sys::linux::virtual_memory::VirtualMemory,
};

const LENT: usize = 4_096;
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

fn emitted<Row>(row: Row) -> Vec<u8>
where
    Row: FnOnce(&mut NativeEmitter<'_>) -> Result<()>,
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
        .expect("an AArch64 emission that will not be created");
        emission
            .open(u32::default())
            .expect("an AArch64 record that will not open");
        row(&mut emission).expect("an AArch64 row that will not emit");
        emission
            .emit_Ret(&carried::Ret {})
            .expect("an AArch64 return that will not emit");
        emission
            .close()
            .expect("an AArch64 record that will not close")
    };
    bytes[..written].to_vec()
}

fn stubbed<Row>(row: Row) -> NativeStub
where
    Row: FnOnce(&NativeEmitter<'_>) -> Result<NativeStub>,
{
    stubbed_with_options(NativeMachineOptions::default(), row)
}

fn stubbed_with_options<Row>(
    options: NativeMachineOptions,
    row: Row,
) -> NativeStub
where
    Row: FnOnce(&NativeEmitter<'_>) -> Result<NativeStub>,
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
    .expect("an AArch64 emission that will not be created");
    row(&emission).expect("an AArch64 stub that will not emit")
}

fn ran(bytes: &[u8], file: &mut [u64], linear: &mut [u8]) -> u32 {
    const WRAPPER: [u32; 8] = [
        0xa9be_53f3,
        0xf900_0bfe,
        0xaa00_03f3,
        0xaa01_03f4,
        0x9400_0004,
        0xf940_0bfe,
        0xa8c2_53f3,
        0xd65f_03c0,
    ];
    let mut memory = VirtualMemory::anonymous(LENT)
        .expect("an executable AArch64 page that will not map");
    let room = memory.as_mut_slice();
    let mut written = 0;
    for word in WRAPPER {
        for byte in word.to_le_bytes() {
            room[written] = MaybeUninit::new(byte);
            written += 1;
        }
    }
    for byte in bytes.iter().copied() {
        room[written] = MaybeUninit::new(byte);
        written += 1;
    }
    let executable = memory
        .into_executable()
        .expect("an AArch64 page that will not turn executable");
    let entered: extern "C" fn(*mut u64, *mut u8) -> u32 =
        // SAFETY: the mapping begins with a complete ABI wrapper, followed
        // by the emitted record that wrapper calls.
        unsafe { ::core::mem::transmute(executable.as_ptr()) };
    entered(file.as_mut_ptr(), linear.as_mut_ptr())
}

fn linked_address(code: &mut [u8], page: usize, low: usize, target: usize) {
    let page_end = page + ::core::mem::size_of::<u32>();
    let page_word = u32::from_le_bytes(
        code[page..page_end]
            .try_into()
            .expect("one complete ADRP instruction"),
    );
    assert_eq!(page_word & 0x9f00_0000, 0x9000_0000);
    let low_end = low + ::core::mem::size_of::<u32>();
    let low_word = u32::from_le_bytes(
        code[low..low_end]
            .try_into()
            .expect("one complete ADD instruction"),
    );
    assert_eq!(low_word & 0xffc0_0000, 0x9100_0000);
    let low_bits =
        u32::try_from(target & 0x0fff).expect("the low twelve address bits");
    code[low..low_end].copy_from_slice(
        &((low_word & !0x003f_fc00) | (low_bits << 10)).to_le_bytes(),
    );
}

fn linked_call(code: &mut [u8], patch: usize, target: usize) {
    let end = patch + ::core::mem::size_of::<u32>();
    let word = u32::from_le_bytes(
        code[patch..end]
            .try_into()
            .expect("one complete BL instruction"),
    );
    assert_eq!(word & 0xfc00_0000, 0x9400_0000);
    let displacement = isize::try_from(target)
        .expect("the call target fits an offset")
        - isize::try_from(patch).expect("the call site fits an offset");
    assert_eq!(displacement & 3, 0);
    let words = displacement / 4;
    assert!((-(1_isize << 25)..(1_isize << 25)).contains(&words));
    let immediate = (words as u64 as u32) & 0x03ff_ffff;
    code[patch..end]
        .copy_from_slice(&((word & !0x03ff_ffff) | immediate).to_le_bytes());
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
fn indirect_call_executes_through_a_slot_past_the_scaled_offset() {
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
        .expect("an AArch64 emission with a large dispatch slot");
        assert_eq!(
            emission.output().stub_abi.register_file_bytes,
            (dispatch_slot + 1) * 8,
        );
        emission.open(0).expect("the indirect record will open");
        emission
            .emit_CallIndirect(&carried::CallIndirect {
                target: integer(Guest::R1),
            })
            .expect("the large-slot indirect call will emit");
        emission
            .emit_Ret(&carried::Ret {})
            .expect("the indirect record return will emit");
        emission.close().expect("the indirect record will close")
    };
    file[usize::from(Guest::R1.number())] = 25;
    file[dispatch_slot] = large_slot_indirect as *const () as usize as u64;
    assert_eq!(ran(&bytes[..written], &mut file, &mut linear), 42);
}

#[test]
fn largest_dispatch_slot_is_represented_without_narrowing() {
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
    .expect("the largest u32 dispatch slot is addressable on AArch64");
    let slots = usize::try_from(u64::from(u32::MAX) + 1)
        .expect("all u32 slots fit the AArch64 address width");
    assert_eq!(emission.output().stub_abi.register_file_bytes, slots * 8);
    emission.open(0).expect("the indirect record will open");
    emission
        .emit_CallIndirect(&carried::CallIndirect {
            target: integer(Guest::R1),
        })
        .expect("the largest-slot indirect call will emit");
}

#[test]
fn integer_arithmetic_executes_from_the_emitted_bytes() {
    let bytes = emitted(|emission| {
        emission.emit_Xadd64(&carried::Xadd64 {
            into: integer(Guest::R0),
            lhs: integer(Guest::R1),
            rhs: integer(Guest::R2),
        })
    });
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    file[usize::from(Guest::R1.number())] = 0x1234_5678_9abc_def0;
    file[usize::from(Guest::R2.number())] = 0x1111_2222_3333_4444;
    let mut linear = [u8::default(); 64];
    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(file[usize::from(Guest::R0.number())], 0x2345_789a_cdf0_2334);
}

#[test]
fn integer_absolute_values_use_their_own_comparisons() {
    let bytes = emitted(|emission| {
        emission.emit_XAbs32(&carried::XAbs32 {
            into: integer(Guest::R0),
            from: integer(Guest::R1),
        })?;
        emission.emit_XAbs64(&carried::XAbs64 {
            into: integer(Guest::R2),
            from: integer(Guest::R3),
        })
    });
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    file[usize::from(Guest::R1.number())] = u64::from((-19_i32) as u32);
    file[usize::from(Guest::R3.number())] = (-31_i64) as u64;
    let mut linear = [u8::default(); 64];
    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(file[usize::from(Guest::R0.number())], 19);
    assert_eq!(file[usize::from(Guest::R2.number())], 31);
}

#[test]
fn low_bits_at_thirty_two_bits_wrap_the_six_bit_count() {
    let bytes = emitted(|emission| {
        emission.emit_Xlowbits32U6(&carried::Xlowbits32U6 {
            into: integer(Guest::R0),
            from: integer(Guest::R1),
            by: 33,
        })
    });
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    file[usize::from(Guest::R1.number())] = u64::MAX;
    let mut linear = [u8::default(); 64];
    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(file[usize::from(Guest::R0.number())], 1);
}

#[test]
fn signed_immediates_extend_before_whole_register_operations() {
    let bytes = emitted(|emission| {
        emission.emit_Xmul64S32(&carried::Xmul64S32 {
            into: integer(Guest::R0),
            from: integer(Guest::R4),
            immediate: u32::MAX,
        })?;
        emission.emit_Xband64S32(&carried::Xband64S32 {
            into: integer(Guest::R1),
            from: integer(Guest::R5),
            immediate: 0xffff_ff00,
        })?;
        emission.emit_Xbor64S32(&carried::Xbor64S32 {
            into: integer(Guest::R2),
            from: integer(Guest::R6),
            immediate: 0x8000_0000,
        })?;
        emission.emit_Xbxor64S32(&carried::Xbxor64S32 {
            into: integer(Guest::R3),
            from: integer(Guest::R6),
            immediate: u32::MAX,
        })
    });
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    file[usize::from(Guest::R4.number())] = 7;
    file[usize::from(Guest::R5.number())] = u64::MAX;
    let mut linear = [u8::default(); 64];
    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(file[usize::from(Guest::R0.number())], (-7_i64) as u64);
    assert_eq!(file[usize::from(Guest::R1.number())], 0xffff_ffff_ffff_ff00);
    assert_eq!(file[usize::from(Guest::R2.number())], 0xffff_ffff_8000_0000);
    assert_eq!(file[usize::from(Guest::R3.number())], u64::MAX);
}

#[test]
fn signed_byte_branch_immediates_are_extended_to_thirty_two_bits() {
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
        .expect("an AArch64 emission that will not be created");
        emission.open(0).expect("the branch record will open");
        emission
            .emit_BrIfXeq32I8(&carried::BrIfXeq32I8 {
                lhs: integer(Guest::R1),
                rhs: u8::MAX,
                target: 1,
            })
            .expect("the signed byte comparison will emit");
        emission
            .emit_Xzero(&carried::Xzero {
                into: integer(Guest::R0),
            })
            .expect("the untaken answer will emit");
        emission
            .emit_Jump(&carried::Jump { target: 2 })
            .expect("the untaken arm will leave for the return");
        emission
            .emit_label(Labeled { step: 1 })
            .expect("the branch landing will emit");
        emission
            .emit_Xone(&carried::Xone {
                into: integer(Guest::R0),
            })
            .expect("the taken answer will emit");
        emission
            .emit_label(Labeled { step: 2 })
            .expect("the return landing will emit");
        emission
            .emit_Ret(&carried::Ret {})
            .expect("the branch record return will emit");
        emission.close().expect("the branch record will close")
    };
    file[usize::from(Guest::R1.number())] = u64::from(u32::MAX);
    let mut runtime_linear = [u8::default(); 64];
    assert_eq!(ran(&bytes[..written], &mut file, &mut runtime_linear), 0);
    assert_eq!(file[usize::from(Guest::R0.number())], 1);
}

#[test]
fn floating_arithmetic_executes_from_the_emitted_bytes() {
    let bytes = emitted(|emission| {
        emission.emit_Fadd64(&carried::Fadd64 {
            into: floating(Guest::R0),
            lhs: floating(Guest::R1),
            rhs: floating(Guest::R2),
        })
    });
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    let base = Region::Floating.offset() / 8;
    file[base + usize::from(Guest::R1.number())] = 1.25_f64.to_bits();
    file[base + usize::from(Guest::R2.number())] = 2.5_f64.to_bits();
    let mut linear = [u8::default(); 64];
    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(f64::from_bits(file[base]), 3.75);
}

#[test]
fn trapping_float_conversion_distinguishes_values_from_nan_and_overflow() {
    let bytes = emitted(|emission| {
        emission.emit_X32FromF64S(&carried::X32FromF64S {
            into: integer(Guest::R0),
            from: floating(Guest::R1),
        })
    });
    let base = Region::Floating.offset() / 8;
    let mut linear = [u8::default(); 64];

    let mut valid = vec![u64::default(); register_file_bytes() / 8];
    valid[base + usize::from(Guest::R1.number())] =
        (-2_147_483_648.5_f64).to_bits();
    assert_eq!(ran(&bytes, &mut valid, &mut linear), 0);
    assert_eq!(valid[usize::from(Guest::R0.number())], 0x8000_0000);

    let mut nan = vec![u64::default(); register_file_bytes() / 8];
    nan[base + usize::from(Guest::R1.number())] = f64::NAN.to_bits();
    assert_eq!(ran(&bytes, &mut nan, &mut linear), 1);

    let mut overflow = vec![u64::default(); register_file_bytes() / 8];
    overflow[base + usize::from(Guest::R1.number())] =
        2_147_483_648_f64.to_bits();
    assert_eq!(ran(&bytes, &mut overflow, &mut linear), 1);
}

#[test]
fn vector_xor_executes_from_the_emitted_bytes() {
    let bytes = emitted(|emission| {
        emission.emit_VectorXorX128(&carried::VectorXorX128 {
            into: vector(Guest::R0),
            lhs: vector(Guest::R1),
            rhs: vector(Guest::R2),
        })
    });
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    let base = Region::Vector.offset() / 8;
    file[base + usize::from(Guest::R1.number()) * 2] = 0xaaaa_5555_aaaa_5555;
    file[base + usize::from(Guest::R1.number()) * 2 + 1] =
        0x0123_4567_89ab_cdef;
    file[base + usize::from(Guest::R2.number()) * 2] = 0xffff_0000_ffff_0000;
    file[base + usize::from(Guest::R2.number()) * 2 + 1] =
        0xfedc_ba98_7654_3210;
    let mut linear = [u8::default(); 64];
    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(file[base], 0x5555_5555_5555_5555);
    assert_eq!(file[base + 1], u64::MAX);
}

#[test]
fn vector_byte_shifts_read_the_scalar_count_and_saturate() {
    let bytes = emitted(|emission| {
        emission.emit_VectorShiftLeft8X128(&carried::VectorShiftLeft8X128 {
            into: vector(Guest::R0),
            lhs: vector(Guest::R1),
            rhs: integer(Guest::R2),
        })?;
        emission.emit_VectorShiftRightSigned8X128(
            &carried::VectorShiftRightSigned8X128 {
                into: vector(Guest::R3),
                lhs: vector(Guest::R1),
                rhs: integer(Guest::R2),
            },
        )
    });
    let source = [
        0x01, 0x02, 0x3f, 0x40, 0x7f, 0x80, 0x81, 0xff, 0x00, 0x10, 0x20, 0x30,
        0x90, 0xa0, 0xb0, 0xc0,
    ];
    let base = Region::Vector.offset() / 8;
    let mut linear = [u8::default(); 64];

    let mut shifted = vec![u64::default(); register_file_bytes() / 8];
    shifted[base + usize::from(Guest::R1.number()) * 2] =
        u64::from_le_bytes(source[..8].try_into().expect("eight low bytes"));
    shifted[base + usize::from(Guest::R1.number()) * 2 + 1] =
        u64::from_le_bytes(source[8..].try_into().expect("eight high bytes"));
    shifted[usize::from(Guest::R2.number())] = 2;
    assert_eq!(ran(&bytes, &mut shifted, &mut linear), 0);
    let left =
        [shifted[base].to_le_bytes(), shifted[base + 1].to_le_bytes()].concat();
    let signed = [
        shifted[base + usize::from(Guest::R3.number()) * 2].to_le_bytes(),
        shifted[base + usize::from(Guest::R3.number()) * 2 + 1].to_le_bytes(),
    ]
    .concat();
    assert_eq!(
        left,
        source
            .iter()
            .map(|byte| byte.wrapping_shl(2))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        signed,
        source
            .iter()
            .map(|byte| ((*byte as i8) >> 2) as u8)
            .collect::<Vec<_>>()
    );

    let mut saturated = vec![u64::default(); register_file_bytes() / 8];
    saturated[base + usize::from(Guest::R1.number()) * 2] =
        u64::from_le_bytes(source[..8].try_into().expect("eight low bytes"));
    saturated[base + usize::from(Guest::R1.number()) * 2 + 1] =
        u64::from_le_bytes(source[8..].try_into().expect("eight high bytes"));
    saturated[usize::from(Guest::R2.number())] = 1_000;
    assert_eq!(ran(&bytes, &mut saturated, &mut linear), 0);
    assert_eq!(saturated[base], 0);
    assert_eq!(saturated[base + 1], 0);
    let signed = [
        saturated[base + usize::from(Guest::R3.number()) * 2].to_le_bytes(),
        saturated[base + usize::from(Guest::R3.number()) * 2 + 1].to_le_bytes(),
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
fn bulk_copy_executes_from_the_emitted_bytes() {
    let bytes = emitted(|emission| {
        emission.emit_MemoryCopy64(&carried::MemoryCopy64 {
            destination: integer(Guest::R0),
            source: integer(Guest::R1),
        })
    });
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    file[usize::from(Guest::R0.number())] = 80;
    file[usize::from(Guest::R1.number())] = 8;
    let mut linear = [0_u8; 160];
    for (index, byte) in linear[8..72].iter_mut().enumerate() {
        *byte = u8::try_from(index).expect("a sixty-four byte index");
    }
    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(linear[80..144], linear[8..72]);
}

#[test]
fn atomic_add_executes_from_the_emitted_bytes() {
    let bytes = emitted(|emission| {
        emission.emit_AtomicAddI64Little(&carried::AtomicAddI64Little {
            into: integer(Guest::R0),
            base: integer(Guest::R1),
            displacement: 0,
            operand: integer(Guest::R2),
        })
    });
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    file[usize::from(Guest::R1.number())] = 64;
    file[usize::from(Guest::R2.number())] = 17;
    let mut storage = [0_u64; 32];
    storage[8] = 25;
    // SAFETY: `storage` remains live and exclusively borrowed for the whole
    // call, and the byte slice covers its complete initialized extent.
    let linear = unsafe {
        slice::from_raw_parts_mut(
            storage.as_mut_ptr().cast::<u8>(),
            ::core::mem::size_of_val(&storage),
        )
    };
    assert_eq!(ran(&bytes, &mut file, linear), 0);
    assert_eq!(file[usize::from(Guest::R0.number())], 25);
    assert_eq!(storage[8], 42);
}

#[test]
fn narrow_atomics_compare_values_at_their_memory_width() {
    let bytes = emitted(|emission| {
        emission.emit_AtomicSignedMinI8(&carried::AtomicSignedMinI8 {
            into: integer(Guest::R0),
            base: integer(Guest::R1),
            displacement: 0,
            operand: integer(Guest::R2),
        })?;
        emission.emit_AtomicUnsignedMinI8(&carried::AtomicUnsignedMinI8 {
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
    file[usize::from(Guest::R1.number())] = 8;
    file[usize::from(Guest::R2.number())] = 0x7f;
    file[usize::from(Guest::R4.number())] = 16;
    file[usize::from(Guest::R5.number())] = 0x100;
    file[usize::from(Guest::R6.number())] = 0x134;
    file[usize::from(Guest::R7.number())] = 24;
    file[usize::from(Guest::R8.number())] = 0x77;
    file[usize::from(Guest::R9.number())] = 0x1234;
    file[usize::from(Guest::R10.number())] = 32;
    file[usize::from(Guest::R11.number())] = 0xabcd;
    let mut storage = [0_u64; 8];
    let linear = storage.as_mut_slice().as_mut_ptr().cast::<u8>();
    // SAFETY: `storage` remains live and exclusively borrowed for the whole
    // call, and every offset below lies inside its initialized extent.
    let linear = unsafe {
        slice::from_raw_parts_mut(linear, ::core::mem::size_of_val(&storage))
    };
    linear[8] = 0x80;
    linear[16] = 200;
    linear[24] = 0x34;
    linear[32..34].copy_from_slice(&[0x12, 0x34]);
    assert_eq!(ran(&bytes, &mut file, linear), 0);
    assert_eq!(linear[8], 0x80);
    assert_eq!(file[usize::from(Guest::R0.number())], 0x80);
    assert_eq!(linear[16], 0);
    assert_eq!(file[usize::from(Guest::R3.number())], 200);
    assert_eq!(linear[24], 0x77);
    assert_eq!(file[usize::from(Guest::R6.number())], 0x34);
    assert_eq!(&linear[32..34], &[0xab, 0xcd]);
    assert_eq!(file[usize::from(Guest::R9.number())], 0x1234);
}

#[test]
fn floating_memory_rows_preserve_all_eight_bytes_and_byte_order() {
    let bytes = emitted(|emission| {
        emission.emit_Fload64LeO32(&carried::Fload64LeO32 {
            value: floating(Guest::R0),
            base: integer(Guest::R0),
            displacement: 0,
        })?;
        emission.emit_Fstore64LeO32(&carried::Fstore64LeO32 {
            value: floating(Guest::R0),
            base: integer(Guest::R1),
            displacement: 0,
        })?;
        emission.emit_Fload64BeO32(&carried::Fload64BeO32 {
            value: floating(Guest::R2),
            base: integer(Guest::R2),
            displacement: 0,
        })?;
        emission.emit_Fstore64BeO32(&carried::Fstore64BeO32 {
            value: floating(Guest::R2),
            base: integer(Guest::R3),
            displacement: 0,
        })
    });
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    file[usize::from(Guest::R0.number())] = 8;
    file[usize::from(Guest::R1.number())] = 24;
    file[usize::from(Guest::R2.number())] = 40;
    file[usize::from(Guest::R3.number())] = 56;
    let little = 0xfedc_ba98_7654_3210_u64;
    let big = 0x0123_4567_89ab_cdef_u64;
    let mut linear = [u8::default(); 80];
    linear[8..16].copy_from_slice(&little.to_le_bytes());
    linear[40..48].copy_from_slice(&big.to_be_bytes());
    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    let floating_base = Region::Floating.offset() / 8;
    assert_eq!(file[floating_base], little);
    assert_eq!(file[floating_base + usize::from(Guest::R2.number())], big);
    assert_eq!(&linear[24..32], &little.to_le_bytes());
    assert_eq!(&linear[56..64], &big.to_be_bytes());
}

#[test]
fn memory_compare_answers_signed_less_equal_and_greater() {
    let bytes = emitted(|emission| {
        emission.emit_MemoryCompare(&carried::MemoryCompare {
            answer: integer(Guest::R0),
            lhs: integer(Guest::R1),
            rhs: integer(Guest::R2),
            count: integer(Guest::R3),
        })
    });
    let mut linear = [u8::default(); 64];
    linear[8..11].copy_from_slice(&[1, 2, 3]);
    linear[24..27].copy_from_slice(&[1, 2, 4]);

    let mut less = vec![u64::default(); register_file_bytes() / 8];
    less[usize::from(Guest::R1.number())] = 8;
    less[usize::from(Guest::R2.number())] = 24;
    less[usize::from(Guest::R3.number())] = 3;
    assert_eq!(ran(&bytes, &mut less, &mut linear), 0);
    assert_eq!(less[usize::from(Guest::R0.number())], u64::MAX);

    let mut equal = vec![u64::default(); register_file_bytes() / 8];
    equal[usize::from(Guest::R1.number())] = 8;
    equal[usize::from(Guest::R2.number())] = 8;
    equal[usize::from(Guest::R3.number())] = 3;
    assert_eq!(ran(&bytes, &mut equal, &mut linear), 0);
    assert_eq!(equal[usize::from(Guest::R0.number())], 0);

    let mut greater = vec![u64::default(); register_file_bytes() / 8];
    greater[usize::from(Guest::R1.number())] = 24;
    greater[usize::from(Guest::R2.number())] = 8;
    greater[usize::from(Guest::R3.number())] = 3;
    assert_eq!(ran(&bytes, &mut greater, &mut linear), 0);
    assert_eq!(greater[usize::from(Guest::R0.number())], 1);
}

#[test]
fn record_calls_preserve_the_link_register_and_propagate_traps() {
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
        .expect("an AArch64 emission that will not be created");
        emission.open(0).expect("the caller record will open");
        emission
            .emit_Call(&carried::Call { record: 1 })
            .expect("the ordinary call will emit");
        emission
            .emit_Call(&carried::Call { record: 2 })
            .expect("the trapping call will emit");
        emission
            .emit_Xadd64(&carried::Xadd64 {
                into: integer(Guest::R0),
                lhs: integer(Guest::R0),
                rhs: integer(Guest::R6),
            })
            .expect("the caller continuation will emit");
        emission
            .emit_Ret(&carried::Ret {})
            .expect("the caller return will emit");
        emission.close().expect("the caller record will close");

        emission.open(1).expect("the ordinary callee will open");
        let ordinary = emission.output().current_offset;
        emission
            .emit_Xadd64(&carried::Xadd64 {
                into: integer(Guest::R5),
                lhs: integer(Guest::R3),
                rhs: integer(Guest::R4),
            })
            .expect("the ordinary callee body will emit");
        emission
            .emit_Ret(&carried::Ret {})
            .expect("the ordinary callee return will emit");
        emission.close().expect("the ordinary callee will close");

        emission.open(2).expect("the trapping callee will open");
        let trapping = emission.output().current_offset;
        emission
            .emit_XDiv64U(&carried::XDiv64U {
                into: integer(Guest::R0),
                lhs: integer(Guest::R1),
                rhs: integer(Guest::R2),
            })
            .expect("the trapping callee body will emit");
        emission
            .emit_Ret(&carried::Ret {})
            .expect("the trapping callee return will emit");
        emission.close().expect("the trapping callee will close");

        let ordinary_transfer = emission.pending[0]
            .expect("the ordinary record call relocation")
            .transfer;
        let trapping_transfer = emission.pending[1]
            .expect("the trapping record call relocation")
            .transfer;
        emission
            .assembler
            .resolve(Resolved {
                transfer: ordinary_transfer,
                landing: ordinary,
            })
            .expect("the ordinary record call will link");
        emission
            .assembler
            .resolve(Resolved {
                transfer: trapping_transfer,
                landing: trapping,
            })
            .expect("the trapping record call will link");
        emission.output().current_offset
    };
    file[usize::from(Guest::R0.number())] = 7;
    file[usize::from(Guest::R1.number())] = 42;
    file[usize::from(Guest::R3.number())] = 10;
    file[usize::from(Guest::R4.number())] = 20;
    file[usize::from(Guest::R6.number())] = 100;
    let mut runtime_linear = [u8::default(); 64];
    assert_eq!(ran(&bytes[..written], &mut file, &mut runtime_linear), 1);
    assert_eq!(file[usize::from(Guest::R5.number())], 30);
    assert_eq!(file[usize::from(Guest::R0.number())], 7);
}

#[test]
fn guarded_integer_division_returns_the_trapped_status() {
    let bytes = emitted(|emission| {
        emission.emit_XDiv64U(&carried::XDiv64U {
            into: integer(Guest::R0),
            lhs: integer(Guest::R1),
            rhs: integer(Guest::R2),
        })
    });
    let mut file = vec![u64::default(); register_file_bytes() / 8];
    file[usize::from(Guest::R1.number())] = 42;
    let mut linear = [u8::default(); 64];
    assert_eq!(ran(&bytes, &mut file, &mut linear), 1);
}

#[test]
fn linked_data_addresses_keep_their_linear_memory_offset() {
    let bytes = emitted(|emission| {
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

#[test]
fn manifest_stubs_execute_after_their_adr_is_linked() {
    let length = stubbed(|emission| {
        emission.emit_manifest_length_stub(NativeManifestLengthStub {
            byte_length: 0xfedc_ba98,
        })
    });
    assert!(length.relocations.is_empty());
    let mut memory = VirtualMemory::anonymous(LENT)
        .expect("an executable AArch64 page that will not map");
    for (destination, source) in memory
        .as_mut_slice()
        .iter_mut()
        .zip(length.code.iter().copied())
    {
        *destination = MaybeUninit::new(source);
    }
    let executable = memory
        .into_executable()
        .expect("an AArch64 page that will not turn executable");
    let entered: extern "C" fn() -> u64 =
        // SAFETY: the stub is a complete nullary AArch64 function.
        unsafe { ::core::mem::transmute(executable.as_ptr()) };
    assert_eq!(entered(), 0xfedc_ba98);

    let mut pointer = stubbed(|emission| {
        emission.emit_manifest_pointer_stub(NativeManifestPointerStub {})
    });
    assert_eq!(pointer.relocations.len(), 2);
    assert_eq!(pointer.relocations[0].target, NativeStubTarget::Manifest);
    assert_eq!(pointer.relocations[1].target, NativeStubTarget::Manifest);
    let manifest = pointer.code.len().next_multiple_of(16);
    linked_address(
        &mut pointer.code,
        usize::try_from(pointer.relocations[0].offset)
            .expect("a manifest relocation offset"),
        usize::try_from(pointer.relocations[1].offset)
            .expect("a manifest relocation offset"),
        manifest,
    );
    let mut memory = VirtualMemory::anonymous(LENT)
        .expect("an executable AArch64 page that will not map");
    let room = memory.as_mut_slice();
    for (destination, source) in
        room.iter_mut().zip(pointer.code.iter().copied())
    {
        *destination = MaybeUninit::new(source);
    }
    room[manifest] = MaybeUninit::new(0xa5);
    let executable = memory
        .into_executable()
        .expect("an AArch64 page that will not turn executable");
    let entered: extern "C" fn() -> *const u8 =
        // SAFETY: the linked stub is a complete nullary AArch64 function.
        unsafe { ::core::mem::transmute(executable.as_ptr()) };
    let addressed = entered();
    // SAFETY: the returned pointer names the initialized byte appended to
    // the live executable mapping above.
    assert_eq!(unsafe { *addressed }, 0xa5);
}

#[test]
fn indirect_stub_binary_searches_its_linked_index() {
    let mut stub = stubbed(|emission| {
        emission.emit_indirect_stub(NativeIndirectStub { indexed_records: 2 })
    });
    assert_eq!(stub.relocations.len(), 2);
    assert_eq!(stub.relocations[0].target, NativeStubTarget::IndirectIndex);
    assert_eq!(stub.relocations[1].target, NativeStubTarget::IndirectIndex);
    let index = stub.code.len().next_multiple_of(16);
    linked_address(
        &mut stub.code,
        usize::try_from(stub.relocations[0].offset)
            .expect("an indirect relocation offset"),
        usize::try_from(stub.relocations[1].offset)
            .expect("an indirect relocation offset"),
        index,
    );
    let entries = [
        (3_u64, lower_indirect as *const () as usize as u64),
        (89_u64, upper_indirect as *const () as usize as u64),
    ];
    let mut memory = VirtualMemory::anonymous(LENT)
        .expect("an executable AArch64 page that will not map");
    let room = memory.as_mut_slice();
    for (destination, source) in room.iter_mut().zip(stub.code.iter().copied())
    {
        *destination = MaybeUninit::new(source);
    }
    let mut written = index;
    for (counter, address) in entries {
        for byte in counter
            .to_le_bytes()
            .into_iter()
            .chain(address.to_le_bytes())
        {
            room[written] = MaybeUninit::new(byte);
            written += 1;
        }
    }
    let executable = memory
        .into_executable()
        .expect("an AArch64 page that will not turn executable");
    let entered: extern "C" fn(u64) -> u64 =
        // SAFETY: the linked dispatcher is a complete unary AArch64
        // function and each index address names a matching C-ABI function.
        unsafe { ::core::mem::transmute(executable.as_ptr()) };
    assert_eq!(entered(3), 103);
    assert_eq!(entered(89), 1_089);
}

#[test]
fn lifecycle_stub_relocations_name_every_abi_dependency() {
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
            NativeStubTarget::LinearMemoryBase,
            NativeStubTarget::ThreadLocalResolver,
            NativeStubTarget::IntegerRegisterFile,
            NativeStubTarget::IntegerRegisterFile,
            NativeStubTarget::ThreadLocalResolver,
            NativeStubTarget::IndirectDispatcher,
            NativeStubTarget::IndirectDispatcher,
            NativeStubTarget::Record(7),
            NativeStubTarget::Record(11),
        ]
    );
}

#[test]
fn lifecycle_stub_enters_a_linked_record_with_its_native_abi() {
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
    let record = emitted(|emission| {
        emission.emit_Xone(&carried::Xone {
            into: integer(Guest::R0),
        })
    });
    while stub.code.len() % 16 != 0 {
        stub.code.extend_from_slice(&0xd503_201f_u32.to_le_bytes());
    }
    let record_offset = stub.code.len();
    stub.code.extend_from_slice(&record);
    let resolver_offset = stub.code.len();
    stub.code.extend_from_slice(&0xf940_0000_u32.to_le_bytes());
    stub.code.extend_from_slice(&0xd65f_03c0_u32.to_le_bytes());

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
                    .expect("a lifecycle relocation offset")
            })
            .collect::<Vec<_>>()
    };
    let linear_offsets = offsets(NativeStubTarget::LinearMemoryBase);
    let file_offsets = offsets(NativeStubTarget::IntegerRegisterFile);
    let dispatch_offsets = offsets(NativeStubTarget::IndirectDispatcher);
    let resolver_offsets = offsets(NativeStubTarget::ThreadLocalResolver);
    let record_offsets = offsets(NativeStubTarget::Record(11));
    linked_address(
        &mut stub.code,
        linear_offsets[0],
        linear_offsets[1],
        linear_descriptor,
    );
    linked_address(
        &mut stub.code,
        file_offsets[0],
        file_offsets[1],
        file_descriptor,
    );
    linked_address(
        &mut stub.code,
        dispatch_offsets[0],
        dispatch_offsets[1],
        resolver_offset,
    );
    for offset in resolver_offsets {
        linked_call(&mut stub.code, offset, resolver_offset);
    }
    linked_call(&mut stub.code, record_offsets[0], record_offset);

    let mut memory = VirtualMemory::anonymous(LENT)
        .expect("an executable AArch64 page that will not map");
    for (destination, source) in memory
        .as_mut_slice()
        .iter_mut()
        .zip(stub.code.iter().copied())
    {
        *destination = MaybeUninit::new(source);
    }
    let executable = memory
        .into_executable()
        .expect("an AArch64 page that will not turn executable");
    let entered: extern "C" fn(*mut u8) -> u32 =
        // SAFETY: every lifecycle relocation is linked to a matching local
        // entry, and the argument points inside the live linear allocation.
        unsafe { ::core::mem::transmute(executable.as_ptr()) };
    // SAFETY: twenty-four is inside `linear` and leaves the allocation live
    // throughout the entry.
    let input = unsafe { linear_pointer.add(24) };
    let answer = entered(input);
    assert_eq!(file[usize::from(Guest::R0.number())], 1);
    assert_eq!(file[usize::from(Guest::R30.number())], 48);
    assert_ne!(file[dispatch_slot], 0);
    assert_eq!(answer, 1);
}

#[test]
fn every_guest_register_name_fits_the_emission_fixture() {
    assert!(register_file_bytes() / 8 >= REGISTER_SET_WIDTH);
}

#[test]
fn indirect_records_own_distinct_private_slots() {
    let crate::private::tests::IndirectImage { bytes, callee } =
        crate::private::tests::indirect_image();
    let mut file = vec![0_u64; crate::file::register_file_bytes() / 8];
    let mut linear = [0_u8; 256];

    const WRAPPER: [u32; 8] = [
        0xa9be_53f3,
        0xf900_0bfe,
        0xaa00_03f3,
        0xaa01_03f4,
        0x9400_0004,
        0xf940_0bfe,
        0xa8c2_53f3,
        0xd65f_03c0,
    ];
    let mut memory = VirtualMemory::anonymous(LENT)
        .expect("an executable AArch64 page that will not map");
    let room = memory.as_mut_slice();
    let mut written = 0;
    for word in WRAPPER {
        for byte in word.to_le_bytes() {
            room[written] = MaybeUninit::new(byte);
            written += 1;
        }
    }
    for byte in bytes.iter().copied() {
        room[written] = MaybeUninit::new(byte);
        written += 1;
    }
    let executable = memory
        .into_executable()
        .expect("an AArch64 page that will not turn executable");
    let entered: extern "C" fn(*mut u64, *mut u8) -> u32 =
        // SAFETY: the mapping begins with a complete ABI wrapper, followed
        // by the emitted record that wrapper calls.
        unsafe { ::core::mem::transmute(executable.as_ptr()) };
    file[crate::NativeMachineOptions::default().indirect_dispatch_slot
        as usize] = (executable.as_ptr() as usize
        + WRAPPER.len() * ::core::mem::size_of::<u32>()
        + callee) as u64;
    let status = entered(file.as_mut_ptr(), linear.as_mut_ptr());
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
        let bytes = emitted(|emission| {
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

        const WRAPPER: [u32; 8] = [
            0xa9be_53f3,
            0xf900_0bfe,
            0xaa00_03f3,
            0xaa01_03f4,
            0x9400_0004,
            0xf940_0bfe,
            0xa8c2_53f3,
            0xd65f_03c0,
        ];
        let mut memory = VirtualMemory::anonymous(LENT)
            .expect("an executable AArch64 page that will not map");
        let room = memory.as_mut_slice();
        let mut written = 0;
        for word in WRAPPER {
            for byte in word.to_le_bytes() {
                room[written] = MaybeUninit::new(byte);
                written += 1;
            }
        }
        for byte in bytes.iter().copied() {
            room[written] = MaybeUninit::new(byte);
            written += 1;
        }
        let executable = memory
            .into_executable()
            .expect("an AArch64 page that will not turn executable");
        let entered: extern "C" fn(*mut u64, *mut u8) -> u32 =
        // SAFETY: the mapping begins with a complete ABI wrapper, followed
        // by the emitted record that wrapper calls.
        unsafe { ::core::mem::transmute(executable.as_ptr()) };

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
                let status = entered(file.as_mut_ptr(), linear.as_mut_ptr());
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
