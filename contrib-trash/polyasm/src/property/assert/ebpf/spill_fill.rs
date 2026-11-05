use core::{
    mem::MaybeUninit,
    polyasm::ebpf::{execute, execute_with, instruction},
};

use super::*;

/// Scalar and memory operations from `progs/verifier_spill_fill.c:14`.
/// The original accepts these address exits with privilege.
/// Here, scalar-exit rules make those paths negative; the scalar-return
/// companions preserve their input and memory boundaries as positive cases.
const _: () = {
    #[inline(never)]
    fn check_valid_spill_fill(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = core::mem::MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let slot = r10.wrapping_offset(-8);
        store64(slot, 0, address(context));
        let r2 =
            core::ptr::with_exposed_provenance::<u8>(offset(load64(slot, 0)));
        let r0 = r2;
        address(r0)
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn check_valid_spill_fill_scalar_return(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = core::mem::MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let slot = r10.wrapping_offset(-8);
        store64(slot, 0, address(context));
        let r2 =
            core::ptr::with_exposed_provenance::<u8>(offset(load64(slot, 0)));
        let r0 = r2;
        address(r0).wrapping_sub(address(context))
    }

    holds!(check_valid_spill_fill_scalar_return => [LinuxSafe, XDP]);

    breaks!(check_valid_spill_fill => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_spill_fill.c:32`.
const _: () = {
    #[inline(never)]
    fn valid_spill_fill_memory_word(context: &[u64; 24], mark: u32) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let slot = r6;
        let _r0 = slot;
        u64::from(mark)
    }

    holds!(valid_spill_fill_memory_word => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_spill_fill.c:121`.
const _: () = {
    #[inline(never)]
    fn check_corrupted_spill_fill(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(context));
        let r0: u64 = 0x23;
        store8(r10, -7, r0);
        let r0 = load64(r10, -8);
        load64(core::ptr::with_exposed_provenance(offset(r0)), 8)
    }

    breaks!(check_corrupted_spill_fill => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_spill_fill.c:144`.
const _: () = {
    #[inline(never)]
    fn check_corrupted_spill_fill_lsb(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(context));
        let r0: u64 = 0xcafe;
        store16(r10, -8, r0);
        load64(r10, -8)
    }

    #[inline(never)]
    fn check_corrupted_spill_fill_msb(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(context));
        let r0: u64 = 0x12345678;
        store32(r10, -4, r0);
        load64(r10, -8)
    }

    holds!(check_corrupted_spill_fill_lsb, check_corrupted_spill_fill_msb => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_spill_fill.c:174`.
const _: () = {
    #[inline(never)]
    fn scalar_offset_to_buffer_start_1(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r4 = u64::from(20_u32);
        store32(r10, -8, r4);
        let r4 = load32(r10, -8);
        let r0 = offset(r4);
        if r0 <= r3 {
            let _r0 = load32(r2, 0);
        }
        0
    }

    holds!(scalar_offset_to_buffer_start_1 => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_spill_fill.c:200`.
const _: () = {
    #[inline(never)]
    fn uninit_u32_from_the_stack() -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r4 = u64::from(20_u32);
        store32(r10, -8, r4);
        let _r4 = load32(r10, -4);
        0
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn uninit_u32_from_the_stack_initialized(upper: u32) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r4 = u64::from(20_u32);
        store32(r10, -8, r4);
        store32(r10, -4, u64::from(upper));
        let _r4 = load32(r10, -4);
        0
    }

    holds!(uninit_u32_from_the_stack_initialized => [LinuxSafe, XDP]);

    breaks!(uninit_u32_from_the_stack => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_spill_fill.c:218`.
const _: () = {
    #[inline(never)]
    fn u16_offset_to_buffer_start(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r4 = u64::from(20_u32);
        store32(r10, -8, r4);
        let r4 = load16(r10, -8);
        let r0 = offset(r4);
        if r0 <= r3 {
            let _r0 = load32(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn u64_offset_to_buffer_start(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r6 = u64::from(0_u32);
        let r7 = u64::from(20_u32);
        store32(r10, -4, r6);
        store32(r10, -8, r7);
        let r4 = load64(r10, -8);
        let r0 = offset(r4);
        if r0 <= r3 {
            let _r0 = load32(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn _6_offset_to_buffer_start(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r4 = u64::from(20_u32);
        store32(r10, -8, r4);
        let r4 = load16(r10, -6);
        let r0 = offset(r4);
        if r0 <= r3 {
            let _r0 = load32(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn addr_offset_to_buffer_start(packet: &[u8]) -> u64 {
        let range = packet.as_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r4 = u64::from(20_u32);
        store32(r10, -8, r4);
        store32(r10, -4, r4);
        let r4 = load32(r10, -4);
        let mut r0 = r2;
        r0 = r0.wrapping_add(offset(r4));
        'exit: {
            if r0 > r3 {
                break 'exit;
            }
            let _r0 = load32(r2, 0);
        }
        0
    }

    holds!(u16_offset_to_buffer_start => [LinuxSafe, XDP]);
    breaks!(u64_offset_to_buffer_start, _6_offset_to_buffer_start, addr_offset_to_buffer_start => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_spill_fill.c:335`.
const _: () = {
    #[inline(never)]
    fn scalar_offset_to_buffer_start_2(packet: &[u8], tstamp: u64) -> u64 {
        let mut r2 = packet.as_ptr();
        let r3 = packet.len();
        let r4 = tstamp;
        if r4 > 40 {
            return 0;
        }
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -8, r4);
        let r4 = load32(r10, -8);
        r2 = r2.wrapping_add(offset(r4));
        let r0 = r2;
        if offset(r4).wrapping_add(20) <= r3 {
            let _r0 = load32(r0, 0);
        }
        0
    }

    holds!(scalar_offset_to_buffer_start_2 => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:370`, `and_then_at_fp_8` ("Spill a u32
/// scalar at fp-4 and then at fp-8"): `w4 = 4321` stored at `r10 - 4` and at
/// `r10 - 8`, then the 8-byte fill at `r10 - 8`. `SEC("tc") __success
/// __retval(0)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn and_then_at_fp_8() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r4 = u64::from(4321_u32);
        store32(r10, -4, r4);
        store32(r10, -8, r4);
        let _r4 = load64(r10, -8);
        0
    }

    holds!(and_then_at_fp_8 => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_spill_fill.c:385`.
const _: () = {
    #[inline(never)]
    fn spill_32bit_of_64bit_fail(context: &[u32; 6], random: u64) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r6 = context;
        let mut r0 = random;
        r0 &= 0x8;
        let mut r1 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        r1 <<= 32;
        r1 = r1.wrapping_add(r0);
        let _r2 = r1;
        store32(r10, -8, r1);
        let r2 = load32(r10, -8);
        let r3: u64 = 0;
        'l0: {
            if r2 != r3 {
                break 'l0;
            }
        }
        r1 >>= 32;
        r6 = r6.wrapping_add(offset(r1));
        load32(r6, 0)
    }

    #[inline(never)]
    fn spill_16bit_of_32bit_fail(context: &[u32; 6], random: u64) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r6 = context;
        let mut r0 = random;
        r0 &= 0x8;
        let mut r1 = u64::from(0xffff0000_u32);
        r1 = r1.wrapping_add(r0);
        let _r2 = r1;
        store16(r10, -8, r1);
        let r2 = load16(r10, -8);
        let r3: u64 = 0;
        'l0: {
            if r2 != r3 {
                break 'l0;
            }
        }
        r1 >>= 16;
        r6 = r6.wrapping_add(offset(r1));
        load32(r6, 0)
    }

    #[inline(never)]
    fn fill_32bit_after_spill_64bit_clear_id(
        context: &[u32; 6],
        random: u64,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r6 = context;
        let mut r0 = random;
        r0 &= 0x8;
        let mut r1 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        r1 <<= 32;
        r1 = r1.wrapping_add(r0);
        store64(r10, -8, r1);
        let r2 = load32(r10, -8);
        let r3: u64 = 0;
        'l0: {
            if r2 != r3 {
                break 'l0;
            }
        }
        r1 >>= 32;
        r6 = r6.wrapping_add(offset(r1));
        load32(r6, 0)
    }

    breaks!(spill_32bit_of_64bit_fail, spill_16bit_of_32bit_fail, fill_32bit_after_spill_64bit_clear_id => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:464`, `spill_subregs_preserve_stack_zero`:
/// the stores of 0 (`BPF_ST_MEM` at `r10 - 1`, `r10 - 10`, `r10 - 18`) and
/// of a random `r0` at 1, 2 and 4 bytes leave the zero, unknown and unwritten
/// bytes the log lists (`__msg("fp-8=0m??scalar()")`,
/// `__msg("fp-16=00mm??scalar()")`, `__msg("fp-24=00mm???scalar()")`), and
/// the program returns 0. `SEC("raw_tp") __log_level(2) __success`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn spill_subregs_preserve_stack_zero(random: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let r0 = random;
        store8(r10, -1, 0);
        store8(r10, -2, r0);
        store32(r10, -8, r0);
        store16(r10, -10, 0);
        store16(r10, -12, r0);
        store16(r10, -16, r0);
        store16(r10, -18, 0);
        store16(r10, -20, r0);
        store8(r10, -24, r0);
        0
    }

    holds!(spill_subregs_preserve_stack_zero => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:505` to `:637`,
/// `partial_stack_load_preserves_zeros`,
/// `partial_stack_load_preserves_partial_zeros` and
/// `stack_load_preserves_mixed_zero_and_zero_spill`: the 1-byte global
/// `single_byte_buf` (`.data.single_byte_buf`) moves by each narrow or full
/// load from the frame slots the program fills with 0 (`BPF_ST_MEM` of 0
/// at 8 or 4 bytes, the spill of `r0 = 0` at 8 or 4 bytes), and the byte
/// store at the moved pointer stays inside the global since every load
/// answers 0 (`__msg("6: (71) r2 = *(u8 *)(r10 -1)          ; R2=0 R10=fp0
/// fp-8=0")`, `__msg("R2=0")` and the other lines of the log). `SEC("raw_tp")
/// __log_level(2) __success`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn partial_stack_load_preserves_zeros(
        single_byte_buf: &mut [u8; 1],
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        store64(r10, -8, 0);
        let r0: u64 = 0;
        store64(r10, -16, r0);
        let buffer = single_byte_buf.as_mut_ptr();
        let r2 = load8(r10, -1);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load8(r10, -9);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load16(r10, -2);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load16(r10, -10);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load32(r10, -4);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load32(r10, -12);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load64(r10, -8);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load64(r10, -16);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        0
    }

    #[inline(never)]
    fn partial_stack_load_preserves_partial_zeros(
        single_byte_buf: &mut [u8; 1],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -4, 0);
        let buffer = single_byte_buf.as_mut_ptr();
        let r2 = load8(r10, -1);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load16(r10, -2);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load32(r10, -4);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        0
    }

    #[inline(never)]
    fn stack_load_preserves_mixed_zero_and_zero_spill(
        single_byte_buf: &mut [u8; 1],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -4, 0);
        let r0: u64 = 0;
        store32(r10, -8, r0);
        let buffer = single_byte_buf.as_mut_ptr();
        let r2 = load64(r10, -8);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        0
    }

    holds!(partial_stack_load_preserves_zeros, partial_stack_load_preserves_partial_zeros, stack_load_preserves_mixed_zero_and_zero_spill => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:665` and `:742`,
/// `stack_load_preserves_const_precision` and
/// `stack_load_preserves_const_precision_subreg`: the 2-byte global
/// `two_byte_buf` moves by the fill of the constant 1 the program stores
/// with `BPF_ST_MEM` at `r10 - 8` and spills from `r0 = 1` at `r10 - 16`
/// (8-byte stores and reloads in the first program, 4-byte stores and reloads
/// in the subregister program), and the byte store lands on its second byte
/// (`__msg("10: R1=map_value(map=.data.two_byte_,ks=4,vs=2,imm=1) R2=1")`
/// and the precision lines of the log). `SEC("raw_tp") __log_level(2)
/// __flag(BPF_F_TEST_STATE_FREQ) __success`: the kernel loads both
/// programs.
/// The subregister original returns 0 after its two byte stores. The
/// companion with wider reads preserves the two extra load64 operations.
const _: () = {
    #[inline(never)]
    fn stack_load_preserves_const_precision(two_byte_buf: &mut [u8; 2]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        store64(r10, -8, 1);
        let r0: u64 = 1;
        store64(r10, -16, r0);
        let buffer = two_byte_buf.as_mut_ptr();
        let r2 = load64(r10, -8);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load64(r10, -16);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        0
    }

    #[inline(never)]
    fn stack_load_preserves_const_precision_subreg(
        two_byte_buf: &mut [u8; 2],
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        store32(r10, -8, 1);
        let r0: u64 = 1;
        store32(r10, -16, r0);
        let buffer = two_byte_buf.as_mut_ptr();
        let r2 = load32(r10, -8);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load32(r10, -16);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        0
    }

    // Both wide reads include the four unwritten upper bytes of their slots.
    #[inline(never)]
    fn stack_load_preserves_const_precision_subreg_wide_read(
        two_byte_buf: &mut [u8; 2],
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        store32(r10, -8, 1);
        let r0: u64 = 1;
        store32(r10, -16, r0);
        let buffer = two_byte_buf.as_mut_ptr();
        let r2 = load32(r10, -8);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load32(r10, -16);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let _r2 = load64(r10, -8);
        let _r2 = load64(r10, -16);
        0
    }

    holds!(stack_load_preserves_const_precision, stack_load_preserves_const_precision_subreg => [LinuxSafe, XDP]);
    breaks!(stack_load_preserves_const_precision_subreg_wide_read => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:819` to `:1041`, the ranges and identities
/// the kernel keeps through a spill ("32-bit spilled reg range should be
/// tracked", "64-bit spill of 64-bit reg should assign ID", "32-bit spill of
/// 32-bit reg ...", "16-bit spill of 16-bit reg ...", "8-bit spill of 8-bit
/// reg ...", "spill unbounded reg, then range check src", "32-bit fill after
/// 64-bit spill", "32-bit fill after 64-bit spill of 32-bit value should
/// preserve ID"): each fill keeps the range or the identity of the register
/// it copies, so the load through the unwritten `r9` stands on a dead
/// path. `SEC("xdp") __success __retval(0)`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn spill_32bit_range_track(time: u64) -> u64 {
        const PROGRAM: [u64; 9] = [
            0x0000_ffff_0000_0057,
            0x0000_0000_0000_01bf,
            0x0000_0000_fff8_0a63,
            0x0000_0001_0003_00a5,
            0x0000_0000_fff8_a161,
            0x0000_0001_0001_0135,
            0x0000_0000_0000_9079,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 9, 0>(&PROGRAM, time, &[])
    }

    #[inline(never)]
    fn spill_64bit_of_64bit_ok(random: u64) -> u64 {
        const PROGRAM: [u64; 11] = [
            0x8000_0000_0000_0057,
            0x0000_0020_0000_0067,
            0x0000_0000_fff8_0a7b,
            0x0000_0000_fff8_a179,
            0x0000_0000_0000_02b7,
            0x0000_0000_0003_215d,
            0x0000_0000_0002_201d,
            0x0000_0000_0000_9079,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 11, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn spill_32bit_of_32bit_ok(random: u32) -> u64 {
        const PROGRAM: [u64; 10] = [
            0x8000_0000_0000_0054,
            0x0000_0000_fff8_0a63,
            0x0000_0000_fff8_a161,
            0x0000_0000_0000_02b7,
            0x0000_0000_0003_215d,
            0x0000_0000_0002_201d,
            0x0000_0000_0000_9079,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 10, 0>(&PROGRAM, u64::from(random), &[])
    }

    #[inline(never)]
    fn spill_16bit_of_16bit_ok(random: u64) -> u64 {
        const PROGRAM: [u64; 10] = [
            0x0000_8000_0000_0057,
            0x0000_0000_fff8_0a6b,
            0x0000_0000_fff8_a169,
            0x0000_0000_0000_02b7,
            0x0000_0000_0003_215d,
            0x0000_0000_0002_201d,
            0x0000_0000_0000_9079,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 10, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn spill_8bit_of_8bit_ok(random: u64) -> u64 {
        const PROGRAM: [u64; 10] = [
            0x0000_0080_0000_0057,
            0x0000_0000_fff8_0a73,
            0x0000_0000_fff8_a171,
            0x0000_0000_0000_02b7,
            0x0000_0000_0003_215d,
            0x0000_0000_0002_201d,
            0x0000_0000_0000_9079,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 10, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn spill_unbounded(random: u64) -> u64 {
        const PROGRAM: [u64; 7] = [
            0x0000_0000_fff8_0a7b,
            0x0000_0010_0003_0025,
            0x0000_0000_fff8_a079,
            0x0000_0010_0001_00b5,
            0x0000_0000_0000_9079,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 7, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn fill_32bit_after_spill_64bit(random: u64) -> u64 {
        const PROGRAM: [u64; 6] = [
            0x0000_0020_0000_0067,
            0x0000_0000_fff8_0a7b,
            0x0000_0000_fff8_a061,
            0x0000_0000_0001_0015,
            0x0000_0000_0000_9079,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 6, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn fill_32bit_after_spill_64bit_preserve_id(random: u32) -> u64 {
        const PROGRAM: [u64; 10] = [
            0xffff_ffff_0000_0054,
            0x0000_0000_fff8_0a7b,
            0x0000_0000_fff8_a161,
            0x0000_0000_0000_02b7,
            0x0000_0000_0003_215d,
            0x0000_0000_0002_201d,
            0x0000_0000_0000_9079,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 10, 0>(&PROGRAM, u64::from(random), &[])
    }

    holds!(spill_32bit_range_track, spill_64bit_of_64bit_ok, spill_32bit_of_32bit_ok, spill_16bit_of_16bit_ok, spill_8bit_of_8bit_ok, spill_unbounded, fill_32bit_after_spill_64bit, fill_32bit_after_spill_64bit_preserve_id => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_spill_fill.c:1124`.
const _: () = {
    #[inline(never)]
    fn old_imprecise_scalar_vs_cur_stack_misc(time_1: u64, time_2: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = time_1;
        if r0 == 0 {
            r0 = time_2;
            store16(r10, -8, r0);
            store16(r10, -4, r0);
        } else {
            r0 = 42;
            store64(r10, -8, r0);
        }
        let _r1 = load64(r10, -8);
        r0
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn old_imprecise_scalar_vs_cur_stack_misc_initialized(
        time_1: u64,
        time_2: u64,
        initial: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = time_1;
        if r0 == 0 {
            r0 = time_2;
            store16(r10, -8, r0);
            store16(r10, -4, r0);
            store16(r10, -6, initial >> 16);
            store16(r10, -2, initial >> 48);
        } else {
            r0 = 42;
            store64(r10, -8, r0);
        }
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn old_precise_scalar_vs_cur_stack_misc(time_1: u64, time_2: u64) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = time_1;
        if r0 == 0 {
            r0 = time_2;
            store64(r10, -8, r0);
            store32(r10, -4, r0);
        } else {
            r0 = 42;
            store64(r10, -8, r0);
        }
        let r1 = load64(r10, -8);
        'next: {
            if r1 == 42 {
                break 'next;
            }
        }
        r0
    }

    #[inline(never)]
    fn old_stack_misc_vs_cur_scalar(time_1: u64, time_2: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = time_1;
        if r0 == 0 {
            r0 = 42;
            store64(r10, -8, r0);
        } else {
            r0 = time_2;
            store16(r10, -8, r0);
            store16(r10, -4, r0);
        }
        load64(r10, -8)
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn old_stack_misc_vs_cur_scalar_initialized(
        time_1: u64,
        time_2: u64,
        initial: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = time_1;
        if r0 == 0 {
            r0 = 42;
            store64(r10, -8, r0);
        } else {
            r0 = time_2;
            store16(r10, -8, r0);
            store16(r10, -4, r0);
            store16(r10, -6, initial >> 16);
            store16(r10, -2, initial >> 48);
        }
        load64(r10, -8)
    }

    #[inline(never)]
    fn old_stack_misc_vs_cur_ctx_ptr(
        context: &[u64; 24],
        time_1: u64,
        time_2: u64,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r9 = context;
        let mut r0 = time_1;
        if r0 == 0 {
            store64(r10, -8, address(r9));
        } else {
            r0 = time_2;
            store64(r10, -8, r0);
            store32(r10, -4, r0);
        }
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn old_imprecise_scalar32_vs_cur_stack_misc(
        time_1: u64,
        time_2: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = time_1;
        if r0 == 0 {
            r0 = time_2;
            store16(r10, -8, r0);
            store16(r10, -6, r0);
        } else {
            r0 = 42;
            store32(r10, -8, r0);
        }
        let _r1 = load64(r10, -8);
        r0
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn old_imprecise_scalar32_vs_cur_stack_misc_initialized(
        time_1: u64,
        time_2: u64,
        upper: u32,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        store32(r10, -4, u64::from(upper));
        let mut r0 = time_1;
        if r0 == 0 {
            r0 = time_2;
            store16(r10, -8, r0);
            store16(r10, -6, r0);
        } else {
            r0 = 42;
            store32(r10, -8, r0);
        }
        let _r1 = load64(r10, -8);
        r0
    }

    holds!(old_imprecise_scalar_vs_cur_stack_misc_initialized, old_precise_scalar_vs_cur_stack_misc, old_stack_misc_vs_cur_scalar_initialized, old_imprecise_scalar32_vs_cur_stack_misc_initialized => [LinuxSafe, XDP]);
    holds!(old_stack_misc_vs_cur_ctx_ptr => [LinuxSafe, XDP]);

    breaks!(old_imprecise_scalar_vs_cur_stack_misc => [LinuxSafe, XDP]);

    breaks!(old_stack_misc_vs_cur_scalar => [LinuxSafe, XDP]);

    breaks!(old_imprecise_scalar32_vs_cur_stack_misc => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_spill_fill.c:1275`.
const _: () = {
    #[inline(never)]
    fn stack_noperfmon_reject_invalid_read() -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r2: u64 = 1;
        let r6 = r10.wrapping_offset(-8);
        store8(r6, 0, r2);
        let _r2 = load64(r6, 0);
        0
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn stack_noperfmon_reject_invalid_read_initialized(initial: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        store64(r10, -8, initial);
        let r2: u64 = 1;
        let r6 = r10.wrapping_offset(-8);
        store8(r6, 0, r2);
        let _r2 = load64(r6, 0);
        0
    }

    #[inline(never)]
    fn stack_noperfmon_spill_32bit_onto_64bit_slot() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        store32(r10, -8, r0);
        r0
    }

    holds!(stack_noperfmon_reject_invalid_read_initialized, stack_noperfmon_spill_32bit_onto_64bit_slot => [LinuxSafe, XDP]);

    breaks!(stack_noperfmon_reject_invalid_read => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:1347`, `var_off_write_over_scalar_spill`:
/// `r7 = 0xdeadbeef00000000 ll` spilled at `r10 - 16`, a 4-byte store of 0
/// at `r10 + (ktime & 4) - 12`, then the 4-byte fill at `r10 - 16`.
/// `SEC("raw_tp") __success`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn var_off_write_over_scalar_spill(time: u64) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r0 = time;
        let mut r6 = r0;
        r6 &= 4;
        let r7: u64 = 0xdeadbeef00000000;
        store64(r10, -16, r7);
        let mut r8 = r10;
        r8 = r8.wrapping_add(offset(r6));
        r8 = r8.wrapping_offset(-12);
        let r9: u64 = 0;
        store32(r8, 0, r9);
        let _r0 = load32(r10, -16);
        0
    }

    holds!(var_off_write_over_scalar_spill => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_spill_fill.c:1388`.
const _: () = {
    #[inline(never)]
    fn partial_fill_from_cleaned_pointer_spill(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(context));
        load32(r10, -4)
    }

    breaks!(partial_fill_from_cleaned_pointer_spill => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c`, `imprecise_scalar_spill_half_dead` on
/// Linux master: `r6` holds 0 or 100500 after comparing the scalar input
/// with 42. Two `goto +0` checkpoints surround the spill at `r10 - 8`,
/// followed by a 4-byte refill at `r10 - 4` and a byte read through the
/// resulting offset into the one-byte input. Flags 8 retain the checkpoints;
/// Linux opens the dead high half's range and rejects the buffer access.
/// The runtime high half is zero on both branches. The Rust companion keeps
/// the memory operations, and the masked instruction companion adds an
/// explicit `AND64 r7, 0` after the refill to close the offset range.
const _: () = {
    #[inline(never)]
    fn imprecise_scalar_spill_half_dead(
        single_byte_buf: &[u8; 1],
        random: u64,
    ) -> u64 {
        const PROGRAM: [u64; 13] = [
            instruction(0x25, 0, 0, 2, 42),
            instruction(0xb7, 6, 0, 0, 0),
            instruction(0x05, 0, 0, 1, 0),
            instruction(0xb7, 6, 0, 0, 100500),
            instruction(0x05, 0, 0, 0, 0),
            instruction(0x7b, 10, 6, -8, 0),
            instruction(0x05, 0, 0, 0, 0),
            instruction(0x61, 7, 10, -4, 0),
            instruction(0x18, 1, 2, 0, 0),
            instruction(0, 0, 0, 0, 0),
            instruction(0x0f, 1, 7, 0, 0),
            instruction(0x71, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute_with::<8, 13, 1>(&PROGRAM, random, single_byte_buf)
    }

    #[inline(never)]
    fn imprecise_scalar_spill_half_dead_rust(
        single_byte_buf: &[u8; 1],
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0 = random;
        let r6: u64 = if r0 > 42 { 100500 } else { 0 };
        store64(r10, -8, r6);
        let r7 = load32(r10, -4);
        let mut r1 = single_byte_buf.as_ptr();
        r1 = r1.wrapping_add(offset(r7));
        load8(r1, 0)
    }

    #[inline(never)]
    fn imprecise_scalar_spill_half_dead_masked(
        single_byte_buf: &[u8; 1],
        random: u64,
    ) -> u64 {
        const PROGRAM: [u64; 14] = [
            instruction(0x25, 0, 0, 2, 42),
            instruction(0xb7, 6, 0, 0, 0),
            instruction(0x05, 0, 0, 1, 0),
            instruction(0xb7, 6, 0, 0, 100500),
            instruction(0x05, 0, 0, 0, 0),
            instruction(0x7b, 10, 6, -8, 0),
            instruction(0x05, 0, 0, 0, 0),
            instruction(0x61, 7, 10, -4, 0),
            instruction(0x57, 7, 0, 0, 0),
            instruction(0x18, 1, 2, 0, 0),
            instruction(0, 0, 0, 0, 0),
            instruction(0x0f, 1, 7, 0, 0),
            instruction(0x71, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute_with::<8, 14, 1>(&PROGRAM, random, single_byte_buf)
    }

    holds!(imprecise_scalar_spill_half_dead => [EBPF]);
    holds!(imprecise_scalar_spill_half_dead_rust => [LinuxSafe, XDP]);
    holds!(imprecise_scalar_spill_half_dead_masked => [EBPF, LinuxSafe, XDP]);
    breaks!(imprecise_scalar_spill_half_dead => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_spill_fill.c:1447`.
const _: () = {
    #[inline(never)]
    fn spill_fill_ptr_to_tp_buffer(buffer: &mut [u8; 8]) -> u64 {
        let r6 = buffer.as_mut_ptr();
        let slot = r6;
        let r7 = slot;
        let r0: u64 = 0;
        store64(r7, 0, r0);
        0
    }

    holds!(spill_fill_ptr_to_tp_buffer => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_value_adj_spill.c:17`.
/// The original accepts these address exits with privilege.
/// Here, scalar-exit rules make those paths negative; the scalar-return
/// companions preserve their input and memory boundaries as positive cases.
const _: () = {
    #[inline(never)]
    fn is_preserved_across_register_spilling(
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        let r1: u64 = 42;
        store64(r0, 0, r1);
        let mut frame = core::mem::MaybeUninit::<[u8; 184]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(184);
        let slot = r10.wrapping_offset(-184);
        store64(slot, 0, address(r0));
        let r3 = core::ptr::with_exposed_provenance_mut::<u8>(offset(load64(
            slot, 0,
        )));
        let r1: u64 = 42;
        store64(r3, 0, r1);
        address(r0)
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn is_preserved_across_register_spilling_scalar_return(
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        let r1: u64 = 42;
        store64(r0, 0, r1);
        let mut frame = core::mem::MaybeUninit::<[u8; 184]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(184);
        let slot = r10.wrapping_offset(-184);
        store64(slot, 0, address(r0));
        let r3 = core::ptr::with_exposed_provenance_mut::<u8>(offset(load64(
            slot, 0,
        )));
        let r1: u64 = 42;
        store64(r3, 0, r1);
        r1
    }

    #[inline(never)]
    fn is_marked_on_register_spilling(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let mut frame = core::mem::MaybeUninit::<[u8; 152]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(152);
        let slot = r10.wrapping_offset(-152);
        store64(slot, 0, address(r0));
        if r0.is_null() {
            return 0;
        }
        let r3 = core::ptr::with_exposed_provenance_mut::<u8>(offset(load64(
            slot, 0,
        )));
        let r1: u64 = 42;
        store64(r3, 0, r1);
        address(r0)
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn is_marked_on_register_spilling_scalar_return(
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let mut frame = core::mem::MaybeUninit::<[u8; 152]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(152);
        let slot = r10.wrapping_offset(-152);
        store64(slot, 0, address(r0));
        if r0.is_null() {
            return 0;
        }
        let r3 = core::ptr::with_exposed_provenance_mut::<u8>(offset(load64(
            slot, 0,
        )));
        let r1: u64 = 42;
        store64(r3, 0, r1);
        r1
    }

    holds!(is_preserved_across_register_spilling_scalar_return => [LinuxSafe, XDP]);
    holds!(is_marked_on_register_spilling_scalar_return => [LinuxSafe, XDP]);

    breaks!(is_preserved_across_register_spilling => [LinuxSafe, XDP]);

    breaks!(is_marked_on_register_spilling => [LinuxSafe, XDP]);
};

/// `verifier/bpf_st_mem.c:1` to `:62`: store and reload 42, then add
/// -42; sum zero bytes at stack offsets -8, -4 and -1; write a zero byte
/// at the scalar-selected offset and return the byte at -20. Each function
/// returns its computed scalar value.
const _: () = {
    #[inline(never)]
    fn bpf_st_mem_stack_imm_non_zero() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 42);
        let mut r0 = load64(r10, -8);
        r0 = r0.wrapping_add(i64::from(-42_i32).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn bpf_st_mem_stack_imm_zero() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r0: u64 = 0;
        let r1 = load8(r10, -8);
        r0 = r0.wrapping_add(r1);
        let r1 = load8(r10, -4);
        r0 = r0.wrapping_add(r1);
        let r1 = load8(r10, -1);
        r0 = r0.wrapping_add(r1);
        r0
    }

    #[inline(never)]
    fn bpf_st_mem_stack_imm_zero_variable_offset(random: u64) -> u64 {
        let mut frame = [0_u8; 32];
        let r10: u64 = 32;
        let index = offset(r10.wrapping_sub(16));
        frame[index..index + 8].copy_from_slice(&0_u64.to_le_bytes());
        let index = offset(r10.wrapping_sub(24));
        frame[index..index + 8].copy_from_slice(&0_u64.to_le_bytes());
        let mut r0 = random;
        if r0 > 16 {
            return 0;
        }
        r0 = r0.wrapping_sub(32);
        r0 = r0.wrapping_add(r10);
        frame[offset(r0)] = 0;
        let r0 = u64::from(frame[offset(r10.wrapping_sub(20))]);
        r0
    }

    holds!(bpf_st_mem_stack_imm_non_zero, bpf_st_mem_stack_imm_zero, bpf_st_mem_stack_imm_zero_variable_offset => [LinuxSafe, XDP]);
};

/// `verifier/bpf_st_mem.c:63`: store sign-extended -44 at stack offset -8
/// and reload all eight bytes. A negative value returns 0; the other branch
/// returns the full-width representation of -1.
const _: () = {
    #[inline(never)]
    fn bpf_st_mem_stack_imm_sign() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, i64::from(-44_i32).cast_unsigned());
        let r0 = load64(r10, -8);
        if r0.cast_signed() < 0 {
            return 0;
        }
        (-1_i64).cast_unsigned()
    }

    holds!(bpf_st_mem_stack_imm_sign => [LinuxSafe, XDP]);
};

/// `verifier/basic_stx_ldx.c:1` to `:46`, "invalid src register in STX",
/// "invalid dst register in STX", "invalid dst register in ST", "invalid
/// src register in LDX", "invalid dst register in LDX": a store or load
/// names register 15, 14, 12 or 11, past the eleven registers `r0` to
/// `r10`. `.errstr = "R15 is invalid"`, `"R14 is invalid"`, `"R12 is
/// invalid"`, `"R11 is invalid"`, `.result = REJECT`: the kernel ends each
/// load for both loaders.
const _: () = {
    #[inline(never)]
    fn invalid_src_register_in_stx() -> u64 {
        const PROGRAM: [u64; 2] = [
            instruction(0x73, 10, 15, -1, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn invalid_dst_register_in_stx() -> u64 {
        const PROGRAM: [u64; 2] = [
            instruction(0x73, 14, 10, -1, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn invalid_dst_register_in_st() -> u64 {
        const PROGRAM: [u64; 2] = [
            instruction(0x72, 14, 0, -1, -1),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn invalid_src_register_in_ldx() -> u64 {
        const PROGRAM: [u64; 2] = [
            instruction(0x71, 0, 12, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn invalid_dst_register_in_ldx() -> u64 {
        const PROGRAM: [u64; 2] = [
            instruction(0x71, 11, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    breaks!(invalid_src_register_in_stx, invalid_dst_register_in_stx, invalid_dst_register_in_st, invalid_src_register_in_ldx, invalid_dst_register_in_ldx => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_unpriv.c:257`.
const _: () = {
    #[inline(never)]
    fn mangle_pointer_on_stack_1() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r10));
        let r0: u64 = 0;
        store32(r10, -8, r0);
        0
    }

    #[inline(never)]
    fn mangle_pointer_on_stack_2() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r10));
        let r0: u64 = 0;
        store8(r10, -1, r0);
        0
    }

    #[inline(never)]
    fn from_stack_in_small_chunks() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r10));
        let _r0 = load32(r10, -8);
        0
    }

    holds!(mangle_pointer_on_stack_1, mangle_pointer_on_stack_2 => [LinuxSafe, XDP]);
    breaks!(from_stack_in_small_chunks => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_unpriv.c:314`.
const _: () = {
    use core::ptr;
    #[inline(never)]
    fn spill_fill_of_ctx(context: &[u64; 24]) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let slot = context;
        let _r1 = slot;
        0
    }

    holds!(spill_fill_of_ctx => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_unpriv.c:632`.
const _: () = {
    #[inline(never)]
    fn partial_copy_of_pointer() -> u64 {
        let frame = [0_u8; 0];
        let r10 = frame.as_ptr();
        let _w1 = low32(address(r10));
        0
    }

    holds!(partial_copy_of_pointer => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_unpriv.c:695`.
const _: () = {
    #[inline(never)]
    fn write_into_frame_pointer(context: &[u64; 24]) -> u64 {
        const PROGRAM: [u64; 5] = [
            instruction(0x18, 1, 2, 0, 0),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0xbf, 10, 1, 0, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        // SAFETY: the borrowed array holds 192 initialized bytes.
        let bytes =
            unsafe { &*core::ptr::from_ref(context).cast::<[u8; 192]>() };
        execute_with::<0, 5, 192>(&PROGRAM, 0, bytes)
    }

    #[inline(never)]
    fn spill_fill_frame_pointer() -> u64 {
        const PROGRAM: [u64; 6] = [
            instruction(0xbf, 6, 10, 0, 0),
            instruction(0x07, 6, 0, 0, -8),
            instruction(0x7b, 6, 10, 0, 0),
            instruction(0x79, 10, 6, 0, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn spill_fill_frame_pointer_to_register() -> u64 {
        const PROGRAM: [u64; 6] = [
            instruction(0xbf, 6, 10, 0, 0),
            instruction(0x07, 6, 0, 0, -8),
            instruction(0x7b, 6, 10, 0, 0),
            instruction(0x79, 7, 6, 0, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0);
        result
    }

    holds!(spill_fill_frame_pointer_to_register => [EBPF, LinuxSafe, XDP]);
    breaks!(write_into_frame_pointer, spill_fill_frame_pointer => [LinuxSafe, XDP]);
};
