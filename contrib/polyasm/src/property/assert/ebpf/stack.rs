use core::polyasm::ebpf::{execute, instruction};

use core::mem::MaybeUninit;

use super::*;

/// Scalar and memory operations from `progs/verifier_basic_stack.c:15`.
const _: () = {
    #[inline(never)]
    fn stack_out_of_bounds() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, 8, r1);
        0
    }

    breaks!(stack_out_of_bounds => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_basic_stack.c:28`.
const _: () = {
    #[inline(never)]
    fn uninitialized_stack2() -> u64 {
        let frame = MaybeUninit::<[u8; 8]>::uninit();
        let r2 = frame.as_ptr().cast::<u8>().wrapping_add(8);
        load64(r2, -8)
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn uninitialized_stack2_initialized(initial: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r2 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        store64(r2, -8, initial);
        load64(r2, -8)
    }

    holds!(uninitialized_stack2_initialized => [LinuxSafe, XDP]);

    breaks!(uninitialized_stack2 => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_basic_stack.c:61`.
const _: () = {
    #[inline(never)]
    fn invalid_fp_arithmetic() -> u64 {
        const PROGRAM: [u64; 5] = [
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0xbf, 1, 10, 0, 0),
            instruction(0x17, 1, 0, 0, 8),
            instruction(0x7b, 1, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0);
        result
    }

    #[inline(never)]
    fn non_invalid_fp_arithmetic() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        r0
    }

    #[inline(never)]
    fn non_invalid_fp_arithmetic_instructions() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x7b, 10, 0, -8, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0);
        result
    }

    holds!(non_invalid_fp_arithmetic => [LinuxSafe, XDP]);
    holds!(invalid_fp_arithmetic => [EBPF]);
    holds!(non_invalid_fp_arithmetic_instructions => [EBPF, LinuxSafe, XDP]);
    breaks!(invalid_fp_arithmetic => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_basic_stack.c:89`.
const _: () = {
    #[inline(never)]
    fn misaligned_read_from_stack() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xbf, 2, 10, 0, 0),
            instruction(0x79, 0, 2, -4, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    breaks!(misaligned_read_from_stack => [LinuxSafe, XDP]);
};

/// `progs/verifier_basic_stack.c:102`, `stack_ptr_arith_preserves_frameno`
/// ("stack pointer arithmetic preserves frame number"): the local function
/// spills the input pointer `r1` at its own `r10 - 8`, overwrites the
/// slot with the scalar `r2 = 0` through `r6 = -8 + r10`, and stores through
/// the fill `r7`, a scalar. `__failure __msg("R7 invalid mem access
/// 'scalar'")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn stack_ptr_arith_preserves_frameno_subprog(
        r1: *mut u8,
        r2: u64,
        r3: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r1));
        let r6 = r10.wrapping_offset(-8);
        store64(r6, 0, r2);
        let r7 = load64(r10, -8);
        let r7 = core::ptr::with_exposed_provenance_mut::<u8>(offset(r7));
        store64(r7, 0, r3);
        0
    }

    #[inline(never)]
    fn stack_ptr_arith_preserves_frameno(value: Option<&mut [u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r1 = value.as_mut_ptr();
        stack_ptr_arith_preserves_frameno_subprog(r1, 0, 0);
        0
    }

    breaks!(stack_ptr_arith_preserves_frameno => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from
/// `progs/verifier_direct_stack_access_wraparound.c:8`.
const _: () = {
    #[inline(never)]
    fn with_32_bit_wraparound_test1() -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add(0x7fffffff);
        r1 = r1.wrapping_add(0x7fffffff);
        let r0 = u64::from(0_u32);
        store8(r1, 0, r0);
        r0
    }

    #[inline(never)]
    fn with_32_bit_wraparound_test2() -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add(0x3fffffff);
        r1 = r1.wrapping_add(0x3fffffff);
        let r0 = u64::from(0_u32);
        store8(r1, 0, r0);
        r0
    }

    #[inline(never)]
    fn with_32_bit_wraparound_test3() -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add(0x1fffffff);
        r1 = r1.wrapping_add(0x1fffffff);
        let r0 = u64::from(0_u32);
        store8(r1, 0, r0);
        r0
    }

    breaks!(with_32_bit_wraparound_test1, with_32_bit_wraparound_test2, with_32_bit_wraparound_test3 => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_stack_ptr.c:23`.
const _: () = {
    #[inline(never)]
    fn ptr_to_stack_store_load() -> u64 {
        let mut frame = [0_u8; 8];
        let mut r1 = frame.as_mut_ptr().wrapping_add(8);
        r1 = r1.wrapping_offset(-10);
        let r0 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        store64(r1, 2, r0);
        load64(r1, 2)
    }

    #[inline(never)]
    fn ptr_to_stack_store_load_instructions() -> u64 {
        const PROGRAM: [u64; 6] = [
            instruction(0xbf, 1, 10, 0, 0),
            instruction(0x07, 1, 0, 0, -10),
            instruction(0xb7, 0, 0, 0, -87117812),
            instruction(0x7b, 1, 0, 2, 0),
            instruction(0x79, 0, 1, 2, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(
            result == i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned()
        );
        result
    }

    #[inline(never)]
    fn load_bad_alignment_on_off() -> u64 {
        const PROGRAM: [u64; 6] = [
            instruction(0xbf, 1, 10, 0, 0),
            instruction(0x07, 1, 0, 0, -8),
            instruction(0xb7, 0, 0, 0, -87117812),
            instruction(0x7b, 1, 0, 2, 0),
            instruction(0x79, 0, 1, 2, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn load_bad_alignment_on_reg() -> u64 {
        const PROGRAM: [u64; 6] = [
            instruction(0xbf, 1, 10, 0, 0),
            instruction(0x07, 1, 0, 0, -10),
            instruction(0xb7, 0, 0, 0, -87117812),
            instruction(0x7b, 1, 0, 8, 0),
            instruction(0x79, 0, 1, 8, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn load_out_of_bounds_low() -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-80000);
        let r0 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        store64(r1, 8, r0);
        load64(r1, 8)
    }

    #[inline(never)]
    fn load_out_of_bounds_high() -> u64 {
        let mut frame = [0_u8; 8];
        let mut r1 = frame.as_mut_ptr().wrapping_add(8);
        r1 = r1.wrapping_offset(-8);
        let r0 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        store64(r1, 8, r0);
        load64(r1, 8)
    }

    holds!(ptr_to_stack_store_load => [LinuxSafe, XDP]);
    holds!(ptr_to_stack_store_load_instructions => [EBPF, LinuxSafe, XDP]);
    breaks!(load_bad_alignment_on_off, load_bad_alignment_on_reg, load_out_of_bounds_low, load_out_of_bounds_high => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_stack_ptr.c:102`.
const _: () = {
    #[inline(never)]
    fn to_stack_check_high_1() -> u64 {
        let mut frame = [0_u8; 1];
        let mut r1 = frame.as_mut_ptr().wrapping_add(1);
        r1 = r1.wrapping_offset(-1);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_high_2() -> u64 {
        let mut frame = [0_u8; 1];
        let r1 = frame.as_mut_ptr().wrapping_add(1);
        let r0: u64 = 42;
        store8(r1, -1, r0);
        load8(r1, -1)
    }

    #[inline(never)]
    fn to_stack_check_high_3() -> u64 {
        let mut frame = [0_u8; 1];
        let mut r1 = frame.as_mut_ptr().wrapping_add(1);
        r1 = r1.wrapping_add(0);
        let r0: u64 = 42;
        store8(r1, -1, r0);
        load8(r1, -1)
    }

    #[inline(never)]
    fn to_stack_check_high_4() -> u64 {
        let mut frame = [0_u8; 1];
        let mut r1 = frame.as_mut_ptr().wrapping_add(1);
        r1 = r1.wrapping_add(0);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_high_5() -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add((1 << 29) - 1);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_high_6() -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add((1 << 29) - 1);
        let r0: u64 = 42;
        store8(r1, isize::from(i16::MAX), r0);
        load8(r1, isize::from(i16::MAX))
    }

    #[inline(never)]
    fn to_stack_check_high_7() -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add((1 << 29) - 1);
        r1 = r1.wrapping_add((1 << 29) - 1);
        let r0: u64 = 42;
        store8(r1, isize::from(i16::MAX), r0);
        load8(r1, isize::from(i16::MAX))
    }

    holds!(to_stack_check_high_1, to_stack_check_high_2, to_stack_check_high_3 => [LinuxSafe, XDP]);
    breaks!(to_stack_check_high_4, to_stack_check_high_5, to_stack_check_high_6, to_stack_check_high_7 => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_stack_ptr.c:221`.
const _: () = {
    #[inline(never)]
    fn to_stack_check_low_1() -> u64 {
        const PROGRAM: [u64; 6] = [
            instruction(0xbf, 1, 10, 0, 0),
            instruction(0x07, 1, 0, 0, -512),
            instruction(0xb7, 0, 0, 0, 42),
            instruction(0x73, 1, 0, 0, 0),
            instruction(0x71, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn to_stack_check_low_2() -> u64 {
        const PROGRAM: [u64; 6] = [
            instruction(0xbf, 1, 10, 0, 0),
            instruction(0x07, 1, 0, 0, -513),
            instruction(0xb7, 0, 0, 0, 42),
            instruction(0x73, 1, 0, 1, 0),
            instruction(0x71, 0, 1, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn to_stack_check_low_3() -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-513);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_low_4() -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 =
            r1.wrapping_offset(isize::try_from(i32::MIN).unwrap_or(isize::MIN));
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_low_5() -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-((1 << 29) - 1));
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_low_6() -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-((1 << 29) - 1));
        let r0: u64 = 42;
        store8(r1, isize::from(i16::MIN), r0);
        load8(r1, isize::from(i16::MIN))
    }

    #[inline(never)]
    fn to_stack_check_low_7() -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-((1 << 29) - 1));
        r1 = r1.wrapping_offset(-((1 << 29) - 1));
        let r0: u64 = 42;
        store8(r1, isize::from(i16::MIN), r0);
        load8(r1, isize::from(i16::MIN))
    }

    holds!(to_stack_check_low_1, to_stack_check_low_2 => [LinuxSafe, XDP]);
    breaks!(to_stack_check_low_3, to_stack_check_low_4, to_stack_check_low_5, to_stack_check_low_6, to_stack_check_low_7 => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_stack_ptr.c:344`.
const _: () = {
    #[inline(never)]
    fn stack_mixed_reg_k_1() -> u64 {
        let mut frame = [0_u8; 6];
        let mut r1 = frame.as_mut_ptr().wrapping_add(6);
        r1 = r1.wrapping_offset(-3);
        let r2 = i64::from(-3_i32).cast_unsigned();
        r1 = r1.wrapping_offset(r2.cast_signed() as isize);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn stack_mixed_reg_k_2() -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        let r0: u64 = 0;
        store64(r10, -16, r0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-3);
        let r2 = i64::from(-3_i32).cast_unsigned();
        r1 = r1.wrapping_offset(r2.cast_signed() as isize);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        let r5 = r10;
        load8(r5, -6)
    }

    #[inline(never)]
    fn stack_mixed_reg_k_3() -> u64 {
        let mut frame = [0_u8; 6];
        let mut r1 = frame.as_mut_ptr().wrapping_add(6);
        r1 = r1.wrapping_offset(-3);
        let r2 = i64::from(-3_i32).cast_unsigned();
        r1 = r1.wrapping_offset(r2.cast_signed() as isize);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        r2
    }

    #[inline(never)]
    fn ptr_to_stack_reg() -> u64 {
        let mut frame = [0_u8; 3];
        let mut r1 = frame.as_mut_ptr().wrapping_add(3);
        let r2 = i64::from(-3_i32).cast_unsigned();
        r1 = r1.wrapping_offset(r2.cast_signed() as isize);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn stack_pointer_arithmetic() -> u64 {
        let mut frame = [0_u8; 20];
        let r10 = frame.as_mut_ptr().wrapping_add(20);
        let r1: u64 = 4;
        let mut r7 = r10;
        r7 = r7.wrapping_offset(-10);
        r7 = r7.wrapping_offset(-10);
        let mut r2 = r7;
        r2 = r2.wrapping_add(offset(r1));
        let r0: u64 = 0;
        store32(r2, 4, r0);
        let mut r2 = r7;
        r2 = r2.wrapping_add(8);
        let r0: u64 = 0;
        store32(r2, 4, r0);
        0
    }

    holds!(stack_mixed_reg_k_1, stack_mixed_reg_k_2, stack_mixed_reg_k_3, ptr_to_stack_reg, stack_pointer_arithmetic => [LinuxSafe, XDP]);
};

/// `progs/verifier_stack_ptr.c:440`, `array_map_using_bpf_b` ("store
/// PTR_TO_STACK in R10 to array map using BPF_B"): the low byte of `r10` and
/// of its copy `r9` stored into the first byte of the 48-byte array map
/// value read back equal, so the program returns 42 (2 where the lookup
/// answers null). `SEC("tc") __success __retval(42)`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn array_map_using_bpf_b(value: Option<&mut [u8; 48]>) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let Some(value) = value else {
            return 2;
        };
        let r1 = value.as_mut_ptr();
        let r9 = r10;
        store8(r1, 0, address(r10));
        let r2 = load8(r1, 0);
        store8(r1, 0, address(r9));
        let r3 = load8(r1, 0);
        if r2 == r3 {
            return 42;
        }
        1
    }

    holds!(array_map_using_bpf_b => [LinuxSafe, XDP]);
};

/// `progs/verifier_stack_ptr.c:484` to `:517`, "PTR_TO_STACK stack size >
/// 512" and the two "PTR_TO_STACK stack size 512 with may_goto" programs:
/// an 8-byte store at `r10 - 520`, and a 4-byte store of 42 at `r10 - 512`
/// followed by `may_goto`, whose counter takes 8 more bytes of the frame
/// where the interpreter runs the program. `__failure __msg("invalid write to
/// stack R1 off=-520 size=8")`; `__load_if_JITed() __success __retval(42)`; and
/// `__load_if_no_JITed() __failure __msg("stack size 520(extra 8) is too
/// large")`: the kernel ends the load of the first program, loads the
/// second under a JIT and ends the load of the third under the interpreter,
/// whose body opens with [`interpreter`].
const _: () = {
    #[inline(never)]
    fn stack_check_size_gt_512() -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-520);
        let r0: u64 = 42;
        store64(r1, 0, r0);
        r0
    }

    #[inline(never)]
    fn stack_check_size_512_with_may_goto_jit(exhausted: bool) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-512);
        let r0: u64 = 42;
        store32(r1, 0, r0);
        if !exhausted {
            let _r2: u64 = 100;
        }
        r0
    }

    breaks!(stack_check_size_gt_512 => [LinuxSafe, XDP]);
    holds!(stack_check_size_512_with_may_goto_jit => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_raw_stack.c:8`.
const _: () = {
    #[inline(never)]
    fn stack_read_without_write() -> u64 {
        let frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(8);
        let _r2: u64 = 4;
        let r6 = r10.wrapping_offset(-8);
        let _r3 = r6;
        let _r4: u64 = 8;
        load64(r6, 0)
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn stack_read_after_write(written: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let _r2: u64 = 4;
        let r6 = r10.wrapping_offset(-8);
        let _r3 = r6;
        let _r4: u64 = 8;
        store64(r6, 0, written);
        load64(r6, 0)
    }

    holds!(stack_read_after_write => [LinuxSafe, XDP]);

    breaks!(stack_read_without_write => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_var_off.c:35`.
const _: () = {
    #[inline(never)]
    fn stack_read_priv_vs_unpriv(len: u32) -> u64 {
        let mut frame = [0_u8; 8];
        let r10: u64 = 8;
        let r0: u64 = 0;
        frame[0..8].copy_from_slice(&r0.to_le_bytes());
        let mut r2 = u64::from(len);
        r2 &= 4;
        r2 = r2.wrapping_sub(8);
        r2 = r2.wrapping_add(r10);
        let index = offset(r2);
        let _r0 = u32::from_le_bytes([
            frame[index],
            frame[index + 1],
            frame[index + 2],
            frame[index + 3],
        ]);
        0
    }

    #[inline(never)]
    fn stack_read_var_off_preserves_spilled_zero(len: u32) -> u64 {
        let mut bytes = [0_u8; 8];
        let frame = &mut bytes;
        let r10: u64 = 8;
        let r0: u64 = 0;
        frame[0..8].copy_from_slice(&r0.to_le_bytes());
        let mut r2 = u64::from(len);
        r2 &= 7;
        r2 = r2.wrapping_sub(8);
        r2 = r2.wrapping_add(r10);
        let r3 = u64::from(frame[offset(r2)]);
        let mut r1 = r10;
        r1 = r1.wrapping_sub(1);
        r1 = r1.wrapping_add(r3);
        frame[offset(r1)] = low8(r3);
        0
    }

    #[inline(never)]
    fn stack_read_var_off_preserves_spilled_zero_across_slots(len: u32) -> u64 {
        let mut bytes = [0_u8; 16];
        let frame = &mut bytes;
        let r10: u64 = 16;
        let r0: u64 = 0;
        frame[8..16].copy_from_slice(&r0.to_le_bytes());
        frame[0..8].copy_from_slice(&r0.to_le_bytes());
        let mut r2 = u64::from(len);
        r2 &= 15;
        r2 = r2.wrapping_sub(16);
        r2 = r2.wrapping_add(r10);
        let r3 = u64::from(frame[offset(r2)]);
        let mut r1 = r10;
        r1 = r1.wrapping_sub(1);
        r1 = r1.wrapping_add(r3);
        frame[offset(r1)] = low8(r3);
        0
    }

    #[inline(never)]
    fn stack_read_var_off_preserves_partial_spilled_zero(len: u32) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let r0: u64 = 0;
        store8(r10, -9, r0);
        store8(r10, -10, r0);
        store8(r10, -11, r0);
        store8(r10, -12, r0);
        store8(r10, -13, r0);
        store8(r10, -14, r0);
        store8(r10, -15, r0);
        store32(r10, -8, r0);
        let mut r2 = u64::from(len);
        r2 &= 15;
        if r2 <= 10 {
            let r2 = r10.wrapping_offset(-15).wrapping_add(offset(r2));
            let r3 = load8(r2, 0);
            let r1 = r10.wrapping_offset(-1).wrapping_add(offset(r3));
            store8(r1, 0, r3);
        }
        0
    }

    #[inline(never)]
    fn stack_read_var_off_partial_spill_with_misc_data(len: u32) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r0: u64 = 0;
        store32(r10, -8, r0);
        let mut r2 = u64::from(len);
        r2 &= 7;
        let r2 = r10.wrapping_offset(-8).wrapping_add(offset(r2));
        let r3 = load8(r2, 0);
        let r1 = r10.wrapping_offset(-1).wrapping_add(offset(r3));
        store8(r1, 0, 0);
        0
    }

    #[inline(never)]
    fn variable_offset_stack_read_uninitialized(len: u32) -> u64 {
        let frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(8);
        let mut r2 = u64::from(len);
        r2 &= 4;
        let r2 = r10.wrapping_offset(-8).wrapping_add(offset(r2));
        let _r0 = load32(r2, 0);
        0
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn variable_offset_stack_read_uninitialized_initialized(
        len: u32,
        initial: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        store64(r10, -8, initial);
        let mut r2 = u64::from(len);
        r2 &= 4;
        let r2 = r10.wrapping_offset(-8).wrapping_add(offset(r2));
        let _r0 = load32(r2, 0);
        0
    }

    holds!(variable_offset_stack_read_uninitialized_initialized => [LinuxSafe, XDP]);
    holds!(stack_read_priv_vs_unpriv, stack_read_var_off_preserves_spilled_zero, stack_read_var_off_preserves_spilled_zero_across_slots, stack_read_var_off_preserves_partial_spilled_zero => [LinuxSafe, XDP]);
    breaks!(stack_read_var_off_partial_spill_with_misc_data => [LinuxSafe, XDP]);

    breaks!(variable_offset_stack_read_uninitialized => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_var_off.c:195`.
const _: () = {
    #[inline(never)]
    fn stack_write_priv_vs_unpriv(len: u32) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r2 = u64::from(len);
        r2 &= 8;
        let r2 = r10.wrapping_offset(-16).wrapping_add(offset(r2));
        let r0: u64 = 0;
        store64(r2, 0, r0);
        r0
    }

    #[inline(never)]
    fn stack_write_followed_by_read(len: u32) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r2 = u64::from(len);
        r2 &= 8;
        let r2 = r10.wrapping_offset(-16).wrapping_add(offset(r2));
        let r0: u64 = 0;
        store64(r2, 0, r0);
        let _r3 = load64(r2, 0);
        0
    }

    holds!(stack_write_priv_vs_unpriv, stack_write_followed_by_read => [LinuxSafe, XDP]);
};

/// `progs/verifier_private_stack.c`: stores of 42 at the bottom of
/// 256-byte and 8-byte frames, followed by two cumulative frame cases.
/// The direct call and callback each hold a 512-byte frame while calling
/// `cumulative_stack_depth_subprog` with its 32-byte frame. Their
/// 544-byte chain exceeds the general 512-byte cumulative stack limit.
/// Each scalar input and the original callback call order stay explicit.
const _: () = {
    #[inline(never)]
    fn private_stack_single_prog() -> u64 {
        let mut frame = [0_u8; 256];
        let r10 = frame.as_mut_ptr().wrapping_add(256);
        let r1: u64 = 42;
        store64(r10, -256, r1);
        0
    }

    #[inline(never)]
    fn no_private_stack_nested() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 42;
        store64(r10, -8, r1);
        0
    }

    #[inline(never)]
    fn cumulative_stack_depth_subprog(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        let r1: u64 = 41;
        store64(r10, -32, r1);
        next_scalar(scalars)
    }

    #[inline(never)]
    fn private_stack_nested_1(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r1: u64 = 42;
        store64(r10, -512, r1);
        cumulative_stack_depth_subprog(scalars);
        0
    }

    #[inline(never)]
    fn loop_callback_with_scalars(
        _index: u64,
        _ctx: *mut u8,
        scalars: &mut &[u64],
    ) -> i64 {
        let _r0 = next_scalar(scalars);
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r1: u64 = 42;
        store64(r10, -512, r1);
        cumulative_stack_depth_subprog(scalars);
        0
    }

    #[inline(never)]
    extern "C" fn loop_callback(index: u64, data: *mut u8) -> i64 {
        unsafe {
            let call = &mut *data.cast::<ScalarCall<'_, '_>>();
            loop_callback_with_scalars(index, call.memory, call.scalars)
        }
    }

    #[inline(never)]
    fn private_stack_callback(scalars: &mut &[u64]) -> u64 {
        let r1: u64 = 1;
        let r3: u64 = 0;
        let r4: u64 = 0;
        scalar_loop(
            u64::from(low32(r1)),
            loop_callback,
            core::ptr::with_exposed_provenance_mut(offset(r3)),
            r4,
            scalars,
        );
        0
    }

    holds!(private_stack_single_prog, no_private_stack_nested => [LinuxSafe, XDP]);
    breaks!(private_stack_nested_1, private_stack_callback => [LinuxSafe, XDP]);
};

/// `progs/verifier_private_stack.c:202` and `:249`, "Private stack,
/// exception in main prog" and "Private stack, exception in subprog": an
/// 8-byte store of 42 at `r10 - 512`, then `bpf_throw(0)` in the main
/// program or in the local function `subprog_exception`, which unwinds to
/// the return value 0 an `fentry` program returns. `SEC("fentry/
/// bpf_fentry_test9") __success __retval(0)`: the kernel loads both
/// programs.
const _: () = {
    #[inline(never)]
    fn private_stack_exception_main_prog() -> u64 {
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r1: u64 = 42;
        store64(r10, -512, r1);
        bpf_throw(0)
    }

    #[inline(never)]
    fn subprog_exception() -> i32 {
        bpf_throw(0)
    }

    #[inline(never)]
    fn private_stack_exception_sub_prog() -> u64 {
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r1: u64 = 42;
        store64(r10, -512, r1);
        subprog_exception();
        0
    }

    holds!(private_stack_exception_main_prog, private_stack_exception_sub_prog => [LinuxSafe, XDP]);
};

/// `progs/verifier_private_stack.c:307` to `:361`, "Private stack, async
/// callback, not nested", "Private stack, async callback, potential
/// nesting" and "private stack, max stack depth is private stack": the
/// timer of the 272-byte value (`struct bpf_timer` and 256 bytes of pad) of
/// the array map starts with `timer_cb2` or `timer_cb1` as its callback,
/// and the main program calls `subprog1`, whose 256-byte local array
/// `tmp` passes its first element to `subprog2`, which adds twice the
/// value to the global `glob`; `timer_cb1` calls `subprog1` from its own
/// frame chain (`__msg("stack depth max 272")`, `__msg("stack depth max
/// 256")` and the per-function depths of the log). `SEC("fentry/
/// bpf_fentry_test9") __success __retval(0)`, with `__load_if_JITed()` for
/// the second: the kernel loads each program.
const _: () = {
    static mut GLOB: i32 = 0;

    #[inline(never)]
    fn subprog2(val: *const i32) {
        let glob = &raw mut GLOB;
        // SAFETY: `glob` names the global `glob` of the program, and `val`
        // the first element of the local array of `subprog1`.
        unsafe {
            *glob = (*glob).wrapping_add((*val).wrapping_mul(2));
        }
    }

    #[inline(never)]
    fn subprog1(val: *const i32) {
        let mut tmp = [0_i32; 64];
        // SAFETY: `val` names the key of the caller, 4 readable bytes.
        tmp[0] = unsafe { *val };
        subprog2(tmp.as_ptr());
    }

    #[inline(never)]
    fn private_stack_max_depth() -> u64 {
        let x: i32 = 0;
        subprog1(&raw const x);
        0
    }

    holds!(private_stack_max_depth => [LinuxSafe, XDP]);
};

/// `progs/verifier_private_stack.c:378`, `dummy_test` ("private stack is not
/// supported, use a dummy test"): the program an architecture outside x86
/// and arm64 builds in place of the file, returning 0. `SEC("kprobe")
/// __success`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn dummy_test() -> u64 {
        0
    }

    holds!(dummy_test => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/test_stack_var_off.c:11`,
/// `prog_tests/stack_var_off.c`.
const _: () = {
    #[inline(never)]
    fn probe(
        input: &[u8; 4],
        test_pid: &i32,
        probe_res: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        if pid_tgid >> 32 != i64::from(*test_pid).cast_unsigned() {
            return 0;
        }
        let mut stack_buf = MaybeUninit::<[u8; 16]>::uninit();
        let buf = stack_buf.as_mut_ptr().cast::<u8>();
        store32(buf, 0, u64::from(u32::from_le_bytes(*input)));
        let len = load8(buf, 0) & 0xf;
        let last = len.wrapping_sub(1) & 0xf;
        store8(buf.wrapping_add(offset(len)), 0, 42);
        *probe_res = i32::from(
            low8(load8(buf.wrapping_add(offset(last)), 0)).cast_signed(),
        );
        0
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn probe_initialized(
        input: &[u8; 4],
        test_pid: &i32,
        probe_res: &mut i32,
        pid_tgid: u64,
        initial: u64,
    ) -> u64 {
        if pid_tgid >> 32 != i64::from(*test_pid).cast_unsigned() {
            return 0;
        }
        let mut stack_buf = MaybeUninit::<[u8; 16]>::uninit();
        let buf = stack_buf.as_mut_ptr().cast::<u8>();
        store64(buf, 0, initial);
        store64(buf, 8, initial);
        store32(buf, 0, u64::from(u32::from_le_bytes(*input)));
        let len = load8(buf, 0) & 0xf;
        let last = len.wrapping_sub(1) & 0xf;
        store8(buf.wrapping_add(offset(len)), 0, 42);
        *probe_res = i32::from(
            low8(load8(buf.wrapping_add(offset(last)), 0)).cast_signed(),
        );
        0
    }

    holds!(probe_initialized => [LinuxSafe, XDP]);

    breaks!(probe => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/stack2.data` and `string-stack.data`: the bytes 1 to 4
/// stored at `r10 - 4` to `r10 - 1`, `memfrob` on them through `r1 = r10 -
/// r2` (`r2 = 4`), the four bytes loaded back into `r2` to `r5` beside `r1 =
/// 0` for `gather_bytes`, and `xor %r0, 0x2a2a2a2a` (`-- result
/// 0x01020304`); and the strings `"abcx"` at `r10 - 8` and `"abcy"` at `r10 -
/// 16`, each closed by the byte 0 of `r6` (`r10 - 4`, `r10 - 12`), handed to
/// `strcmp_ext` twice through `r1 = r10 + 0xfffffff8` and `r2 = r10 +
/// 0xfffffff0` (the immediates sign-extended to -8 and -16), returning 1
/// where the first comparison answers nonzero or the second answers zero in
/// its low 32 bits, and 0 otherwise (`-- result 0x0`): uBPF loads both
/// programs.
const _: () = {
    #[inline(never)]
    fn stack2() -> u64 {
        let mut frame = MaybeUninit::<[u8; 4]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(4);
        store8(r10, -4, 0x01);
        store8(r10, -3, 0x02);
        store8(r10, -2, 0x03);
        store8(r10, -1, 0x04);
        let mut r1 = r10;
        let r2: u64 = 0x4;
        r1 = r1.wrapping_sub(offset(r2));
        memfrob(r1, r2);
        let r1: u64 = 0;
        let r2 = load8(r10, -4);
        let r3 = load8(r10, -3);
        let r4 = load8(r10, -2);
        let r5 = load8(r10, -1);
        let mut r0 = gather_bytes(r1, r2, r3, r4, r5);
        r0 ^= 0x2a2a2a2a;
        r0
    }

    #[inline(never)]
    fn string_stack() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1: u64 = 0x78636261;
        store32(r10, -8, r1);
        let r6: u64 = 0x0;
        store8(r10, -4, r6);
        store8(r10, -12, r6);
        r1 = 0x79636261;
        store32(r10, -16, r1);
        let r1 = r10.wrapping_offset(-8);
        let r2 = r1;
        let r0 = strcmp_ext(r1, r2);
        let mut r1 = r0;
        let r0: u64 = 0x1;
        r1 <<= 0x20;
        r1 >>= 0x20;
        if r1 != 0x0 {
            return r0;
        }
        let r1 = r10.wrapping_offset(-8);
        let r2 = r10.wrapping_offset(-16);
        let r0 = strcmp_ext(r1, r2);
        let mut r1 = r0;
        r1 <<= 0x20;
        r1 >>= 0x20;
        let mut r0: u64 = 0x1;
        if r1 == r6 {
            return r0;
        }
        r0 = 0x0;
        r0
    }

    holds!(stack2, string_stack => [EBPF]);
};

/// Encoded `3rd/ubpf/tests/stack3.data`: stores at R10-256 and R10-512,
/// copies R10 into R2,
/// then subtracts 256 from R2 before each eight-byte load. The sum is 579.
/// The LinuxSafe/XDP negative retains SUB on the copied stack pointer.
/// ADD with immediate -256 retains both addresses and the sum.
const _: () = {
    #[inline(never)]
    fn stack3() -> u64 {
        const PROGRAM: [u64; 9] = [
            instruction(0x7a, 10, 0, -256, 123),
            instruction(0x7a, 10, 0, -512, 456),
            instruction(0xbf, 2, 10, 0, 0),
            instruction(0x17, 2, 0, 0, 256),
            instruction(0x79, 0, 2, 0, 0),
            instruction(0x17, 2, 0, 0, 256),
            instruction(0x79, 1, 2, 0, 0),
            instruction(0xf, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 579);
        result
    }

    #[inline(never)]
    fn stack3_kernel() -> u64 {
        const PROGRAM: [u64; 9] = [
            instruction(0x7a, 10, 0, -256, 123),
            instruction(0x7a, 10, 0, -512, 456),
            instruction(0xbf, 2, 10, 0, 0),
            instruction(0x17, 2, 0, 0, 256),
            instruction(0x79, 0, 2, 0, 0),
            instruction(0x17, 2, 0, 0, 256),
            instruction(0x79, 1, 2, 0, 0),
            instruction(0xf, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn stack3_add_negative_imm() -> u64 {
        const PROGRAM: [u64; 9] = [
            instruction(0x7a, 10, 0, -256, 123),
            instruction(0x7a, 10, 0, -512, 456),
            instruction(0xbf, 2, 10, 0, 0),
            instruction(0x7, 2, 0, 0, -256),
            instruction(0x79, 0, 2, 0, 0),
            instruction(0x7, 2, 0, 0, -256),
            instruction(0x79, 1, 2, 0, 0),
            instruction(0xf, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 579);
        result
    }

    holds!(stack3 => [EBPF]);
    breaks!(stack3_kernel => [LinuxSafe, XDP]);
    holds!(stack3_add_negative_imm => [EBPF, LinuxSafe, XDP]);
};

/// A physical R10 assignment and the matching R2-based access both address
/// the initialized eight-byte slot at the original frame end minus eight.
/// Both uBPF and Linux loader profiles reject the MOV destination R10;
/// the R2-based program retains the same initialized slot and result.
const _: () = {
    #[inline(never)]
    fn stack_r10_assignment() -> u64 {
        const PROGRAM: [u64; 6] = [
            instruction(0xbf, 2, 10, 0, 0),
            instruction(0x7, 2, 0, 0, -8),
            instruction(0xbf, 10, 2, 0, 0),
            instruction(0x7a, 10, 0, 0, 123),
            instruction(0x79, 0, 10, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 123);
        result
    }

    #[inline(never)]
    fn stack_r10_assignment_kernel() -> u64 {
        const PROGRAM: [u64; 6] = [
            instruction(0xbf, 2, 10, 0, 0),
            instruction(0x7, 2, 0, 0, -8),
            instruction(0xbf, 10, 2, 0, 0),
            instruction(0x7a, 10, 0, 0, 123),
            instruction(0x79, 0, 10, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn stack_r2_base() -> u64 {
        const PROGRAM: [u64; 5] = [
            instruction(0xbf, 2, 10, 0, 0),
            instruction(0x7, 2, 0, 0, -8),
            instruction(0x7a, 2, 0, 0, 123),
            instruction(0x79, 0, 2, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 123);
        result
    }

    breaks!(stack_r10_assignment => [EBPF]);
    breaks!(stack_r10_assignment_kernel => [LinuxSafe, XDP]);
    holds!(stack_r2_base => [EBPF, LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/errors/err-stack-oob.data`,
/// `err-address-overflow-offset.data`, `err-address-underflow.data` and
/// `err-integer-overflow-bounds.data`: `stb [%r10], 0`, a byte past the
/// stack; `mov %r6, -16; stb [%r6+16], 0`; `mov %r6, 0; ldxb %r0, [%r6-1]`;
/// and `mov %r6, 0; sub %r6, 1; stb [%r6], 0`, accesses through a register
/// that holds a number. uBPF `validate` admits the four programs and the
/// bounds check of the interpreter ends each run (`-- error pattern uBPF
/// error: out of bounds memory store at PC 0`, `address overflow in store at
/// PC 1`, `address underflow in load at PC 1`, `integer overflow in store at
/// PC 2`, each with `-- result 0xffffffffffffffff` and `-- no jit`). The
/// kernel ends the same forms (`invalid write to stack R10 off=0 size=1`, `R6
/// invalid mem access 'scalar'`): both checkers end the four programs.
const _: () = {
    #[inline(never)]
    fn err_stack_oob() -> u64 {
        const PROGRAM: [u64; 2] = [
            instruction(0x72, 10, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_stack_oob_kernel() -> u64 {
        const PROGRAM: [u64; 2] = [
            instruction(0x72, 10, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_address_overflow_offset() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb7, 6, 0, 0, -16),
            instruction(0x72, 6, 0, 16, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_address_overflow_offset_kernel() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb7, 6, 0, 0, -16),
            instruction(0x72, 6, 0, 16, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_address_underflow() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb7, 6, 0, 0, 0),
            instruction(0x71, 0, 6, -1, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_address_underflow_kernel() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb7, 6, 0, 0, 0),
            instruction(0x71, 0, 6, -1, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_integer_overflow_bounds() -> u64 {
        const PROGRAM: [u64; 4] = [
            instruction(0xb7, 6, 0, 0, 0),
            instruction(0x17, 6, 0, 0, 1),
            instruction(0x72, 6, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_integer_overflow_bounds_kernel() -> u64 {
        const PROGRAM: [u64; 4] = [
            instruction(0xb7, 6, 0, 0, 0),
            instruction(0x17, 6, 0, 0, 1),
            instruction(0x72, 6, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    breaks!(err_stack_oob, err_address_overflow_offset, err_address_underflow, err_integer_overflow_bounds => [EBPF]);
    breaks!(err_stack_oob_kernel, err_address_overflow_offset_kernel, err_address_underflow_kernel, err_integer_overflow_bounds_kernel => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:8689`.
const _: () = {
    #[inline(never)]
    fn bpf_stx_mem_bpf_b() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8090a0b0c0d0e0f0;
        let r2: u64 = 0x102030405060708;
        let r3: u64 = 0x8090a0b0c0d0e008;
        store64(r10, -8, r1);
        store8(r10, -8, r2);
        let mut r0 = load64(r10, -8);
        'insn11: {
            if r0 != r3 {
                break 'insn11;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_stx_mem_bpf_b_msb_set() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8090a0b0c0d0e0f0;
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x8090a0b0c0d0e088;
        store64(r10, -8, r1);
        store8(r10, -8, r2);
        let mut r0 = load64(r10, -8);
        'insn11: {
            if r0 != r3 {
                break 'insn11;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_stx_mem_bpf_h() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8090a0b0c0d0e0f0;
        let r2: u64 = 0x102030405060708;
        let r3: u64 = 0x8090a0b0c0d00708;
        store64(r10, -8, r1);
        store16(r10, -8, r2);
        let mut r0 = load64(r10, -8);
        'insn11: {
            if r0 != r3 {
                break 'insn11;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_stx_mem_bpf_h_msb_set() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8090a0b0c0d0e0f0;
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x8090a0b0c0d08788;
        store64(r10, -8, r1);
        store16(r10, -8, r2);
        let mut r0 = load64(r10, -8);
        'insn11: {
            if r0 != r3 {
                break 'insn11;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_stx_mem_bpf_w() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8090a0b0c0d0e0f0;
        let r2: u64 = 0x102030405060708;
        let r3: u64 = 0x8090a0b005060708;
        store64(r10, -8, r1);
        store32(r10, -8, r2);
        let mut r0 = load64(r10, -8);
        'insn11: {
            if r0 != r3 {
                break 'insn11;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_stx_mem_bpf_w_msb_set() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8090a0b0c0d0e0f0;
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x8090a0b085868788;
        store64(r10, -8, r1);
        store32(r10, -8, r2);
        let mut r0 = load64(r10, -8);
        'insn11: {
            if r0 != r3 {
                break 'insn11;
            }
            r0 = 0;
        }
        r0
    }

    holds!(bpf_stx_mem_bpf_b, bpf_stx_mem_bpf_b_msb_set, bpf_stx_mem_bpf_h, bpf_stx_mem_bpf_h_msb_set, bpf_stx_mem_bpf_w, bpf_stx_mem_bpf_w_msb_set => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:8822`.
const _: () = {
    #[inline(never)]
    fn st_mem_b_store_load_byte_max_negative() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store8(r10, -40, 255);
        let r0 = load8(r10, -40);
        r0
    }

    #[inline(never)]
    fn st_mem_b_store_load_byte_max_positive() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store16(r10, -40, 127);
        let r0 = load16(r10, -40);
        r0
    }

    holds!(st_mem_b_store_load_byte_max_negative, st_mem_b_store_load_byte_max_positive => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:8848`.
const _: () = {
    #[inline(never)]
    fn stx_mem_b_store_load_byte_max_negative() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0: u64 = 0;
        let r1: u64 = 255;
        store8(r10, -40, r1);
        let r0 = load8(r10, -40);
        r0
    }

    holds!(stx_mem_b_store_load_byte_max_negative => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:8862`.
const _: () = {
    #[inline(never)]
    fn st_mem_h_store_load_half_word_max_negative() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store16(r10, -40, 65535);
        let r0 = load16(r10, -40);
        r0
    }

    #[inline(never)]
    fn st_mem_h_store_load_half_word_max_positive() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store16(r10, -40, 32767);
        let r0 = load16(r10, -40);
        r0
    }

    holds!(st_mem_h_store_load_half_word_max_negative, st_mem_h_store_load_half_word_max_positive => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:8888`.
const _: () = {
    #[inline(never)]
    fn stx_mem_h_store_load_half_word_max_negative() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0: u64 = 0;
        let r1: u64 = 65535;
        store16(r10, -40, r1);
        let r0 = load16(r10, -40);
        r0
    }

    holds!(stx_mem_h_store_load_half_word_max_negative => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:8902`.
const _: () = {
    #[inline(never)]
    fn st_mem_w_store_load_word_max_negative() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store32(r10, -40, 0xffffffff);
        let r0 = load32(r10, -40);
        r0
    }

    #[inline(never)]
    fn st_mem_w_store_load_word_max_positive() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store32(r10, -40, 0x7fffffff);
        let r0 = load32(r10, -40);
        r0
    }

    holds!(st_mem_w_store_load_word_max_negative, st_mem_w_store_load_word_max_positive => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:8928`.
const _: () = {
    #[inline(never)]
    fn stx_mem_w_store_load_word_max_negative() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0: u64 = 0;
        let r1: u64 = 0xffffffff;
        store32(r10, -40, r1);
        let r0 = load32(r10, -40);
        r0
    }

    holds!(stx_mem_w_store_load_word_max_negative => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:8942`.
const _: () = {
    #[inline(never)]
    fn st_mem_dw_store_load_double_word_max_negative() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store64(r10, -40, 0xffffffffffffffff);
        let r0 = load64(r10, -40);
        r0
    }

    #[inline(never)]
    fn st_mem_dw_store_load_double_word_max_negative_2() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r2: u64 = 0xffff00000000ffff;
        let r3: u64 = 0xffffffffffffffff;
        store64(r10, -40, 0xffffffffffffffff);
        let r2 = load64(r10, -40);
        'insn9: {
            if r2 == r3 {
                break 'insn9;
            }
            let r0 = u64::from(2_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn st_mem_dw_store_load_double_word_max_positive() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store64(r10, -40, 0x7fffffff);
        let r0 = load64(r10, -40);
        r0
    }

    holds!(st_mem_dw_store_load_double_word_max_negative, st_mem_dw_store_load_double_word_max_negative_2, st_mem_dw_store_load_double_word_max_positive => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:8986`.
const _: () = {
    #[inline(never)]
    fn stx_mem_dw_store_load_double_word_max_negative() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0: u64 = 0;
        let r1: u64 = 0xffffffffffffffff;
        store64(r10, -40, r1);
        let r0 = load64(r10, -40);
        r0
    }

    #[inline(never)]
    fn stx_mem_dw_store_double_word_first_word_in_memory() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0: u64 = 0;
        let r1: u64 = 0x123456789abcdef;
        store64(r10, -40, r1);
        let r0 = load32(r10, -40);
        r0
    }

    #[inline(never)]
    fn stx_mem_dw_store_double_word_second_word_in_memory() -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0: u64 = 0;
        let r1: u64 = 0x123456789abcdef;
        store64(r10, -40, r1);
        let r0 = load32(r10, -36);
        r0
    }

    holds!(stx_mem_dw_store_load_double_word_max_negative, stx_mem_dw_store_double_word_first_word_in_memory, stx_mem_dw_store_double_word_second_word_in_memory => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_unpriv.c:117`.
/// The original accepts these address exits with privilege.
/// Here, scalar-exit rules make those paths negative; the scalar-return
/// companions preserve their input and memory boundaries as positive cases.
const _: () = {
    #[inline(never)]
    fn return_pointer() -> u64 {
        let frame = [0_u8; 0];
        let r10 = frame.as_ptr();
        let r0 = r10;
        address(r0)
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn return_pointer_scalar_return() -> u64 {
        let frame = [0_u8; 0];
        let r10 = frame.as_ptr();
        let r0 = r10;
        address(r0).wrapping_sub(address(r10))
    }

    holds!(return_pointer_scalar_return => [LinuxSafe, XDP]);

    breaks!(return_pointer => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_unpriv.c:588`.
/// The original accepts these address exits with privilege.
/// Here, scalar-exit rules make those paths negative; the scalar-return
/// companions preserve their input and memory boundaries as positive cases.
const _: () = {
    #[inline(never)]
    fn pointer_into_map_elem_value(value: Option<&mut [u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        store64(r0, 0, address(r0));
        address(r0)
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn pointer_into_map_elem_value_scalar_return(
        value: Option<&mut [u8; 8]>,
        payload: u64,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        store64(r0, 0, payload);
        payload
    }

    holds!(pointer_into_map_elem_value_scalar_return => [LinuxSafe, XDP]);

    breaks!(pointer_into_map_elem_value => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_unpriv.c:737`.
const _: () = {
    #[inline(never)]
    fn adding_of_fp_reg() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        let r1: u64 = 0;
        let r1 = r10.wrapping_add(offset(r1));
        store64(r1, -8, r0);
        r0
    }

    #[inline(never)]
    fn adding_of_fp_imm() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        let mut r1 = r10;
        r1 = r1.wrapping_add(0);
        store64(r1, -8, r0);
        r0
    }

    holds!(adding_of_fp_reg, adding_of_fp_imm => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_unpriv.c:994`.
const _: () = {
    #[inline(never)]
    fn stack_write_nospec_slot_index() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store32(r10, -4, r0);
        store32(r10, -8, r0);
        r0
    }

    holds!(stack_write_nospec_slot_index => [LinuxSafe, XDP]);
};
