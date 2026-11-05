use core::{
    mem::MaybeUninit,
    polyasm::ebpf::{execute, instruction},
};

use super::*;

/// Scalar and memory operations from `progs/verifier_uninit.c:9`.
const _: () = {
    #[inline(never)]
    fn read_uninitialized_register() -> u64 {
        const PROGRAM: [u64; 2] =
            [instruction(0xbf, 0, 2, 0, 0), instruction(0x95, 0, 0, 0, 0)];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn read_invalid_register() -> u64 {
        const PROGRAM: [u64; 2] = [
            instruction(0xbf, 0, 15, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn read_initialized_register() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb7, 2, 0, 0, 0),
            instruction(0xbf, 0, 2, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0);
        result
    }

    #[inline(never)]
    fn t_init_r0_before_exit(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _r2 = context;
        const PROGRAM: [u64; 1] = [instruction(0x95, 0, 0, 0, 0)];
        execute(&PROGRAM)
    }

    holds!(read_initialized_register => [EBPF, LinuxSafe, XDP]);
    breaks!(
        read_uninitialized_register,
        read_invalid_register,
        t_init_r0_before_exit     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_uninit.c:48`.
const _: () = {
    #[allow(unused_comparisons)]
    #[inline(never)]
    fn before_exit_in_all_branches(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        if r1 >= 0 {
            const PROGRAM: [u64; 1] = [instruction(0x95, 0, 0, 0, 0)];
            return execute(&PROGRAM);
        }
        let mut r0: u64 = 1;
        r0 = r0.wrapping_add(2);
        r0
    }

    breaks!(
        before_exit_in_all_branches     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/uninit_stack.c:8`.
const _: () = {
    #[inline(never)]
    fn read_uninit_stack_fixed_off(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let mut r0: u64 = 0;
        store64(r10, -128, address(context));
        let r1 = load8(r10, -8);
        r0 = r0.wrapping_add(r1);
        let _r1 = load8(r10, -11);
        let _r1 = load8(r10, -13);
        let _r1 = load8(r10, -15);
        let _r1 = load16(r10, -16);
        let _r1 = load32(r10, -32);
        let r1 = load64(r10, -64);
        store32(r10, -72, r1);
        let _r1 = load64(r10, -72);
        let _ = r0;
        0
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn read_uninit_stack_fixed_off_initialized(
        context: &[u64; 24],
        initial: u64,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        store64(r10, -8, initial);
        store64(r10, -16, initial);
        store64(r10, -32, initial);
        store64(r10, -64, initial);
        store64(r10, -72, initial);
        let mut r0: u64 = 0;
        store64(r10, -128, address(context));
        let r1 = load8(r10, -8);
        r0 = r0.wrapping_add(r1);
        let _r1 = load8(r10, -11);
        let _r1 = load8(r10, -13);
        let _r1 = load8(r10, -15);
        let _r1 = load16(r10, -16);
        let _r1 = load32(r10, -32);
        let r1 = load64(r10, -64);
        store32(r10, -72, r1);
        let _r1 = load64(r10, -72);
        let _ = r0;
        0
    }

    holds!(read_uninit_stack_fixed_off_initialized      => [LinuxSafe, XDP]);

    breaks!(read_uninit_stack_fixed_off => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/uninit_stack.c:35`.
const _: () = {
    #[inline(never)]
    fn read_uninit_stack_var_off(random: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 64]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(64);
        let mut r0 = random;
        store64(r10, -64, r0);
        r0 = r0.wrapping_neg();
        if r0.cast_signed() > -32 && r0.cast_signed() < 0 {
            let r1 = r10.wrapping_offset(r0.cast_signed() as isize);
            let _r2 = load8(r1, 0);
        }
        0
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn read_uninit_stack_var_off_initialized(random: u64, initial: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 64]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(64);
        store64(r10, -32, initial);
        store64(r10, -24, initial);
        store64(r10, -16, initial);
        store64(r10, -8, initial);
        let mut r0 = random;
        store64(r10, -64, r0);
        r0 = r0.wrapping_neg();
        if r0.cast_signed() > -32 && r0.cast_signed() < 0 {
            let r1 = r10.wrapping_offset(r0.cast_signed() as isize);
            let _r2 = load8(r1, 0);
        }
        0
    }

    holds!(read_uninit_stack_var_off_initialized      => [LinuxSafe, XDP]);

    breaks!(read_uninit_stack_var_off => [LinuxSafe, XDP]);
};
