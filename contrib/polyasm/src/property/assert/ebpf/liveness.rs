use core::{
    convert::identity,
    mem::MaybeUninit,
    polyasm::ebpf::execute,
    ptr,
    sync::atomic::{
        AtomicU32, AtomicU64,
        Ordering::{Acquire, Relaxed, Release, SeqCst},
    },
};

use super::*;

/// Scalar and memory operations from `progs/verifier_live_stack.c:26`.
/// The source's privileged outcomes describe OS policy. These demands use
/// initialized bytes as the acceptance criterion for every load.
const _: () = {
    #[inline(never)]
    fn simple_read_simple_write() -> u64 {
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let r1 = load64(r10, -8);
        let _r2 = load64(r10, -24);
        store64(r10, -8, r1);
        0
    }

    #[inline(never)]
    fn simple_read_simple_write_initialized(slot_8: u64, slot_24: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        store64(r10, -8, slot_8);
        store64(r10, -24, slot_24);
        let r1 = load64(r10, -8);
        let _r2 = load64(r10, -24);
        store64(r10, -8, r1);
        0
    }

    #[inline(never)]
    fn read_write_join(random: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 40]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let mut r0 = random;
        if r0 > 42 {
            r0 = load64(r10, -16);
            store64(r10, -32, r0);
            return r0;
        }
        r0 = load64(r10, -8);
        store64(r10, -32, r0);
        store64(r10, -40, r0);
        r0
    }

    #[inline(never)]
    fn read_write_join_initialized(
        random: u64,
        slot_8: u64,
        slot_16: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 40]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let mut r0 = random;
        if r0 > 42 {
            store64(r10, -16, slot_16);
            r0 = load64(r10, -16);
            store64(r10, -32, r0);
            return r0;
        }
        store64(r10, -8, slot_8);
        r0 = load64(r10, -8);
        store64(r10, -32, r0);
        store64(r10, -40, r0);
        r0
    }

    #[inline(never)]
    fn must_write_not_same_slot(random: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let r0 = random;
        let mut r1 = i64::from(-8_i32).cast_unsigned();
        if r0 <= 42 {
            r1 = i64::from(-16_i32).cast_unsigned();
        }
        let mut r2 = r10;
        r2 = r2.wrapping_offset(r1.cast_signed() as isize);
        store64(r2, 0, r0);
        r0
    }

    #[inline(never)]
    fn must_write_not_same_type(value: Option<&mut [u8; 8]>) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        store64(r10, -8, 0);
        let r0 = match value {
            Some(value) => value.as_mut_ptr(),
            None => r10.wrapping_offset(-16),
        };
        store64(r0, 0, 42);
        address(r0)
    }

    breaks!(
        simple_read_simple_write,
        read_write_join => [LinuxSafe, XDP]
    );
    holds!(
        simple_read_simple_write_initialized,
        read_write_join_initialized,
        must_write_not_same_slot     => [LinuxSafe, XDP]
    );
    holds!(must_write_not_same_type      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_live_stack.c:109`.
/// Each callee load requires eight initialized bytes in its caller's frame.
const _: () = {
    #[inline(never)]
    fn write_first_param(r1: *mut u8) -> u64 {
        store64(r1, 0, 7);
        0
    }

    #[inline(never)]
    fn caller_stack_write() -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        write_first_param(r1)
    }

    #[inline(never)]
    fn read_first_param(r1: *const u8) -> u64 {
        load64(r1, 0)
    }

    #[inline(never)]
    fn caller_stack_read() -> u64 {
        let frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        read_first_param(r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-16);
        read_first_param(r1)
    }

    #[inline(never)]
    fn caller_stack_read_initialized(slot_8: u64, slot_16: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        store64(r10, -8, slot_8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        read_first_param(r1);
        store64(r10, -16, slot_16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-16);
        read_first_param(r1)
    }

    #[inline(never)]
    fn arg_track_join_convergence_subprog(r1: u64, r2: u64) -> u64 {
        let _r0 = if r1 == 0 { r2 } else { r1 };
        0
    }

    #[inline(never)]
    fn arg_track_join_convergence() -> u64 {
        let r1: u64 = 1;
        let r2: u64 = 2;
        arg_track_join_convergence_subprog(r1, r2);
        0
    }

    breaks!(caller_stack_read => [LinuxSafe, XDP]);
    holds!(
        caller_stack_write,
        caller_stack_read_initialized,
        arg_track_join_convergence     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_live_stack.c:305`.
const _: () = {
    #[inline(never)]
    fn syzbot_postorder_bug1() -> u64 {
        let r0: u64 = 0;
        while r0 != 0 {}
        r0
    }

    holds!(syzbot_postorder_bug1      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_live_stack.c:383`.
const _: () = {
    #[inline(never)]
    fn precise_read_two(r1: *const u8) -> u64 {
        let _r0 = load64(r1, 0);
        let _r2 = load64(r1, 8);
        0
    }

    #[inline(never)]
    fn subprog_precise_stack_access() -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -8, 0);
        store64(r10, -16, 0);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        precise_read_two(r1);
        0
    }

    #[inline(never)]
    fn inner_callee(r1: *const u8) -> u64 {
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn forward_to_inner(r1: *const u8) -> u64 {
        inner_callee(r1);
        0
    }

    #[inline(never)]
    fn subprog_multilevel_conservative() -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -8, 0);
        store64(r10, -16, 0);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        forward_to_inner(r1);
        0
    }

    holds!(
        subprog_precise_stack_access,
        subprog_multilevel_conservative     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_live_stack.c:703`.
const _: () = {
    #[inline(never)]
    fn modifier2(r1: *mut u8, scalars: &mut &[u64]) -> u64 {
        let r6 = r1;
        let r0 = next_scalar(scalars);
        if r0 != 0 {
            store64(r6, 8, r0);
            return 0;
        }
        0
    }

    #[inline(never)]
    fn spill_reload_reader2(r1: *const u8, scalars: &mut &[u64]) -> u64 {
        let spilled = r1;
        next_scalar(scalars);
        let r1 = spilled;
        let _r0 = load64(r1, 16);
        0
    }

    #[inline(never)]
    fn spill_reload_inflates_stack_liveness(
        context: &[u64; 24],
        scalars: &mut &[u64],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 24];
        let r10 = frame.as_mut_ptr().wrapping_add(24);
        store64(r10, -24, address(context));
        store64(r10, -16, address(context));
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        modifier2(r1, scalars);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        spill_reload_reader2(r1, scalars);
        0
    }

    holds!(spill_reload_inflates_stack_liveness      => [LinuxSafe, XDP]);
};

/// Signed range steps and memory operations from
/// progs/verifier_live_stack.c:807.
const _: () = {
    #[inline(never)]
    fn kfunc_iter_stack_liveness() -> u64 {
        let mut frame = [0_u8; 24];
        let r10 = frame.as_mut_ptr().wrapping_add(24);
        store64(r10, -8, 0);
        store64(r10, -16, 0);
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        loop {
            let r0 = next_number(&mut numbers_0, &mut numbers_0_value);
            if r0.is_null() {
                break;
            }
        }

        0
    }

    holds!(kfunc_iter_stack_liveness      => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:862`, `spill_ptr_liveness_type_confusion`:
/// past the null check of a lookup of the key 0 of `r10 - 32` in `map`,
/// `r10 - 8` holds the value pointer, or the scalar 42 where
/// `bpf_get_prandom_u32()` answers non-zero; the program spills `r10 - 8`
/// at `r10 - 16`, passes three checkpoints, reloads the spilled pointer,
/// loads the slot through it and loads 8 bytes through the slot.
/// `__flag(BPF_F_TEST_STATE_FREQ) __failure __msg("R0 invalid mem access
/// 'scalar'")`: the kernel ends the load on the path of 42.
const _: () = {
    #[inline(never)]
    fn spill_ptr_liveness_type_confusion(
        value: Option<&[u8; 8]>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store32(r10, -32, 0);
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_ptr();
        let r0 = random;
        if r0 != 0 {
            let r1: u64 = 42;
            store64(r10, -8, r1);
        } else {
            store64(r10, -8, address(r6));
        }
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r10, -16, address(r1));
        let r1: *const u8 =
            ptr::with_exposed_provenance(offset(load64(r10, -16)));
        let r0 = load64(r1, 0);
        load64(ptr::with_exposed_provenance(offset(r0)), 0)
    }

    breaks!(spill_ptr_liveness_type_confusion      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_live_stack.c:930`.
const _: () = {
    #[inline(never)]
    fn four_byte_write_kills_slot() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        store32(r10, -8, 0);
        let _r0 = load64(r10, -8);
        0
    }

    #[inline(never)]
    fn dead_half_spi_write() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -8, 0);
        store32(r10, -4, 0);
        let _r0 = load32(r10, -4);
        0
    }

    #[inline(never)]
    fn four_byte_read_upper_half() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let _r0 = load32(r10, -8);
        0
    }

    #[inline(never)]
    fn two_byte_write_no_kill() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        store16(r10, -4, 0);
        let _r0 = load32(r10, -4);
        0
    }

    #[inline(never)]
    fn one_byte_write_no_kill() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        store8(r10, -4, 0);
        let _r0 = load32(r10, -4);
        0
    }

    #[inline(never)]
    fn high_stack_second_bitmask_word() -> u64 {
        let mut frame = [0_u8; 264];
        let r10 = frame.as_mut_ptr().wrapping_add(264);
        store64(r10, -264, 0);
        let _r0 = load64(r10, -264);
        0
    }

    #[inline(never)]
    fn two_four_byte_writes_kill_full_spi() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -8, 0);
        store32(r10, -4, 0);
        let _r0 = load64(r10, -8);
        0
    }

    holds!(
        four_byte_write_kills_slot,
        dead_half_spi_write,
        four_byte_read_upper_half,
        two_byte_write_no_kill,
        one_byte_write_no_kill,
        high_stack_second_bitmask_word,
        two_four_byte_writes_kill_full_spi     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_live_stack.c:1119`.
const _: () = {
    #[inline(never)]
    fn both_branches_kill_slot(random: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r0 = random;
        if r0 == 0 {
            store64(r10, -8, 0);
        } else {
            store32(r10, -4, 0);
        }
        let _r0 = load32(r10, -4);
        0
    }

    #[inline(never)]
    fn dead_spill_at_merge_enables_pruning(
        random: u64,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0 = random;
        let mut r6: u64 = 7;
        if r0 == 0 {
            store64(r10, -8, r6);
            next_scalar(scalars);
            r6 = load64(r10, -8);
        }
        r6
    }

    holds!(
        both_branches_kill_slot,
        dead_spill_at_merge_enables_pruning     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:1249` and `:1305`,
/// `fp_add_loses_precision_kills_liveness` and
/// `fp_spill_loses_precision_kills_liveness`: `r10 - 8` holds 0 where
/// `bpf_get_prandom_u32()` answers 0 and 42 otherwise; the program stores 0
/// through `r6 = r10 - 24 + 8`, or through `r6 = r10 - 64` spilled at `r10 -
/// 160` and reloaded, then loads `r10 - 8` and, where it holds 42, loads 8
/// bytes through `r1 = 0`, returning 0 (or the unwritten `r10 - 56`)
/// otherwise. `__flag(BPF_F_TEST_STATE_FREQ) __failure __msg("R1 invalid
/// mem access 'scalar'")` (both): the kernel ends both loads on the path of
/// 42.
const _: () = {
    #[inline(never)]
    fn fp_add_loses_precision_kills_liveness(random: u64) -> u64 {
        let mut frame = [0_u8; 24];
        let r10 = frame.as_mut_ptr().wrapping_add(24);
        let r0 = random;
        if r0 == 0 {
            let r1: u64 = 0;
            store64(r10, -8, r1);
        } else {
            let r1: u64 = 42;
            store64(r10, -8, r1);
        }
        let mut r6 = r10;
        r6 = r6.wrapping_offset(-24);
        r6 = r6.wrapping_offset(8);
        let r7: u64 = 0;
        store64(r6, 0, r7);
        let r2 = load64(r10, -8);
        if r2 == 42 {
            let r1: u64 = 0;
            return load64(ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn fp_spill_loses_precision_kills_liveness(random: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 160]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(160);
        let r0 = random;
        if r0 == 0 {
            let r1: u64 = 0;
            store64(r10, -8, r1);
        } else {
            let r1: u64 = 42;
            store64(r10, -8, r1);
        }
        let mut r6 = r10;
        r6 = r6.wrapping_offset(-64);
        store64(r10, -160, address(r6));
        let r6 = ptr::with_exposed_provenance_mut(offset(load64(r10, -160)));
        let r7: u64 = 0;
        store64(r6, 0, r7);
        let r2 = load64(r10, -8);
        if r2 == 42 {
            let r1: u64 = 0;
            return load64(ptr::with_exposed_provenance(offset(r1)), 0);
        }
        load64(r10, -56)
    }

    #[inline(never)]
    fn fp_add_zero_branch() -> u64 {
        let result = fp_add_loses_precision_kills_liveness(0);
        assert!(result == 0);
        result
    }

    holds!(fp_add_zero_branch => [EBPF, LinuxSafe, XDP]);
    breaks!(
        fp_add_loses_precision_kills_liveness,
        fp_spill_loses_precision_kills_liveness     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_live_stack.c:1358`.
const _: () = {
    #[inline(never)]
    fn cond_writer(r1: *mut u8, scalars: &mut &[u64]) -> u64 {
        let r6 = r1;
        let r0 = next_scalar(scalars);
        if r0 != 0 {
            store64(r6, 0, r0);
        }
        0
    }

    #[inline(never)]
    fn conditional_stx_in_subprog(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 42;
        store64(r10, -8, r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        cond_writer(r1, scalars);
        load64(r10, -8)
    }

    #[inline(never)]
    fn read_first_param(r1: *const u8) -> u64 {
        load64(r1, 0)
    }

    #[inline(never)]
    fn multiple_callsites_different_offsets() -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -16, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-16);
        read_first_param(r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        read_first_param(r1);
        0
    }

    #[inline(never)]
    fn inner_reader(r1: *const u8) -> u64 {
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn outer_forwarder(r1: *const u8) -> u64 {
        inner_reader(r1);
        0
    }

    #[inline(never)]
    fn nested_fp_passthrough() -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -8, 0);
        store64(r10, -16, 0);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        outer_forwarder(r1);
        0
    }

    #[inline(never)]
    fn write_then_read(r1: *mut u8) -> u64 {
        let r6 = r1;
        let r7: u64 = 99;
        store64(r6, 0, r7);
        let _r0 = load64(r6, 0);
        0
    }

    #[inline(never)]
    fn callee_must_write_before_read() -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        write_then_read(r1);
        0
    }

    #[inline(never)]
    fn return_site_liveness_bleeding() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        read_first_param(r1);
        let _r0 = load64(r10, -8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        read_first_param(r1);
        0
    }

    holds!(
        conditional_stx_in_subprog,
        multiple_callsites_different_offsets,
        nested_fp_passthrough,
        callee_must_write_before_read,
        return_site_liveness_bleeding     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_live_stack.c:1523`.
const _: () = {
    #[inline(never)]
    fn cb_cond_read_with_scalars(
        _index: u64,
        r2: *mut u8,
        scalars: &mut &[u64],
    ) -> i64 {
        let r6 = r2;
        let r0 = next_scalar(scalars);
        if r0 != 0 {
            let _r0 = load64(r6, -8);
        }
        bounded(0, 0, 1).cast_signed()
    }
    #[inline(never)]
    extern "C" fn cb_cond_read(index: u64, data: *mut u8) -> i64 {
        unsafe {
            let call = &mut *data.cast::<ScalarCall<'_, '_>>();
            cb_cond_read_with_scalars(index, call.memory, call.scalars)
        }
    }

    #[inline(never)]
    fn callback_conditional_read_beyond_ctx(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 42;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let r1: u64 = 2;
        let mut r3 = r10;
        r3 = r3.wrapping_offset(-8);
        let r4: u64 = 0;
        scalar_loop(u64::from(low32(r1)), cb_cond_read, r3, r4, scalars);
        0
    }

    #[inline(never)]
    fn cb_write_read_with_scalars(
        _index: u64,
        r2: *mut u8,
        scalars: &mut &[u64],
    ) -> i64 {
        let r6 = r2;
        let r7: u64 = 99;
        store64(r6, -8, r7);
        let _r0 = load64(r6, -8);
        bounded(0, 0, 1).cast_signed()
    }

    #[inline(never)]
    extern "C" fn cb_write_read(index: u64, data: *mut u8) -> i64 {
        unsafe {
            let call = &mut *data.cast::<ScalarCall<'_, '_>>();
            cb_write_read_with_scalars(index, call.memory, call.scalars)
        }
    }

    #[inline(never)]
    fn callback_write_before_read_kills(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 42;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let r1: u64 = 2;
        let mut r3 = r10;
        r3 = r3.wrapping_offset(-8);
        let r4: u64 = 0;
        scalar_loop(u64::from(low32(r1)), cb_write_read, r3, r4, scalars);
        0
    }

    #[inline(never)]
    fn cb_cond_write_read_with_scalars(
        _index: u64,
        r2: *mut u8,
        scalars: &mut &[u64],
    ) -> i64 {
        let r6 = r2;
        let r0 = next_scalar(scalars);
        if r0 != 0 {
            store64(r6, -8, r0);
        }
        let _r0 = load64(r6, -8);
        bounded(0, 0, 1).cast_signed()
    }

    #[inline(never)]
    extern "C" fn cb_cond_write_read(index: u64, data: *mut u8) -> i64 {
        unsafe {
            let call = &mut *data.cast::<ScalarCall<'_, '_>>();
            cb_cond_write_read_with_scalars(index, call.memory, call.scalars)
        }
    }

    #[inline(never)]
    fn callback_conditional_write_preserves(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 42;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let r1: u64 = 2;
        let mut r3 = r10;
        r3 = r3.wrapping_offset(-8);
        let r4: u64 = 0;
        scalar_loop(u64::from(low32(r1)), cb_cond_write_read, r3, r4, scalars);
        0
    }

    #[inline(never)]
    fn cb_read_ctx_with_scalars(
        _index: u64,
        r2: *mut u8,
        scalars: &mut &[u64],
    ) -> i64 {
        let _r0 = load64(r2, 0);
        bounded(0, 0, 1).cast_signed()
    }

    #[inline(never)]
    extern "C" fn cb_read_ctx(index: u64, data: *mut u8) -> i64 {
        unsafe {
            let call = &mut *data.cast::<ScalarCall<'_, '_>>();
            cb_read_ctx_with_scalars(index, call.memory, call.scalars)
        }
    }

    #[inline(never)]
    fn callback_two_calls_different_ctx(scalars: &mut &[u64]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        store64(r10, -8, 0);
        store64(r10, -24, 0);
        let r1: u64 = 1;
        let mut r3 = r10;
        r3 = r3.wrapping_offset(-8);
        let r4: u64 = 0;
        scalar_loop(u64::from(low32(r1)), cb_read_ctx, r3, r4, scalars);
        let r1: u64 = 1;
        let mut r3 = r10;
        r3 = r3.wrapping_offset(-24);
        scalar_loop(u64::from(low32(r1)), cb_read_ctx, r3, r4, scalars);
        0
    }

    holds!(
        callback_conditional_read_beyond_ctx,
        callback_write_before_read_kills,
        callback_conditional_write_preserves,
        callback_two_calls_different_ctx     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:1700` and `:2025`,
/// `transitive_parent_stack_read_unsound` with `mid_fwd` and
/// `grandchild_deref`, and `propagate_callee_ancestor_chain` with
/// `mid_seq_touch`, `nop_callee` and `deref_ancestor`: past the null check
/// of a lookup of the key 0 of `r10 - 32` in `map`, `r10 - 8` holds the
/// value pointer, or 42 where `bpf_get_prandom_u32()` answers non-zero, and
/// `r10 - 8` passes down two local calls to one that loads the slot and
/// loads 8 bytes through it (the second program also stores 99 at `r10 -
/// 16` and passes it to the middle function, which loads it and calls a
/// no-op local function first). `__flag(BPF_F_TEST_STATE_FREQ) __failure
/// __msg("R0 invalid mem access 'scalar'")` (both): the kernel ends both
/// loads on the path of 42.
const _: () = {
    #[inline(never)]
    fn grandchild_deref(r1: *const u8) -> u64 {
        let r0 = load64(r1, 0);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        0
    }

    #[inline(never)]
    fn mid_fwd(r1: *const u8) -> u64 {
        grandchild_deref(r1);
        0
    }

    #[inline(never)]
    fn transitive_parent_stack_read_unsound(
        value: Option<&[u8; 8]>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store32(r10, -32, 0);
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_ptr();
        let r0 = random;
        if r0 != 0 {
            let r1: u64 = 42;
            store64(r10, -8, r1);
        } else {
            store64(r10, -8, address(r6));
        }
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        mid_fwd(r1);
        0
    }

    #[inline(never)]
    fn nop_callee() -> u64 {
        0
    }

    #[inline(never)]
    fn deref_ancestor(r1: *const u8) -> u64 {
        let r0 = load64(r1, 0);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        0
    }

    #[inline(never)]
    fn mid_seq_touch(r1: *const u8, r2: *const u8) -> u64 {
        let r6 = r1;
        let _r0 = load64(r2, 0);
        nop_callee();
        let r1 = r6;
        deref_ancestor(r1);
        0
    }

    #[inline(never)]
    fn propagate_callee_ancestor_chain(
        value: Option<&[u8; 8]>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store32(r10, -32, 0);
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_ptr();
        let r0 = random;
        if r0 != 0 {
            let r1: u64 = 42;
            store64(r10, -8, r1);
        } else {
            store64(r10, -8, address(r6));
        }
        let r1: u64 = 99;
        store64(r10, -16, r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        mid_seq_touch(r1, r2);
        0
    }

    breaks!(
        transitive_parent_stack_read_unsound,
        propagate_callee_ancestor_chain     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:1766` and `:1812`,
/// `two_fp_clear_stack_threshold` with `mid_two_fp_threshold`, and
/// `one_fp_clear_stack_threshold` with `mid_one_fp_threshold`, both with
/// `inner_nop_fptest`: the program hands its unwritten `r10 - 8` to a local
/// function that spills its own `r7 = r10 - 16` at its `r10 - 8` and the
/// argument at its `r10 - 16`, calls a no-op local function on `r1 = r10 -
/// 8` (and `r2` the argument), reloads `r10 - 8` and loads through it.
/// `__log_level(2) __success` with `__msg("15: (79) r0 = *(u64 *)(r1 +0)
/// // r1=fp1-16 r6=fp0-8 r7=fp1-16 fp-8=fp1-16 fp-16=fp0-8")` and
/// `__msg("14: (79) r0 = *(u64 *)(r1 +0)         ; use: fp1-16")`: the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn inner_nop_fptest() -> u64 {
        0
    }

    #[inline(never)]
    fn mid_two_fp_threshold(r1: *mut u8) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r6 = r1;
        let mut r7 = r10;
        r7 = r7.wrapping_offset(-16);
        store64(r10, -8, address(r7));
        store64(r10, -16, address(r6));
        let mut _r1 = r10;
        _r1 = _r1.wrapping_offset(-8);
        let _r2 = r6;
        inner_nop_fptest();
        let r1: *const u8 =
            ptr::with_exposed_provenance(offset(load64(r10, -8)));
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn two_fp_clear_stack_threshold() -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        mid_two_fp_threshold(r1);
        0
    }

    #[inline(never)]
    fn mid_one_fp_threshold(r1: *mut u8) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r6 = r1;
        let mut r7 = r10;
        r7 = r7.wrapping_offset(-16);
        store64(r10, -8, address(r7));
        store64(r10, -16, address(r6));
        let mut _r1 = r10;
        _r1 = _r1.wrapping_offset(-8);
        inner_nop_fptest();
        let r1: *const u8 =
            ptr::with_exposed_provenance(offset(load64(r10, -8)));
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn one_fp_clear_stack_threshold() -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        mid_one_fp_threshold(r1);
        0
    }

    holds!(
        two_fp_clear_stack_threshold,
        one_fp_clear_stack_threshold     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:1955`, `helper_arg_fallback_keeps_scanning`
/// with `helper_snprintf_parent_after_local_fallback`: 42 at `r10 - 8` of
/// the program, whose address a local function hands as `data` of
/// `bpf_snprintf(r10 - 16 + (bpf_get_prandom_u32() & 8), 8,
/// snprintf_u64_fmt, data, 8)`, the format `"%llu"` of a `const char[]`.
/// `__log_level(2) __success __msg("call bpf_snprintf{{.*}}        ; use:
/// fp1-8..-512 fp0-8")`: the kernel loads the program.
const _: () = {
    static SNPRINTF_U64_FMT: [u8; 5] = *b"%llu\0";

    #[inline(never)]
    fn helper_snprintf_parent_after_local_fallback(
        r1: *const u8,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let r6 = r1;
        let mut r0 = next_scalar(scalars);
        r0 &= 8;
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-16);
        r1 = r1.wrapping_add(offset(r0));
        let r2: u64 = 8;
        let r3 = SNPRINTF_U64_FMT.as_ptr();
        let r4 = r6.cast::<u64>();
        let r5: u64 = 8;
        bpf_snprintf(r1, u64::from(low32(r2)), r3, r4, u64::from(low32(r5)));
        0
    }

    #[inline(never)]
    fn helper_arg_fallback_keeps_scanning(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 42;
        store64(r10, -8, r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        helper_snprintf_parent_after_local_fallback(r1, scalars);
        0
    }

    holds!(helper_arg_fallback_keeps_scanning      => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:2136` to `:2351`,
/// `spilled_fp_cross_frame_deref` with `mid_fwd_spilled_ptr` and
/// `load_ptr_deref_grandchild`, `test_merge_nonlocal_live` with
/// `merge_wrapper_a`, `merge_wrapper_b`, `merge_shared_mid` and
/// `merge_leaf_read`, and `bpf_loop_two_callbacks` with `dyn_wrapper_a`,
/// `dyn_wrapper_b`, `mid_dynamic_cb`, `dyn_cb_a` and `dyn_cb_b`: the value
/// pointer of a lookup of the key 0 of `r10 - 32` in `map` spilled at `r10 -
/// 24`, `r10 - 24` spilled at `r10 - 8`, and `r10 - 8` handed down two local
/// calls to one that loads through the spilled pointers to the value; 0 at
/// `r10 - 8` and `r10 - 16`, each handed through its own wrapper to a
/// shared local function that calls one that loads it; and the same two
/// slots, each handed through its own wrapper to a local function that
/// picks `dyn_cb_a` or `dyn_cb_b` on `bpf_get_prandom_u32()` as the callback
/// of `bpf_loop(1, cb, slot, 0)`, which loads its context.
/// `__flag(BPF_F_TEST_STATE_FREQ) __success`, `__log_level(2) __success`
/// with `__msg("5: (85) call pc+{{.*}}                   ; use: fp0-8
/// fp0-16")`, and `__log_level(2) __success` with `__msg("call bpf_loop#181
/// ; use: fp2-8..-512 fp1-8..-512 fp0-8..-512")`: the kernel loads the three
/// programs.
const _: () = {
    #[inline(never)]
    fn load_ptr_deref_grandchild(r1: *const u8) -> u64 {
        let r2: *const u8 = ptr::with_exposed_provenance(offset(load64(r1, 0)));
        let r0 = load64(r2, 0);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        0
    }

    #[inline(never)]
    fn mid_fwd_spilled_ptr(r1: *const u8) -> u64 {
        load_ptr_deref_grandchild(r1);
        0
    }

    #[inline(never)]
    fn spilled_fp_cross_frame_deref(value: Option<&[u8; 8]>) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store32(r10, -32, 0);
        let Some(r0) = value else {
            return 0;
        };
        store64(r10, -24, address(r0.as_ptr()));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        store64(r10, -8, address(r1));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        mid_fwd_spilled_ptr(r1);
        0
    }

    #[inline(never)]
    fn merge_leaf_read(r1: *const u8) -> u64 {
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn merge_shared_mid(r1: *const u8) -> u64 {
        merge_leaf_read(r1);
        0
    }

    #[inline(never)]
    fn merge_wrapper_a(r1: *const u8) -> u64 {
        merge_shared_mid(r1);
        0
    }

    #[inline(never)]
    fn merge_wrapper_b(r1: *const u8) -> u64 {
        merge_shared_mid(r1);
        0
    }

    #[inline(never)]
    fn test_merge_nonlocal_live() -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        merge_wrapper_a(r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-16);
        merge_wrapper_b(r1);
        0
    }

    #[inline(never)]
    extern "C" fn dyn_cb_a(_index: u64, r2: *mut u8) -> i64 {
        let _r0 = load64(r2, 0);
        bounded(0, 0, 1).cast_signed()
    }

    #[inline(never)]
    extern "C" fn dyn_cb_b(_index: u64, r2: *mut u8) -> i64 {
        let _r0 = load64(r2, 0);
        bounded(0, 0, 1).cast_signed()
    }

    #[inline(never)]
    fn mid_dynamic_cb(r1: *mut u8, scalars: &mut &[u64]) -> u64 {
        let r6 = r1;
        let r0 = next_scalar(scalars);
        let r2: extern "C" fn(u64, *mut u8) -> i64 =
            if r0 != 0 { dyn_cb_a } else { dyn_cb_b };
        let r1: u64 = 1;
        let r3 = r6;
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), r2, r3, r4);
        0
    }

    #[inline(never)]
    fn dyn_wrapper_a(r1: *mut u8, scalars: &mut &[u64]) -> u64 {
        mid_dynamic_cb(r1, scalars);
        0
    }

    #[inline(never)]
    fn dyn_wrapper_b(r1: *mut u8, scalars: &mut &[u64]) -> u64 {
        mid_dynamic_cb(r1, scalars);
        0
    }

    #[inline(never)]
    fn bpf_loop_two_callbacks(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        dyn_wrapper_a(r1, scalars);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-16);
        dyn_wrapper_b(r1, scalars);
        0
    }

    holds!(test_merge_nonlocal_live      => [LinuxSafe, XDP]);
    holds!(
        spilled_fp_cross_frame_deref,
        bpf_loop_two_callbacks     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_live_stack.c:2353`.
const _: () = {
    #[inline(never)]
    fn stack_or_non_stack_write(value: Option<&mut [u8; 8]>) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let r0 = match value {
            Some(value) => value.as_mut_ptr(),
            None => r10.wrapping_offset(-8),
        };
        store64(r0, 0, 7);
        load64(r10, -8)
    }

    #[inline(never)]
    fn write_first_read_second(r1: *mut u8, r2: *const u8) -> u64 {
        store64(r1, 0, 42);
        load64(r2, 0)
    }

    #[inline(never)]
    fn forwarding_rw(r1: *mut u8, r2: *const u8) -> u64 {
        write_first_read_second(r1, r2)
    }

    #[inline(never)]
    fn shared_instance_must_write_overwrite() -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        forwarding_rw(r1, r2);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-16);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        forwarding_rw(r1, r2);
        0
    }

    #[inline(never)]
    fn stale_wr_leaf(r1: *mut u8, r2: *const u8) -> u64 {
        store64(r1, 0, 42);
        load64(r2, 0)
    }

    #[inline(never)]
    fn fwd_to_stale_wr(r1: *mut u8, r2: *const u8) -> u64 {
        stale_wr_leaf(r1, r2)
    }

    #[inline(never)]
    fn stale_must_write_cross_callsite(value: Option<&mut [u8; 8]>) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        store64(r10, -8, 0);
        store32(r10, -16, 0);
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        fwd_to_stale_wr(r1, r2);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let r2 = r1;
        fwd_to_stale_wr(r1, r2);
        0
    }

    holds!(
        shared_instance_must_write_overwrite,
        stale_must_write_cross_callsite     => [LinuxSafe, XDP]
    );
    holds!(stack_or_non_stack_write      => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:2493` and `:2516`,
/// `load_acquire_dont_clear_dst` and `imprecise_fill_loses_cross_frame` with
/// `imprecise_fill_cross_frame`: `r0 = r10 - 16` stored at `r10 - 16`, `r0 =
/// load_acquire((u64 *)(r0 + 0))`, the slot reloaded into `r0` and 42 stored
/// through it; and 0 at `r10 - 8` handed to a local function that spills it
/// at its own `r10 - 8`, reloads it through `r10 + r2` with `r2 = -8` and
/// loads through it. `__log_level(2) __success __msg("*(u64 *)(r0 +0) = 42
/// ; def: fp0-16")` and `__success`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn load_acquire_dont_clear_dst() -> u64 {
        let slot = AtomicU64::new(0);
        let r0 = slot.as_ptr().cast::<u8>();
        store64(r0, 0, address(r0));
        let r0: *mut u8 =
            ptr::with_exposed_provenance_mut(offset(slot.load(Acquire)));
        let _ = r0;
        let r0: *mut u8 =
            ptr::with_exposed_provenance_mut(offset(slot.load(Relaxed)));
        store64(r0, 0, 42);
        0
    }

    #[inline(never)]
    fn imprecise_fill_cross_frame(r1: *const u8) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r1));
        let mut r1 = r10;
        let r2 = i64::from(-8_i32).cast_unsigned();
        r1 = r1.wrapping_offset(r2.cast_signed() as isize);
        let r1: *const u8 = ptr::with_exposed_provenance(offset(load64(r1, 0)));
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn imprecise_fill_loses_cross_frame() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        imprecise_fill_cross_frame(r1)
    }

    holds!(
        load_acquire_dont_clear_dst,
        imprecise_fill_loses_cross_frame     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:2562` to `:2780`, the spills of frame
/// pointers through a register whose offset the kernel joins or loses: 0 at
/// `r10 - 24` and `r10 - 32`, `r10 - 24` spilled at `r10 - 8` and `r10 - 32`
/// at `r10 - 16`; then `r10 - 24` stored through `r10 - 8` or `r10 - 16`
/// (picked by `bpf_get_prandom_u32()`) and both spills loaded through
/// (`spill_join_with_multi_off`); `r10 - 24` stored through `r10 + r2` with
/// `r2 = -8` and `r10 - 16` loaded through (`spill_join_with_imprecise_off`);
/// the immediate 0 stored through `r10 - 8` or `r10 - 16` and `r10 - 16`
/// loaded through (`st_imm_join_with_multi_off`); `r10 - 16` spilled at `r10
/// - 8` and the immediate 0 stored through `r10 - 8`
/// (`st_imm_join_with_single_off`); and the immediate 0 stored through `r10
/// + r2` with `r2 = -8` and `r10 - 16` loaded through
/// (`st_imm_join_with_imprecise_off`). `__log_level(2) __success` with
/// `__msg("21: (79) r0 = *(u64 *)(r0 +0)         ; use: fp0-24 fp0-32")` and
/// `__msg("15: (79) r0 = *(u64 *)(r0 +0)         ; use: fp0-24 fp0-32")`,
/// `__log_level(2) __failure` with `__msg("17: (79) r0 = *(u64 *)(r0 +0)
/// ; use: fp0-32")`, and `__log_level(2) __success` with `__msg("5: (7a)
/// *(u64 *)(r1 +0) = 0	fp-8: fp0-16 -> _{{$}}")` and `__msg("13: (79) r0 =
/// *(u64 *)(r0 +0)         ; use: fp0-32")`: the kernel loads four programs
/// and ends the third, whose load reads through the 0 on one path.
const _: () = {
    #[inline(never)]
    fn spill_join_with_multi_off(random: u64) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        store64(r10, -8, address(r1));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        store64(r10, -16, address(r1));
        let r0 = random;
        let r1 = if r0 != 0 {
            r10.wrapping_offset(-8)
        } else {
            r10.wrapping_offset(-16)
        };
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-24);
        store64(r1, 0, address(r2));
        let r0 = load64(r10, -8);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        let r0 = load64(r10, -16);
        load64(ptr::with_exposed_provenance(offset(r0)), 0)
    }

    #[inline(never)]
    fn spill_join_with_imprecise_off() -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        store64(r10, -8, address(r1));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        store64(r10, -16, address(r1));
        let mut r1 = r10;
        let r2 = i64::from(-8_i32).cast_unsigned();
        r1 = r1.wrapping_offset(r2.cast_signed() as isize);
        let mut r3 = r10;
        r3 = r3.wrapping_offset(-24);
        store64(r1, 0, address(r3));
        let r0 = load64(r10, -16);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        0
    }

    #[inline(never)]
    fn st_imm_join_with_multi_off(random: u64) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        store64(r10, -8, address(r1));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        store64(r10, -16, address(r1));
        let r0 = random;
        let r1 = if r0 != 0 {
            r10.wrapping_offset(-8)
        } else {
            r10.wrapping_offset(-16)
        };
        store64(r1, 0, 0);
        let r0 = load64(r10, -16);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        0
    }

    #[inline(never)]
    fn st_imm_join_with_single_off() -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        store64(r10, -8, address(r2));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 0);
        0
    }

    #[inline(never)]
    fn st_imm_join_with_imprecise_off() -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        store64(r10, -8, address(r1));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        store64(r10, -16, address(r1));
        let mut r1 = r10;
        let r2 = i64::from(-8_i32).cast_unsigned();
        r1 = r1.wrapping_offset(r2.cast_signed() as isize);
        store64(r1, 0, 0);
        let r0 = load64(r10, -16);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        0
    }

    holds!(st_imm_join_with_single_off      => [LinuxSafe, XDP]);
    holds!(
        spill_join_with_multi_off,
        spill_join_with_imprecise_off,
        st_imm_join_with_imprecise_off     => [LinuxSafe, XDP]
    );
    breaks!(st_imm_join_with_multi_off      => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:2782`, `imprecise_dst_spill_join` with
/// `imprecise_dst_spill_join_sub`: 0 at `r10 - 24` and the value pointer of
/// a lookup of the key 0 of `r10 - 32` in `map` handed with `r10 - 24` to a
/// local function, which spills its own `r7 = r10 - 16` at its `r10 - 8`,
/// stores the value pointer through `r10 - 24` of the caller or through its
/// own `r10 - 8` (picked by `bpf_get_prandom_u32()`), reloads its `r10 - 8`
/// and stores 42 through it. `__log_level(2) __success __msg("26: (79) r0
/// = *(u64 *)(r10 -8) // r1=IMP3 r6=fp0-24 r7=fp1-16 fp-8=fp1-16|fp1+0")`:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn imprecise_dst_spill_join_sub(
        r1: *mut u8,
        r2: *mut u8,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r6 = r1;
        let r8 = r2;
        store64(r10, -16, 0);
        let mut r7 = r10;
        r7 = r7.wrapping_offset(-16);
        store64(r10, -8, address(r7));
        let r0 = next_scalar(scalars);
        let mut r1 = r6;
        if r0 != 0 {
            r1 = r10;
            r1 = r1.wrapping_offset(-8);
        }
        store64(r1, 0, address(r8));
        let r0: *mut u8 =
            ptr::with_exposed_provenance_mut(offset(load64(r10, -8)));
        store64(r0, 0, 42);
        0
    }

    #[inline(never)]
    fn imprecise_dst_spill_join(
        value: Option<&mut [u8; 8]>,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -24, 0);
        store32(r10, -32, 0);
        let Some(r0) = value else {
            return 0;
        };
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        let r2 = r0.as_mut_ptr();
        imprecise_dst_spill_join_sub(r1, r2, scalars);
        0
    }

    holds!(imprecise_dst_spill_join      => [LinuxSafe, XDP]);
};

/// `progs/verifier_liveness_exp.c:129`, `liveness_exponential_complexity`
/// with `exp_sub1` to `exp_sub7`: the program and the local functions
/// `exp_sub1` to `exp_sub6` each call the next function 50 times, the call
/// `C(fn, off)` handing `r1 = r10 - off` for `off` from 8 to 400 by 8, and
/// `exp_sub7` returns 0, so the call tree holds `50^7` calls of `exp_sub7`.
/// `SEC("?raw_tp") __failure __log_level(2) __msg("liveness analysis
/// exceeded complexity limit")`: the kernel ends the load.
const _: () = {
    macro calls_50 {
        ($r10:ident, $callee:ident) => {
            calls_50!(
                @ $r10, $callee,
                8 16 24 32 40 48 56 64 72 80 88 96 104 112 120 128 136 144
                152 160 168 176 184 192 200 208 216 224 232 240 248 256 264
                272 280 288 296 304 312 320 328 336 344 352 360 368 376 384
                392 400
            )
        },
        (@ $r10:ident, $callee:ident, $($off:literal)*) => {
            $(
                let mut r1 = $r10;
                r1 = r1.wrapping_offset(-$off);
                $callee(r1);
            )*
        },
    }

    #[inline(never)]
    fn exp_sub7(_r1: *const u8) -> u64 {
        0
    }

    #[inline(never)]
    fn exp_sub6(_r1: *const u8) -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub7);
        0
    }

    #[inline(never)]
    fn exp_sub5(_r1: *const u8) -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub6);
        0
    }

    #[inline(never)]
    fn exp_sub4(_r1: *const u8) -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub5);
        0
    }

    #[inline(never)]
    fn exp_sub3(_r1: *const u8) -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub4);
        0
    }

    #[inline(never)]
    fn exp_sub2(_r1: *const u8) -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub3);
        0
    }

    #[inline(never)]
    fn exp_sub1(_r1: *const u8) -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub2);
        0
    }

    #[inline(never)]
    fn liveness_exponential_complexity() -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub1);
        0
    }

    breaks!(liveness_exponential_complexity      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_search_pruning.c:30`.
/// The original accepts these address exits with privilege.
/// Here, scalar-exit rules make those paths negative; the scalar-return
/// companions preserve their input and memory boundaries as positive cases.
const _: () = {
    #[inline(never)]
    fn state_equality_check_way_1(value: Option<&[u8; 8]>) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let r0 = match value {
            Some(value) => load64(value.as_ptr(), 0),
            None => address(r10),
        };
        r0
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn state_equality_check_way_1_scalar_return(
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let r0 = match value {
            Some(value) => load64(value.as_ptr(), 0),
            None => r1,
        };
        r0
    }

    #[inline(never)]
    fn state_equality_check_way_2(value: Option<&[u8; 8]>) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return address(r10);
        };
        load64(r0.as_ptr(), 0)
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn state_equality_check_way_2_scalar_return(
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return r1;
        };
        load64(r0.as_ptr(), 0)
    }

    holds!(
        state_equality_check_way_1_scalar_return,
        state_equality_check_way_2_scalar_return     => [LinuxSafe, XDP]);

    breaks!(state_equality_check_way_1 => [LinuxSafe, XDP]);

    breaks!(state_equality_check_way_2 => [LinuxSafe, XDP]);
};

/// `progs/verifier_search_pruning.c:79`: two comparisons of the
/// zero-extended u32 input leave R0 unwritten on the terminal path.
/// The optional R0 value retains both writes of 0, and the None path
/// executes the original EXIT with the default unwritten register state.
const _: () = {
    #[allow(unused_comparisons)]
    #[inline(never)]
    fn liveness_pruning_and_write_screening(len: u32) -> u64 {
        let r2 = u64::from(len);
        let mut r0: Option<u64> = None;
        if r2 < 0 {
            r0 = Some(0);
        }
        if r2 < 0 {
            r0 = Some(0);
        }
        match r0 {
            Some(r0) => r0,
            None => execute(&[0x0000_0000_0000_0095]),
        }
    }

    breaks!(liveness_pruning_and_write_screening      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_search_pruning.c:96`.
const _: () = {
    #[inline(never)]
    fn varlen_map_value_access_pruning(value: Option<&mut [u8; 48]>) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return 0;
        };
        let mut r1 = load64(r0.as_ptr(), 0);
        let r2 = u64::from(11_u32);
        if r2.cast_signed() <= r1.cast_signed() {
            r1 = u64::from(0_u32);
        }
        r1 = u64::from(low32(r1) << 2);
        let mut r0 = r0.as_mut_ptr();
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    breaks!(
        varlen_map_value_access_pruning     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_search_pruning.c:129`.
const _: () = {
    #[inline(never)]
    fn should_be_verified_nop_operation(
        value: Option<&[u8; 8]>,
        ktime: u64,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r1: u64 = 0;
        store64(r2, 0, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r3 = load64(r0.as_ptr(), 0);
        let r4: u64 = if r3 == 0xbeef { 1 } else { 0 };
        store64(r10, -16, r4);
        let r0 = ktime;
        let r5 = load64(r10, -16);
        if r5 == 0 {
            return r0;
        }
        let r6: u64 = 0;
        let r1: u64 = 0xdead;
        store64(ptr::with_exposed_provenance_mut(offset(r6)), 0, r1);
        r0
    }

    #[inline(never)]
    fn be_verified_invalid_stack_access(
        value: Option<&[u8; 8]>,
        ktime: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r1: u64 = 0;
        store64(r2, 0, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r3 = load64(r0.as_ptr(), 0);
        let r4: u64 = 0;
        if r3 == 0xbeef {
            store64(r10, -24, r4);
        } else {
            store64(r10, -16, r4);
        }
        let r0 = ktime;
        let _r5 = load64(r10, -16);
        r0
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn be_verified_invalid_stack_access_initialized(
        value: Option<&[u8; 8]>,
        ktime: u64,
        slot_16: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r1: u64 = 0;
        store64(r2, 0, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r3 = load64(r0.as_ptr(), 0);
        let r4: u64 = 0;
        if r3 == 0xbeef {
            store64(r10, -24, r4);
            store64(r10, -16, slot_16);
        } else {
            store64(r10, -16, r4);
        }
        let r0 = ktime;
        let _r5 = load64(r10, -16);
        r0
    }

    holds!(be_verified_invalid_stack_access_initialized      => [LinuxSafe, XDP]);
    breaks!(
        should_be_verified_nop_operation     => [LinuxSafe, XDP]
    );

    breaks!(be_verified_invalid_stack_access => [LinuxSafe, XDP]);
};

/// `progs/verifier_search_pruning.c:194` and `:233`, "precision tracking for
/// u32 spill/fill" and "precision tracking for u32 spills, u64 fill": a
/// `tracepoint` program spills `w6 = 32`, or `w6 = 4` where
/// `bpf_get_prandom_u32()` answers non-zero, as 4 bytes at `r10 - 8`, fills
/// it into `r8` and loads 4 bytes at offset `r8` of the value of a lookup of
/// the key 0 of `r10 - 16` in `map_hash_8b`; and a program reaches `w3 /=
/// 0`, the division by the immediate zero, before its 4-byte spills of a
/// random number and `w7 = 0xffffffff` at `r10 - 4` and `r10 - 8`.
/// `__failure __msg("R0 min value is outside of the allowed memory
/// range")` and `__failure __msg("div by zero")`: the kernel ends both
/// loads.
const _: () = {
    #[inline(never)]
    fn tracking_for_u32_spill_fill(
        first: u64,
        second: u64,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r0 = first;
        let mut r6 = u64::from(32_u32);
        if r0 != 0 {
            r6 = u64::from(4_u32);
        }
        let r0 = second;
        let mut _r3: u64 = 0;
        if r0 != 0 {
            _r3 = 0;
        }
        store32(r10, -8, r6);
        let r8 = load32(r10, -8);
        let r1: u64 = 0;
        store64(r10, -16, r1);
        let Some(r0) = value else {
            return 0;
        };
        let mut r0 = r0.as_ptr();
        r0 = r0.wrapping_add(offset(r8));
        let _r1 = load32(r0, 0);
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn for_u32_spills_u64_fill(first: u64, second: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r6 = first;
        let r7 = u64::from(0xffffffff_u32);
        let mut r3: u64 = 1;
        r3 = 1;
        r3 = 1;
        r3 = 1;
        let r0 = second;
        if r0 != 0 {
            r3 = 1;
        }
        r3 = core::polyasm::ebpf::alu::<0x34, 0>(r3, 0);
        store32(r10, -4, r6);
        store32(r10, -8, r7);
        let r8 = load64(r10, -8);
        if r8 == 0xffffffff {
            r3 = 1;
        }
        if r8 != 0xffffffff {
            r3 = core::polyasm::ebpf::alu::<0x34, 0>(r3, 0);
        }
        0
    }

    breaks!(
        tracking_for_u32_spill_fill,
        for_u32_spills_u64_fill     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_search_pruning.c:273`.
const _: () = {
    #[inline(never)]
    fn allocated_stack(context: &[u64; 24], random: u64) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 9];
        let r10 = frame.as_mut_ptr().wrapping_add(9);
        let mut r6 = context;
        let mut r0 = random;
        let mut r7 = r0;
        if r0 != 0 {
            r0 = 0;
            let spilled = r6;
            r6 = spilled;
            store8(r10, -9, r7);
            r7 = load8(r10, -9);
        }
        let _ = (r6, r7);
        'l1: {
            if r0 != 0 {
                break 'l1;
            }
        }
        'l2: {
            if r0 != 0 {
                break 'l2;
            }
        }
        'l3: {
            if r0 != 0 {
                break 'l3;
            }
        }
        'l4: {
            if r0 != 0 {
                break 'l4;
            }
        }
        r0
    }

    #[inline(never)]
    fn and_register_parent_chain_bug(first: u64, second: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r6 = first;
        let r0 = second;
        if r0 <= r6 {
            let r0 = i64::from(0xdeadbeef_u32.cast_signed()).cast_unsigned();
            store64(r10, -8, r0);
        }
        let r1: u64 = 42;
        store8(r10, -8, r1);
        let _r2 = load64(r10, -8);
        0
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn and_register_parent_chain_bug_initialized(
        first: u64,
        second: u64,
        initial: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r6 = first;
        let r0 = second;
        if r0 <= r6 {
            let r0 = i64::from(0xdeadbeef_u32.cast_signed()).cast_unsigned();
            store64(r10, -8, r0);
        } else {
            store64(r10, -8, initial);
        }
        let r1: u64 = 42;
        store8(r10, -8, r1);
        let _r2 = load64(r10, -8);
        0
    }

    holds!(
        allocated_stack,
        and_register_parent_chain_bug_initialized     => [LinuxSafe, XDP]);

    breaks!(and_register_parent_chain_bug => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_search_pruning.c:343`.
const _: () = {
    #[inline(never)]
    fn short_loop1(context: &[u64; 21]) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let mut r7 = load16(r1, 0);
        loop {
            r7 = r7.wrapping_add(0x1ab064b9);
            if r7 & 0x702000 == 0 {
                break;
            }
        }
        r7 &= 0x1ee60e;
        let r7 = r1.wrapping_add(offset(r7));
        'l5: {
            if address(r7).cast_signed() > 0x37d2 {
                break 'l5;
            }
        }
        0
    }

    breaks!(short_loop1      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/compute_live_registers.c:22`.
const _: () = {
    #[inline(never)]
    fn assign_chain() -> u64 {
        let r0: u64 = 42;
        let r1 = r0;
        let r2 = r1;
        let r3 = r2;
        let r4 = r3;
        let r5 = r4;
        let r6 = r5;
        let r7 = r6;
        let r8 = r7;
        let r9 = r8;
        r9
    }

    #[inline(never)]
    fn arithmetics() -> u64 {
        let mut r1: u64 = 7;
        r1 = r1.wrapping_add(7);
        let mut r2: u64 = 7;
        let r3: u64 = 42;
        r2 = r2.wrapping_add(r3);
        let _ = (r1, r2);
        0
    }

    #[inline(never)]
    fn store() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 7);
        let r2: u64 = 42;
        store64(r1, 0, r2);
        store64(r1, 0, r2);
        0
    }

    #[inline(never)]
    fn load() -> u64 {
        let frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(16);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        let r5 = load64(r4, 0);
        r4 = r4.wrapping_offset(-8);
        let _ = r4;
        r5
    }

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn load_initialized(initial: u64) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        store64(r10, -8, initial);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        let r5 = load64(r4, 0);
        r4 = r4.wrapping_offset(-8);
        let _ = r4;
        r5
    }

    #[inline(never)]
    fn endian(len: u32) -> u64 {
        let mut r2 = u64::from(len);
        r2 = identity(r2);
        r2
    }

    holds!(assign_chain, arithmetics, store, load_initialized, endian      => [LinuxSafe, XDP]);

    breaks!(load => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/compute_live_registers.c:132`.
const _: () = {
    #[inline(never)]
    fn atomic(value: Option<&mut [u64; 1]>) -> u64 {
        let mut frame = [0_u8; 8];
        let mut r2 = frame.as_mut_ptr().wrapping_add(8);
        r2 = r2.wrapping_offset(-8);
        let r1: u64 = 0;
        store64(r2, 0, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr().cast::<u8>();
        let mut r1: u64 = 1;
        // SAFETY: `r0` names the 8 bytes of the `__u64` value the lookup
        // answers.
        let word = unsafe { AtomicU64::from_ptr(r0.cast::<u64>()) };
        r1 = word.fetch_add(r1, SeqCst);
        // SAFETY: `r0` names the first 4 bytes of the value.
        unsafe { AtomicU32::from_ptr(r0.cast::<u32>()) }
            .fetch_add(low32(r1), Relaxed);
        r1 = word.swap(r1, SeqCst);
        let r2 = r0;
        let mut r0 = r1;
        // SAFETY: `r2` names the 8 bytes of the value.
        r0 = unsafe { AtomicU64::from_ptr(r2.cast::<u64>()) }
            .compare_exchange(r0, r1, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        r0
    }

    // The matching negative path shifts the atomic address by one byte.
    #[inline(never)]
    fn atomic_misaligned(value: Option<&mut [u64; 2]>) -> u64 {
        let mut frame = [0_u8; 8];
        let mut r2 = frame.as_mut_ptr().wrapping_add(8);
        r2 = r2.wrapping_offset(-8);
        let r1: u64 = 0;
        store64(r2, 0, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr().cast::<u8>().wrapping_add(1);
        let mut r1: u64 = 1;
        // The eight-byte storage starts one byte after a word boundary.
        let word = unsafe { AtomicU64::from_ptr(r0.cast::<u64>()) };
        r1 = word.fetch_add(r1, SeqCst);
        // The eight-byte storage starts one byte after a word boundary.
        unsafe { AtomicU32::from_ptr(r0.cast::<u32>()) }
            .fetch_add(low32(r1), Relaxed);
        r1 = word.swap(r1, SeqCst);
        let r2 = r0;
        let mut r0 = r1;
        // The eight-byte storage starts one byte after a word boundary.
        r0 = unsafe { AtomicU64::from_ptr(r2.cast::<u64>()) }
            .compare_exchange(r0, r1, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        r0
    }

    #[inline(never)]
    fn atomic_load_acq_store_rel() -> u64 {
        let slot = AtomicU64::new(0);
        let r1: u64 = 42;
        slot.store(r1, Release);
        slot.load(Acquire)
    }

    holds!(atomic_load_acq_store_rel      => [LinuxSafe, XDP]);
    holds!(atomic      => [LinuxSafe, XDP]);

    breaks!(atomic_misaligned => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/compute_live_registers.c:193`.
const _: () = {
    #[inline(never)]
    fn if1(context: &[u64; 24]) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        let mut r0: u64 = 1;
        let r2: u64 = 2;
        if r1 <= 0x7 {
            r0 = r2;
        }
        r0
    }

    #[inline(never)]
    fn if2(context: &[u64; 24]) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        let mut r0: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 7;
        if r1 <= r3 {
            r0 = r2;
        }
        r0
    }

    #[inline(never)]
    fn if3_jset_bug(context: &[u64; 24]) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        let mut r0: u64 = 1;
        let r2: u64 = 2;
        if r1 & 0x7 == 0 {
            return r0;
        }
        r0 = r2;
        r0
    }
    holds!(
        if1,
        if2,
        if3_jset_bug     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/compute_live_registers.c:259`.
const _: () = {
    #[inline(never)]
    fn r#loop() -> u64 {
        let mut r1: u64 = 0;
        let mut r2: u64 = 7;
        while r1 <= 0x7 {
            r1 = r1.wrapping_add(1);
            r2 = r2.wrapping_mul(2);
        }
        let _ = r2;
        0
    }

    #[inline(never)]
    fn gotol(context: &[u64; 24]) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        let r2: u64 = 42;
        let r3: u64 = 24;
        if r1 > 0x7 {
            return r3;
        }
        r2
    }

    #[inline(never)]
    fn may_goto(mut count: u64) -> u64 {
        loop {
            let r1: u64 = 1;
            if super::may_goto(&mut count) {
                return r1;
            }
        }
    }

    #[inline(never)]
    fn ldimm64() -> u64 {
        let mut r0: u64 = 0;
        let r2: u64 = 0x7;
        r0 = r0.wrapping_add(r2);
        r0
    }

    holds!(r#loop, ldimm64      => [LinuxSafe, XDP]);
    holds!(gotol      => [LinuxSafe, XDP]);
    holds!(may_goto      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/compute_live_registers.c:348`.
const _: () = {
    #[inline(never)]
    fn ldabs(packet: &[u8]) -> u64 {
        let mut r7: u64 = 0;
        let Some(r0) = legacy_load::<1>(packet, 42) else {
            return 0;
        };
        r7 = r7.wrapping_add(r0);
        let r3: u64 = 42;
        let Some(r0) = legacy_load::<1>(packet, low32(r3).cast_signed()) else {
            return 0;
        };
        r7 = r7.wrapping_add(r0);
        r7
    }

    #[inline(never)]
    fn aux1(r1: u64, r2: u64) -> u64 {
        let mut r0 = r1;
        r0 = r0.wrapping_add(r2);
        r0
    }

    #[inline(never)]
    fn subprog1() -> u64 {
        let r1: u64 = 1;
        let r2: u64 = 2;
        let _r3: u64 = 3;
        aux1(r1, r2);
        0
    }

    holds!(subprog1      => [LinuxSafe, XDP]);
    holds!(ldabs      => [LinuxSafe, XDP]);
};
