//! The frame: the 512 bytes below `r10` (`MAX_BPF_STACK`), the arithmetic
//! the kernel admits on the frame pointer, the accesses at constant and at
//! variable offsets, the reads of bytes the program leaves unwritten, the
//! frame a helper writes (`ARG_PTR_TO_UNINIT_MEM`), and the private frames
//! of the programs the kernel runs on a stack of their own.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_basic_stack.c`: `stack_out_of_bounds`,
//!   `uninitialized_stack1`, `uninitialized_stack2`, `invalid_fp_arithmetic`,
//!   `non_invalid_fp_arithmetic`, `misaligned_read_from_stack`,
//!   `stack_ptr_arith_preserves_frameno` with its local function
//!   `stack_ptr_arith_preserves_frameno_subprog`.
//! - `progs/verifier_direct_stack_access_wraparound.c`:
//!   `with_32_bit_wraparound_test1`, `with_32_bit_wraparound_test2`,
//!   `with_32_bit_wraparound_test3`.
//! - `progs/verifier_stack_ptr.c`: `ptr_to_stack_store_load`,
//!   `load_bad_alignment_on_off`, `load_bad_alignment_on_reg`,
//!   `load_out_of_bounds_low`, `load_out_of_bounds_high`,
//!   `to_stack_check_high_1` to `to_stack_check_high_7`, `to_stack_check_low_1`
//!   to `to_stack_check_low_7`, `stack_mixed_reg_k_1`, `stack_mixed_reg_k_2`,
//!   `stack_mixed_reg_k_3`, `ptr_to_stack_reg`, `stack_pointer_arithmetic`,
//!   `array_map_using_bpf_b`, `stack_check_size_gt_512`,
//!   `stack_check_size_512_with_may_goto_jit`,
//!   `stack_check_size_512_with_may_goto`.
//! - `progs/verifier_raw_stack.c`: `stack_no_skb_load_bytes`,
//!   `skb_load_bytes_negative_len`, `load_bytes_negative_len_2`,
//!   `skb_load_bytes_zero_len`, `skb_load_bytes_no_init`,
//!   `stack_skb_load_bytes_init`, `bytes_spilled_regs_around_bounds`,
//!   `load_bytes_spilled_regs_corruption`, `bytes_spilled_regs_corruption_2`,
//!   `load_bytes_spilled_regs_data`, `load_bytes_invalid_access_1` to
//!   `load_bytes_invalid_access_6`, `skb_load_bytes_large_access`.
//! - `progs/verifier_var_off.c`: `variable_offset_ctx_access`,
//!   `stack_read_priv_vs_unpriv`, `stack_read_var_off_preserves_spilled_zero`,
//!   `stack_read_var_off_preserves_spilled_zero_across_slots`,
//!   `stack_read_var_off_preserves_partial_spilled_zero`,
//!   `stack_read_var_off_partial_spill_with_misc_data`,
//!   `variable_offset_stack_read_uninitialized`, `stack_write_priv_vs_unpriv`,
//!   `stack_write_followed_by_read`, `stack_write_clobbers_spilled_regs`,
//!   `variable_offset_stack_access_unbounded`, `access_max_out_of_bound`,
//!   `zero_sized_access_max_out_of_bound`, `access_min_out_of_bound`,
//!   `access_min_off_min_initialized`, `stack_access_priv_vs_unpriv`,
//!   `variable_offset_stack_access_ok`.
//! - `progs/verifier_private_stack.c`: `private_stack_single_prog`,
//!   `no_private_stack_nested`, `private_stack_nested_1`,
//!   `private_stack_callback`, `private_stack_exception_main_prog`,
//!   `private_stack_exception_sub_prog`, `private_stack_async_callback_1`,
//!   `private_stack_async_callback_2`, `private_stack_max_depth`, `dummy_test`,
//!   with their local functions `cumulative_stack_depth_subprog`,
//!   `loop_callback`, `subprog_exception`, `subprog1`, `subprog2`, `timer_cb1`,
//!   `timer_cb2`.
//! - `progs/test_stack_var_off.c`, with the verdict
//!   `prog_tests/stack_var_off.c` states on
//!   `test_stack_var_off__open_and_load`: `probe`.
//!
//! The family gathers, below `3rd/ubpf/tests`, the stack and the bounds
//! check of the uBPF suite: `stack2.data`, `stack3.data`,
//! `string-stack.data`, `errors/err-stack-oob.data`,
//! `errors/err-address-overflow-offset.data`,
//! `errors/err-address-underflow.data`,
//! `errors/err-integer-overflow-bounds.data`.
//!
//! A program of the suite the kernel judges too reads twice, as the module
//! doc of the eBPF checks states: the uBPF reading under the name of the
//! program carries the eBPF verdict, and the kernel reading under the same
//! name plus `_kernel` opens with the `struct __sk_buff` of
//! `BPF_PROG_TYPE_SOCKET_FILTER`, holds the same instructions and carries the
//! Kernel Safe and Express Data Path verdicts.
//!
//! The family gathers, below the kernel tree, the `INTERNAL` programs of
//! `tests[]` of `lib/test_bpf.c` that store into the frame (`ST_MEM_*`,
//! `STX_MEM_*`, `BPF_STX_MEM`), each under its description in snake case, with
//! the reading the module doc of the eBPF checks gives these programs.

use core::mem::MaybeUninit;

use super::*;

/// `progs/verifier_basic_stack.c:15`, `stack_out_of_bounds` ("stack out of
/// bounds"): `*(u64 *)(r10 + 8) = r1` stores above the frame. `__failure
/// __msg("invalid write to stack") __failure_unpriv`: the kernel ends the
/// load for both loaders.
///
/// The unprivileged loader reads as `stack_out_of_bounds_unprivileged`: the
/// kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn stack_out_of_bounds(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, 8, r1);
        0
    }

    #[inline(never)]
    fn stack_out_of_bounds_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, 8, r1);
        0
    }

    breaks!(
        stack_out_of_bounds,
        stack_out_of_bounds_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_basic_stack.c:28` and `:47`, `uninitialized_stack1`
/// ("uninitialized stack1") and `uninitialized_stack2` ("uninitialized
/// stack2"): the key at `r10 - 8` of `bpf_map_lookup_elem` on the 8-byte
/// map `map_hash_8b`, and the load `r0 = *(u64 *)(r2 - 8)`, read 8 bytes the
/// program leaves unwritten; the first returns the lookup answer. `__success
/// __log_level(4) __msg("... stack 8") __failure_unpriv
/// __msg_unpriv("invalid read from stack")`: the kernel ends both loads for
/// the unprivileged loader.
///
/// The unprivileged loader reads as `uninitialized_stack1_unprivileged` and
/// `uninitialized_stack2_unprivileged`: the kernel ends both loads for it.
const _: () = {
    static MAP_HASH_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1, 0);

    #[inline(never)]
    fn uninitialized_stack1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r2 = r10.wrapping_offset(-8);
        let r0 = bpf_map_lookup_elem(map_hash_8b, r2);
        address(r0)
    }

    #[inline(never)]
    fn uninitialized_stack1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r2 = r10.wrapping_offset(-8);
        let r0 = bpf_map_lookup_elem(map_hash_8b, r2);
        address(r0)
    }

    #[inline(never)]
    fn uninitialized_stack2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let frame = MaybeUninit::<[u8; 8]>::uninit();
        let r2 = frame.as_ptr().cast::<u8>().wrapping_add(8);
        load64(r2, -8)
    }

    #[inline(never)]
    fn uninitialized_stack2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let frame = MaybeUninit::<[u8; 8]>::uninit();
        let r2 = frame.as_ptr().cast::<u8>().wrapping_add(8);
        load64(r2, -8)
    }

    holds!(uninitialized_stack2 => [LinuxSafe, XDP]);
    pending!(uninitialized_stack1 => [LinuxSafe, XDP]);
    breaks!(
        uninitialized_stack1_unprivileged,
        uninitialized_stack2_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_basic_stack.c:61` and `:77`, `invalid_fp_arithmetic`
/// ("invalid fp arithmetic") and `non_invalid_fp_arithmetic` ("non-invalid
/// fp arithmetic"): `r1 = r10; r1 -= 8` subtracts from the frame pointer
/// before the store through `r1`, where the second program stores at
/// `r10 - 8` directly. `__failure __msg("R1 subtraction from stack
/// pointer") __failure_unpriv` and `__success __success_unpriv
/// __retval(0)`: the kernel ends the load of the first program and loads
/// the second for both loaders.
///
/// The unprivileged loader reads as `invalid_fp_arithmetic_unprivileged` and
/// `non_invalid_fp_arithmetic_unprivileged`: the kernel loads
/// `non_invalid_fp_arithmetic` and ends `invalid_fp_arithmetic` for it.
const _: () = {
    #[inline(never)]
    fn invalid_fp_arithmetic(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn invalid_fp_arithmetic_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn non_invalid_fp_arithmetic(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        r0
    }

    #[inline(never)]
    fn non_invalid_fp_arithmetic_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        r0
    }

    holds!(
        non_invalid_fp_arithmetic,
        non_invalid_fp_arithmetic_unprivileged,
        => [LinuxSafe, XDP]
    );
    breaks!(
        invalid_fp_arithmetic,
        invalid_fp_arithmetic_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_basic_stack.c:89`, `misaligned_read_from_stack`
/// ("misaligned read from stack"): `r0 = *(u64 *)(r2 - 4)` with `r2 = r10`
/// reads 8 bytes at an offset of 4. `__failure __msg("misaligned stack
/// access") __failure_unpriv`: the kernel ends the load for both loaders.
///
/// The unprivileged loader reads as `misaligned_read_from_stack_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn misaligned_read_from_stack(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn misaligned_read_from_stack_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    breaks!(
        misaligned_read_from_stack,
        misaligned_read_from_stack_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_basic_stack.c:102`, `stack_ptr_arith_preserves_frameno`
/// ("stack pointer arithmetic preserves frame number"): the local function
/// spills the map value pointer `r1` at its own `r10 - 8`, overwrites the
/// slot with the scalar `r2 = 0` through `r6 = -8 + r10`, and stores through
/// the fill `r7`, a scalar. `__failure __msg("R7 invalid mem access
/// 'scalar'")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn stack_ptr_arith_preserves_frameno_subprog(
        r1: *mut u8,
        r2: u64,
        _r3: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r1));
        let r6 = r10.wrapping_offset(-8);
        store64(r6, 0, r2);
        let _r7 = load64(r10, -8);
        ended()
    }

    #[inline(never)]
    fn stack_ptr_arith_preserves_frameno(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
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

/// `progs/verifier_direct_stack_access_wraparound.c:8` to `:40`, "direct
/// stack access with 32-bit wraparound. test1" to "test3": `r1 = r10` moves
/// by `0x7fffffff`, `0x3fffffff` or `0x1fffffff` twice before a 1-byte store
/// of `w0 = 0` through it. `__failure __msg("fp pointer and 2147483647")`,
/// `__msg("fp pointer and 1073741823")` and `__msg("fp pointer offset
/// 1073741822")`: the kernel ends each load.
///
/// The unprivileged loader reads as
/// `with_32_bit_wraparound_test1_unprivileged`,
/// `with_32_bit_wraparound_test2_unprivileged` and
/// `with_32_bit_wraparound_test3_unprivileged`: the kernel ends the loads for
/// it.
const _: () = {
    #[inline(never)]
    fn with_32_bit_wraparound_test1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add(0x7fffffff);
        r1 = r1.wrapping_add(0x7fffffff);
        let r0 = u64::from(0_u32);
        store8(r1, 0, r0);
        r0
    }

    #[inline(never)]
    fn with_32_bit_wraparound_test1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add(0x7fffffff);
        r1 = r1.wrapping_add(0x7fffffff);
        let r0 = u64::from(0_u32);
        store8(r1, 0, r0);
        r0
    }

    #[inline(never)]
    fn with_32_bit_wraparound_test2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add(0x3fffffff);
        r1 = r1.wrapping_add(0x3fffffff);
        let r0 = u64::from(0_u32);
        store8(r1, 0, r0);
        r0
    }

    #[inline(never)]
    fn with_32_bit_wraparound_test2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add(0x3fffffff);
        r1 = r1.wrapping_add(0x3fffffff);
        let r0 = u64::from(0_u32);
        store8(r1, 0, r0);
        r0
    }

    #[inline(never)]
    fn with_32_bit_wraparound_test3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add(0x1fffffff);
        r1 = r1.wrapping_add(0x1fffffff);
        let r0 = u64::from(0_u32);
        store8(r1, 0, r0);
        r0
    }

    #[inline(never)]
    fn with_32_bit_wraparound_test3_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add(0x1fffffff);
        r1 = r1.wrapping_add(0x1fffffff);
        let r0 = u64::from(0_u32);
        store8(r1, 0, r0);
        r0
    }

    breaks!(
        with_32_bit_wraparound_test1,
        with_32_bit_wraparound_test1_unprivileged,
        with_32_bit_wraparound_test2,
        with_32_bit_wraparound_test2_unprivileged,
        with_32_bit_wraparound_test3,
        with_32_bit_wraparound_test3_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_stack_ptr.c:23` to `:86`, "PTR_TO_STACK store/load" and
/// its four variants: `0xfaceb00c` stored and loaded as 8 bytes at `r10 -
/// 10 + 2` (aligned), at `r10 - 8 + 2` and `r10 - 10 + 8` (offsets of 6 and
/// 2, misaligned), at `r10 - 80000 + 8` (below the frame) and at `r10 - 8 +
/// 8` (the top of the frame). `__success __success_unpriv
/// __retval(0xfaceb00c)` for the first, `__failure __msg("misaligned stack
/// access off -8+2 size 8")`, `__msg("misaligned stack access off -10+8 size
/// 8")`, `__msg("invalid write to stack R1 off=-79992 size=8")` and
/// `__msg("invalid write to stack R1 off=0 size=8")` for the others: the
/// kernel loads the first program and ends the load of the other four.
///
/// The unprivileged loader reads as `ptr_to_stack_store_load_unprivileged`,
/// `load_bad_alignment_on_off_unprivileged`,
/// `load_bad_alignment_on_reg_unprivileged`,
/// `load_out_of_bounds_low_unprivileged` and
/// `load_out_of_bounds_high_unprivileged`: the kernel loads
/// `ptr_to_stack_store_load` and ends `load_bad_alignment_on_off`,
/// `load_bad_alignment_on_reg`, `load_out_of_bounds_low` and
/// `load_out_of_bounds_high` for it.
const _: () = {
    #[inline(never)]
    fn ptr_to_stack_store_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let mut r1 = frame.as_mut_ptr().wrapping_add(8);
        r1 = r1.wrapping_offset(-10);
        let r0 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        store64(r1, 2, r0);
        load64(r1, 2)
    }

    #[inline(never)]
    fn ptr_to_stack_store_load_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let mut r1 = frame.as_mut_ptr().wrapping_add(8);
        r1 = r1.wrapping_offset(-10);
        let r0 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        store64(r1, 2, r0);
        load64(r1, 2)
    }

    #[inline(never)]
    fn load_bad_alignment_on_off(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn load_bad_alignment_on_off_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    #[inline(never)]
    fn load_bad_alignment_on_reg(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn load_bad_alignment_on_reg_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    #[inline(never)]
    fn load_out_of_bounds_low(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-80000);
        let r0 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        store64(r1, 8, r0);
        load64(r1, 8)
    }

    #[inline(never)]
    fn load_out_of_bounds_low_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-80000);
        let r0 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        store64(r1, 8, r0);
        load64(r1, 8)
    }

    #[inline(never)]
    fn load_out_of_bounds_high(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let mut r1 = frame.as_mut_ptr().wrapping_add(8);
        r1 = r1.wrapping_offset(-8);
        let r0 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        store64(r1, 8, r0);
        load64(r1, 8)
    }

    #[inline(never)]
    fn load_out_of_bounds_high_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let mut r1 = frame.as_mut_ptr().wrapping_add(8);
        r1 = r1.wrapping_offset(-8);
        let r0 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        store64(r1, 8, r0);
        load64(r1, 8)
    }

    holds!(
        ptr_to_stack_store_load,
        ptr_to_stack_store_load_unprivileged,
        => [LinuxSafe, XDP]
    );
    breaks!(
        load_bad_alignment_on_off,
        load_bad_alignment_on_off_unprivileged,
        load_bad_alignment_on_reg,
        load_bad_alignment_on_reg_unprivileged,
        load_out_of_bounds_low,
        load_out_of_bounds_low_unprivileged,
        load_out_of_bounds_high,
        load_out_of_bounds_high_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_stack_ptr.c:102` to `:201`, "PTR_TO_STACK check high 1"
/// to "check high 7": a 1-byte store and load of 42 at `r10 - 1` (through
/// `r1 = r10 - 1`, `r1 = r10` with offset `-1`, or `r1 = r10 + 0` with
/// offset `-1`), at `r10 + 0`, at `r10 + (1 << 29) - 1` (with offset 0 or
/// `SHRT_MAX`) and at `r10 + 2 * ((1 << 29) - 1) + SHRT_MAX`. `__success
/// __success_unpriv __retval(42)` for 1 and 2, `__success __failure_unpriv
/// __msg_unpriv("R1 stack pointer arithmetic goes out of range")` for 3,
/// `__failure __msg("invalid write to stack R1 off=0 size=1")`,
/// `__msg("invalid write to stack R1")`, `__msg("invalid write to stack")`
/// and `__msg("fp pointer offset")` for 4 to 7: the kernel loads the first
/// two programs and ends the load of the other five for at least one
/// loader.
///
/// The unprivileged loader reads as `to_stack_check_high_1_unprivileged`,
/// `to_stack_check_high_2_unprivileged`, `to_stack_check_high_3_unprivileged`,
/// `to_stack_check_high_4_unprivileged`, `to_stack_check_high_5_unprivileged`,
/// `to_stack_check_high_6_unprivileged` and
/// `to_stack_check_high_7_unprivileged`: the kernel loads
/// `to_stack_check_high_1` and `to_stack_check_high_2` and ends
/// `to_stack_check_high_3`, `to_stack_check_high_4`, `to_stack_check_high_5`,
/// `to_stack_check_high_6` and `to_stack_check_high_7` for it.
const _: () = {
    #[inline(never)]
    fn to_stack_check_high_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 1];
        let mut r1 = frame.as_mut_ptr().wrapping_add(1);
        r1 = r1.wrapping_offset(-1);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_high_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 1];
        let mut r1 = frame.as_mut_ptr().wrapping_add(1);
        r1 = r1.wrapping_offset(-1);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_high_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 1];
        let r1 = frame.as_mut_ptr().wrapping_add(1);
        let r0: u64 = 42;
        store8(r1, -1, r0);
        load8(r1, -1)
    }

    #[inline(never)]
    fn to_stack_check_high_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 1];
        let r1 = frame.as_mut_ptr().wrapping_add(1);
        let r0: u64 = 42;
        store8(r1, -1, r0);
        load8(r1, -1)
    }

    #[inline(never)]
    fn to_stack_check_high_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 1];
        let mut r1 = frame.as_mut_ptr().wrapping_add(1);
        r1 = r1.wrapping_add(0);
        let r0: u64 = 42;
        store8(r1, -1, r0);
        load8(r1, -1)
    }

    #[inline(never)]
    fn to_stack_check_high_3_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 1];
        let mut r1 = frame.as_mut_ptr().wrapping_add(1);
        r1 = r1.wrapping_add(0);
        let r0: u64 = 42;
        store8(r1, -1, r0);
        load8(r1, -1)
    }

    #[inline(never)]
    fn to_stack_check_high_4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 1];
        let mut r1 = frame.as_mut_ptr().wrapping_add(1);
        r1 = r1.wrapping_add(0);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_high_4_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 1];
        let mut r1 = frame.as_mut_ptr().wrapping_add(1);
        r1 = r1.wrapping_add(0);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_high_5(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add((1 << 29) - 1);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_high_5_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add((1 << 29) - 1);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_high_6(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add((1 << 29) - 1);
        let r0: u64 = 42;
        store8(r1, isize::from(i16::MAX), r0);
        load8(r1, isize::from(i16::MAX))
    }

    #[inline(never)]
    fn to_stack_check_high_6_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add((1 << 29) - 1);
        let r0: u64 = 42;
        store8(r1, isize::from(i16::MAX), r0);
        load8(r1, isize::from(i16::MAX))
    }

    #[inline(never)]
    fn to_stack_check_high_7(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add((1 << 29) - 1);
        r1 = r1.wrapping_add((1 << 29) - 1);
        let r0: u64 = 42;
        store8(r1, isize::from(i16::MAX), r0);
        load8(r1, isize::from(i16::MAX))
    }

    #[inline(never)]
    fn to_stack_check_high_7_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_add((1 << 29) - 1);
        r1 = r1.wrapping_add((1 << 29) - 1);
        let r0: u64 = 42;
        store8(r1, isize::from(i16::MAX), r0);
        load8(r1, isize::from(i16::MAX))
    }

    holds!(
        to_stack_check_high_1,
        to_stack_check_high_1_unprivileged,
        to_stack_check_high_2,
        to_stack_check_high_2_unprivileged,
        to_stack_check_high_3,
        => [LinuxSafe, XDP]
    );
    breaks!(
        to_stack_check_high_3_unprivileged,
        to_stack_check_high_4,
        to_stack_check_high_4_unprivileged,
        to_stack_check_high_5,
        to_stack_check_high_5_unprivileged,
        to_stack_check_high_6,
        to_stack_check_high_6_unprivileged,
        to_stack_check_high_7,
        to_stack_check_high_7_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_stack_ptr.c:221` to `:324`, "PTR_TO_STACK check low 1"
/// to "check low 7": a 1-byte store and load of 42 at `r10 - 512`, at
/// `r10 - 513 + 1`, at `r10 - 513`, at `r10 + INT_MIN`, at `r10 - ((1 <<
/// 29) - 1)` (with offset 0 or `SHRT_MIN`) and at `r10 - 2 * ((1 << 29) -
/// 1) + SHRT_MIN`. `__success __success_unpriv __retval(42)` for 1,
/// `__success __failure_unpriv __msg_unpriv("R1 stack pointer arithmetic
/// goes out of range")` for 2, `__failure __msg("invalid write to stack R1
/// off=-513 size=1")`, `__msg("math between fp pointer")`, `__msg("invalid
/// write to stack")` and `__msg("fp pointer offset")` for 3 to 7: the
/// kernel loads the first program and ends the load of the other six for
/// at least one loader.
///
/// The unprivileged loader reads as `to_stack_check_low_1_unprivileged`,
/// `to_stack_check_low_2_unprivileged`, `to_stack_check_low_3_unprivileged`,
/// `to_stack_check_low_4_unprivileged`, `to_stack_check_low_5_unprivileged`,
/// `to_stack_check_low_6_unprivileged` and `to_stack_check_low_7_unprivileged`:
/// the kernel loads `to_stack_check_low_1` and ends `to_stack_check_low_2`,
/// `to_stack_check_low_3`, `to_stack_check_low_4`, `to_stack_check_low_5`,
/// `to_stack_check_low_6` and `to_stack_check_low_7` for it.
const _: () = {
    #[inline(never)]
    fn to_stack_check_low_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-512);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_low_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-512);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_low_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-513);
        let r0: u64 = 42;
        store8(r1, 1, r0);
        load8(r1, 1)
    }

    #[inline(never)]
    fn to_stack_check_low_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-513);
        let r0: u64 = 42;
        store8(r1, 1, r0);
        load8(r1, 1)
    }

    #[inline(never)]
    fn to_stack_check_low_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-513);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_low_3_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-513);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_low_4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 =
            r1.wrapping_offset(isize::try_from(i32::MIN).unwrap_or(isize::MIN));
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_low_4_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 =
            r1.wrapping_offset(isize::try_from(i32::MIN).unwrap_or(isize::MIN));
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_low_5(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-((1 << 29) - 1));
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_low_5_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-((1 << 29) - 1));
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn to_stack_check_low_6(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-((1 << 29) - 1));
        let r0: u64 = 42;
        store8(r1, isize::from(i16::MIN), r0);
        load8(r1, isize::from(i16::MIN))
    }

    #[inline(never)]
    fn to_stack_check_low_6_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-((1 << 29) - 1));
        let r0: u64 = 42;
        store8(r1, isize::from(i16::MIN), r0);
        load8(r1, isize::from(i16::MIN))
    }

    #[inline(never)]
    fn to_stack_check_low_7(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-((1 << 29) - 1));
        r1 = r1.wrapping_offset(-((1 << 29) - 1));
        let r0: u64 = 42;
        store8(r1, isize::from(i16::MIN), r0);
        load8(r1, isize::from(i16::MIN))
    }

    #[inline(never)]
    fn to_stack_check_low_7_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-((1 << 29) - 1));
        r1 = r1.wrapping_offset(-((1 << 29) - 1));
        let r0: u64 = 42;
        store8(r1, isize::from(i16::MIN), r0);
        load8(r1, isize::from(i16::MIN))
    }

    pending!(
        to_stack_check_low_1,
        to_stack_check_low_1_unprivileged,
        to_stack_check_low_2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        to_stack_check_low_2_unprivileged,
        to_stack_check_low_3,
        to_stack_check_low_3_unprivileged,
        to_stack_check_low_4,
        to_stack_check_low_4_unprivileged,
        to_stack_check_low_5,
        to_stack_check_low_5_unprivileged,
        to_stack_check_low_6,
        to_stack_check_low_6_unprivileged,
        to_stack_check_low_7,
        to_stack_check_low_7_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_stack_ptr.c:344` to `:416`, "PTR_TO_STACK mixed reg/k,
/// 1" to "3", "PTR_TO_STACK reg" and "stack pointer arithmetic": the frame
/// pointer moves by an immediate and by a register holding a constant
/// (`r1 = r10 - 3; r2 = -3; r1 += r2`, `r1 = r10 + r2`, `r7 = r10 - 20 +
/// 4`) before 1-byte or 4-byte accesses that stay inside the frame; the
/// third program returns `r2 = -3`. `__success __success_unpriv`
/// with `__retval(42)`, `__retval(-3)` and `__retval(0)`: the kernel loads
/// each program for both loaders.
///
/// The unprivileged loader reads as `stack_mixed_reg_k_1_unprivileged`,
/// `stack_mixed_reg_k_2_unprivileged`, `stack_mixed_reg_k_3_unprivileged`,
/// `ptr_to_stack_reg_unprivileged` and `stack_pointer_arithmetic_unprivileged`:
/// the kernel loads the programs for it.
const _: () = {
    #[inline(never)]
    fn stack_mixed_reg_k_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn stack_mixed_reg_k_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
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
    fn stack_mixed_reg_k_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn stack_mixed_reg_k_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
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
    fn stack_mixed_reg_k_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn stack_mixed_reg_k_3_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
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
    fn ptr_to_stack_reg(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut frame = [0_u8; 3];
        let mut r1 = frame.as_mut_ptr().wrapping_add(3);
        let r2 = i64::from(-3_i32).cast_unsigned();
        r1 = r1.wrapping_offset(r2.cast_signed() as isize);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn ptr_to_stack_reg_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 3];
        let mut r1 = frame.as_mut_ptr().wrapping_add(3);
        let r2 = i64::from(-3_i32).cast_unsigned();
        r1 = r1.wrapping_offset(r2.cast_signed() as isize);
        let r0: u64 = 42;
        store8(r1, 0, r0);
        load8(r1, 0)
    }

    #[inline(never)]
    fn stack_pointer_arithmetic(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    #[inline(never)]
    fn stack_pointer_arithmetic_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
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

    holds!(
        stack_mixed_reg_k_1,
        stack_mixed_reg_k_1_unprivileged,
        stack_mixed_reg_k_2,
        stack_mixed_reg_k_2_unprivileged,
        stack_mixed_reg_k_3,
        stack_mixed_reg_k_3_unprivileged,
        ptr_to_stack_reg,
        ptr_to_stack_reg_unprivileged,
        stack_pointer_arithmetic,
        stack_pointer_arithmetic_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_stack_ptr.c:440`, `array_map_using_bpf_b` ("store
/// PTR_TO_STACK in R10 to array map using BPF_B"): the low byte of `r10` and
/// of its copy `r9` stored into the first byte of the 48-byte array map
/// value read back equal, so the program returns 42 (2 where the lookup
/// answers null). `SEC("tc") __success __retval(42)`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn array_map_using_bpf_b(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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

    pending!(array_map_using_bpf_b => [LinuxSafe, XDP]);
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
    fn stack_check_size_gt_512(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let mut r1 = frame.as_mut_ptr().wrapping_add(512);
        r1 = r1.wrapping_offset(-520);
        let r0: u64 = 42;
        store64(r1, 0, r0);
        r0
    }

    #[inline(never)]
    fn stack_check_size_512_with_may_goto_jit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        exhausted: bool,
    ) -> u64 {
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

    #[inline(never)]
    fn stack_check_size_512_with_may_goto(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        exhausted: bool,
    ) -> u64 {
        interpreter();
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
    pending!(stack_check_size_512_with_may_goto_jit => [LinuxSafe, XDP]);
    breaks!(stack_check_size_512_with_may_goto => [LinuxSafe, XDP]);
};

/// `progs/verifier_raw_stack.c:8`, `stack_no_skb_load_bytes` ("raw_stack: no
/// skb_load_bytes"): the program sets up the arguments of
/// `bpf_skb_load_bytes`, skips the call and loads the 8 unwritten bytes
/// at `r10 - 8`. `__success __failure_unpriv __msg_unpriv("invalid read
/// from stack R6 off=-8 size=8")`: the kernel ends the load for the
/// unprivileged loader.
///
/// The unprivileged loader reads as `stack_no_skb_load_bytes_unprivileged`: the
/// kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn stack_no_skb_load_bytes(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(8);
        let _r2: u64 = 4;
        let r6 = r10.wrapping_offset(-8);
        let _r3 = r6;
        let _r4: u64 = 8;
        load64(r6, 0)
    }

    #[inline(never)]
    fn stack_no_skb_load_bytes_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(8);
        let _r2: u64 = 4;
        let r6 = r10.wrapping_offset(-8);
        let _r3 = r6;
        let _r4: u64 = 8;
        load64(r6, 0)
    }

    holds!(stack_no_skb_load_bytes => [LinuxSafe, XDP]);
    breaks!(stack_no_skb_load_bytes_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_raw_stack.c:26` to `:84`, the lengths of
/// `bpf_skb_load_bytes` into `r10 - 8` ("raw_stack: skb_load_bytes, negative
/// len", "negative len 2", "zero len", "no init"): `r4 = -8`, `r4 = ~0`,
/// `r4 = 0` and `r4 = 8`; the helper writes the 8 unwritten bytes in the
/// last program before the load reads them. `SEC("tc") __failure
/// __msg("R4 min value is negative")` (twice), `__msg("R4 invalid
/// zero-sized read: u64=[0,0]")` and `__success __retval(0)`: the kernel
/// ends the load of the first three programs and loads the fourth.
const _: () = {
    #[inline(never)]
    fn skb_load_bytes_negative_len(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r2: u64 = 4;
        let r6 = r10.wrapping_offset(-8);
        let r3 = r6;
        let r4 = i64::from(-8_i32).cast_unsigned();
        bpf_skb_load_bytes(skb, u64::from(low32(r2)), r3, u64::from(low32(r4)));
        load64(r6, 0)
    }

    #[inline(never)]
    fn load_bytes_negative_len_2(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r2: u64 = 4;
        let r6 = r10.wrapping_offset(-8);
        let r3 = r6;
        let r4 = i64::from(!0_i32).cast_unsigned();
        bpf_skb_load_bytes(skb, u64::from(low32(r2)), r3, u64::from(low32(r4)));
        load64(r6, 0)
    }

    #[inline(never)]
    fn skb_load_bytes_zero_len(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r2: u64 = 4;
        let r6 = r10.wrapping_offset(-8);
        let r3 = r6;
        let r4: u64 = 0;
        bpf_skb_load_bytes(skb, u64::from(low32(r2)), r3, u64::from(low32(r4)));
        load64(r6, 0)
    }

    #[inline(never)]
    fn skb_load_bytes_no_init(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r2: u64 = 4;
        let r6 = r10.wrapping_offset(-8);
        let r3 = r6;
        let r4: u64 = 8;
        bpf_skb_load_bytes(skb, u64::from(low32(r2)), r3, u64::from(low32(r4)));
        load64(r6, 0)
    }

    breaks!(
        skb_load_bytes_negative_len,
        load_bytes_negative_len_2,
        skb_load_bytes_zero_len,
        => [LinuxSafe, XDP]
    );
    holds!(skb_load_bytes_no_init => [LinuxSafe, XDP]);
};

/// `progs/verifier_raw_stack.c:103` to `:207`, the frames around
/// `bpf_skb_load_bytes` ("raw_stack: skb_load_bytes, init", "spilled regs
/// around bounds", "spilled regs corruption", "spilled regs corruption 2",
/// "spilled regs + data"): the helper writes the 8 bytes at `r6`, keeping
/// the context pointer spilled at `r6 - 8` and `r6 + 8` and turning the one
/// spilled at `r6 + 0` into data, so the loads of `skb->mark`,
/// `skb->priority` and `skb->pkt_type` through the outer fills read the
/// context and the load through the inner fill goes through a scalar.
/// `SEC("tc") __success __retval(0)` for the first, second and fifth,
/// `__failure __msg("R0 invalid mem access 'scalar'")` and `__msg("R3
/// invalid mem access 'scalar'") __flag(BPF_F_ANY_ALIGNMENT)` for the third
/// and fourth: the kernel loads three programs and ends the load of two.
const _: () = {
    #[inline(never)]
    fn stack_skb_load_bytes_init(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2: u64 = 4;
        let r6 = r10.wrapping_offset(-8);
        let r3: u64 = 0xcafe;
        store64(r6, 0, r3);
        let r3 = r6;
        let r4: u64 = 8;
        bpf_skb_load_bytes(skb, u64::from(low32(r2)), r3, u64::from(low32(r4)));
        load64(r6, 0)
    }

    #[inline(never)]
    fn bytes_spilled_regs_around_bounds(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        mark: u32,
        priority: u32,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let r2: u64 = 4;
        let r6 = r10.wrapping_offset(-16);
        store64(r6, -8, address(skb));
        store64(r6, 8, address(skb));
        let r3 = r6;
        let r4: u64 = 8;
        bpf_skb_load_bytes(skb, u64::from(low32(r2)), r3, u64::from(low32(r4)));
        let _r0 = load64(r6, -8);
        let _r2 = load64(r6, 8);
        let r0 = u64::from(mark);
        let r2 = u64::from(priority);
        r0.wrapping_add(r2)
    }

    #[inline(never)]
    fn load_bytes_spilled_regs_corruption(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2: u64 = 4;
        let r6 = r10.wrapping_offset(-8);
        store64(r6, 0, address(skb));
        let r3 = r6;
        let r4: u64 = 8;
        bpf_skb_load_bytes(skb, u64::from(low32(r2)), r3, u64::from(low32(r4)));
        let _r0 = load64(r6, 0);
        ended()
    }

    #[inline(never)]
    fn bytes_spilled_regs_corruption_2(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        mark: u32,
        priority: u32,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let mut frame = [0_u8; 24];
        let r10 = frame.as_mut_ptr().wrapping_add(24);
        let r2: u64 = 4;
        let r6 = r10.wrapping_offset(-16);
        store64(r6, -8, address(skb));
        store64(r6, 0, address(skb));
        store64(r6, 8, address(skb));
        let r3 = r6;
        let r4: u64 = 8;
        bpf_skb_load_bytes(skb, u64::from(low32(r2)), r3, u64::from(low32(r4)));
        let _r0 = load64(r6, -8);
        let _r2 = load64(r6, 8);
        let _r3 = load64(r6, 0);
        let r0 = u64::from(mark);
        let r2 = u64::from(priority);
        let _r0 = r0.wrapping_add(r2);
        ended()
    }

    #[inline(never)]
    fn load_bytes_spilled_regs_data(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        mark: u32,
        priority: u32,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let mut frame = [0_u8; 24];
        let r10 = frame.as_mut_ptr().wrapping_add(24);
        let r2: u64 = 4;
        let r6 = r10.wrapping_offset(-16);
        store64(r6, -8, address(skb));
        store64(r6, 0, address(skb));
        store64(r6, 8, address(skb));
        let r3 = r6;
        let r4: u64 = 8;
        bpf_skb_load_bytes(skb, u64::from(low32(r2)), r3, u64::from(low32(r4)));
        let _r0 = load64(r6, -8);
        let _r2 = load64(r6, 8);
        let r3 = load64(r6, 0);
        let mut r0 = u64::from(mark);
        let r2 = u64::from(priority);
        r0 = r0.wrapping_add(r2);
        r0.wrapping_add(r3)
    }

    holds!(stack_skb_load_bytes_init => [LinuxSafe, XDP]);
    pending!(
        bytes_spilled_regs_around_bounds,
        load_bytes_spilled_regs_data,
        => [LinuxSafe, XDP]
    );
    breaks!(
        load_bytes_spilled_regs_corruption,
        bytes_spilled_regs_corruption_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_raw_stack.c:237` to `:353`, "raw_stack: skb_load_bytes,
/// invalid access 1" to "invalid access 6" and "large access": the helper
/// writes `r4` bytes at `r6`, where `r6`/`r4` stand at `r10 - 513`/8, `r10
/// - 1`/8, `r10 + 0xffffffff`/`0xffffffff` (both sign-extended to -1),
/// `r10 - 1`/`0x7fffffff`, `r10 - 512`/`0x7fffffff`, `r10 - 512`/0 and `r10
/// - 512`/512. `SEC("tc") __failure` with `__msg("invalid write to stack R3
/// off=-513 size=8")`, `__msg("invalid write to stack R3 off=-1 size=8")`,
/// `__msg("R4 min value is negative")`, `__msg("R4 unbounded memory
/// access, use 'var &= const' or 'if (var < const)'")` (twice) and
/// `__msg("invalid zero-sized read")`, and `__success __retval(0)` for the
/// last: the kernel ends the load of the first six programs and loads the
/// seventh.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro access($($name:ident: $off:literal, $len:expr;)+) {
        $(
            #[inline(never)]
            fn $name(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
                let skb = core::ptr::from_ref(skb).cast::<u8>();
                let mut frame = MaybeUninit::<[u8; 512]>::uninit();
                let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(512);
                let r2: u64 = 4;
                let r6 = r10.wrapping_offset($off);
                let r3 = r6;
                let r4: u64 = $len;
                bpf_skb_load_bytes(skb, u64::from(low32(r2)), r3, u64::from(low32(r4)));
                load64(r6, 0)
            }
        )+
    }

    access! {
        load_bytes_invalid_access_1: -513, 8;
        load_bytes_invalid_access_2: -1, 8;
        load_bytes_invalid_access_3: -1, i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        load_bytes_invalid_access_4: -1, 0x7fffffff;
        load_bytes_invalid_access_5: -512, 0x7fffffff;
        load_bytes_invalid_access_6: -512, 0;
        skb_load_bytes_large_access: -512, 512;
    }

    breaks!(
        load_bytes_invalid_access_1,
        load_bytes_invalid_access_2,
        load_bytes_invalid_access_3,
        load_bytes_invalid_access_4,
        load_bytes_invalid_access_5,
        load_bytes_invalid_access_6,
        => [LinuxSafe, XDP]
    );
    pending!(skb_load_bytes_large_access => [LinuxSafe, XDP]);
};

/// `progs/verifier_var_off.c:15`, `variable_offset_ctx_access`
/// ("variable-offset ctx access"): `skb->len & 4` moves the context pointer
/// to `&skb->len` or `&skb->pkt_type` before a 4-byte load through it.
/// `SEC("lwt_in") __failure __msg("variable ctx access var_off=(0x0;
/// 0x4)")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn variable_offset_ctx_access(
        context: &SkBuff<BPF_PROG_TYPE_LWT_IN>,
        len: u32,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut r2 = u64::from(len);
        r2 &= 4;
        let r1 = context.wrapping_add(offset(r2));
        load32(r1, 0)
    }

    breaks!(variable_offset_ctx_access => [LinuxSafe, XDP]);
};

/// `progs/verifier_var_off.c:35` to `:172`, the frame reads at a variable
/// offset ("variable-offset stack read, priv vs unpriv", "... preserves
/// spilled zero", "... preserves spilled zero across slots", "... preserves
/// partial spilled zero", "... partial spill with misc data", "...,
/// uninitialized"): `skb->len` masked to `& 4`, `& 7` or `& 15` moves the
/// frame pointer below `r10 - 8`, `r10 - 16` or `r10 - 15`, and the read
/// answers the zero the program spilled there (`__msg("R3=0")`), which then
/// moves `r10 - 1` by 0 for a 1-byte store; where only 4 bytes of the slot
/// hold the zero, the read answers unknown data and the store through `r10
/// - 1 + r3` leaves the frame; the last program reads bytes it leaves
/// unwritten. `SEC("cgroup/skb")`: `__success __failure_unpriv
/// __msg_unpriv("R2 variable stack access prohibited for !root")
/// __retval(0)` for the first and last, `__success __log_level(2)
/// __retval(0)` for the three zero programs and `__failure __msg("invalid
/// variable-offset write to stack R1")` for the fifth: the kernel loads
/// the three zero programs and ends the load of the other three for at
/// least one loader.
///
/// The unprivileged loader reads as `stack_read_priv_vs_unpriv_unprivileged`
/// and `variable_offset_stack_read_uninitialized_unprivileged`: the kernel ends
/// both loads for it.
const _: () = {
    #[inline(never)]
    fn stack_read_priv_vs_unpriv(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        len: u32,
    ) -> u64 {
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
    fn stack_read_priv_vs_unpriv_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        len: u32,
    ) -> u64 {
        unprivileged();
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
    fn stack_read_var_off_preserves_spilled_zero(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        len: u32,
    ) -> u64 {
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
    fn stack_read_var_off_preserves_spilled_zero_across_slots(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        len: u32,
    ) -> u64 {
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
    fn stack_read_var_off_preserves_partial_spilled_zero(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        len: u32,
    ) -> u64 {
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
    fn stack_read_var_off_partial_spill_with_misc_data(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        len: u32,
    ) -> u64 {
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
    fn variable_offset_stack_read_uninitialized(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        len: u32,
    ) -> u64 {
        let frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(8);
        let mut r2 = u64::from(len);
        r2 &= 4;
        let r2 = r10.wrapping_offset(-8).wrapping_add(offset(r2));
        let _r0 = load32(r2, 0);
        0
    }

    #[inline(never)]
    fn variable_offset_stack_read_uninitialized_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        len: u32,
    ) -> u64 {
        unprivileged();
        let frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(8);
        let mut r2 = u64::from(len);
        r2 &= 4;
        let r2 = r10.wrapping_offset(-8).wrapping_add(offset(r2));
        let _r0 = load32(r2, 0);
        0
    }

    holds!(variable_offset_stack_read_uninitialized => [LinuxSafe, XDP]);
    pending!(
        stack_read_priv_vs_unpriv,
        stack_read_var_off_preserves_spilled_zero,
        stack_read_var_off_preserves_spilled_zero_across_slots,
        stack_read_var_off_preserves_partial_spilled_zero,
        => [LinuxSafe, XDP]
    );
    breaks!(
        stack_read_priv_vs_unpriv_unprivileged,
        stack_read_var_off_partial_spill_with_misc_data,
        variable_offset_stack_read_uninitialized_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_var_off.c:195` to `:269`, the frame writes at a variable
/// offset ("variable-offset stack write, priv vs unpriv", "... followed by
/// read", "... clobbers spilled regs"): `skb->len & 8` moves the frame
/// pointer to `r10 - 8` or `r10 - 16` for an 8-byte store of 0, the second
/// program reads the slot back, and the third stores over the map pointer
/// spilled at `r10 - 8`, so the fill `r2` may hold the 0 and the load
/// `r0 = *(u64 *)(r2 + 8)` goes through a scalar. `SEC("socket")
/// __success __failure_unpriv __msg_unpriv("R2 variable stack access
/// prohibited for !root") __retval(0)` for the first two and `__failure
/// __msg("R2 invalid mem access 'scalar'") __failure_unpriv` for the third:
/// the kernel ends the load of each program for at least one loader.
///
/// The unprivileged loader reads as `stack_write_priv_vs_unpriv_unprivileged`,
/// `stack_write_followed_by_read_unprivileged` and
/// `stack_write_clobbers_spilled_regs_unprivileged`: the kernel ends the loads
/// for it.
const _: () = {
    static MAP_HASH_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1, 0);

    #[inline(never)]
    fn stack_write_priv_vs_unpriv(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        len: u32,
    ) -> u64 {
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
    fn stack_write_priv_vs_unpriv_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        len: u32,
    ) -> u64 {
        unprivileged();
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
    fn stack_write_followed_by_read(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        len: u32,
    ) -> u64 {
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

    #[inline(never)]
    fn stack_write_followed_by_read_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        len: u32,
    ) -> u64 {
        unprivileged();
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

    #[inline(never)]
    fn stack_write_clobbers_spilled_regs(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        len: u32,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let _r6: u64 = 0;
        let r0 = map_hash_8b;
        let mut r2 = u64::from(len);
        r2 &= 8;
        let r2 = r10.wrapping_offset(-16).wrapping_add(offset(r2));
        store64(r10, -8, address(r0));
        let r0: u64 = 0;
        store64(r2, 0, r0);
        let _r2 = load64(r10, -8);
        ended()
    }

    #[inline(never)]
    fn stack_write_clobbers_spilled_regs_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        len: u32,
    ) -> u64 {
        unprivileged();
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let _r6: u64 = 0;
        let r0 = map_hash_8b;
        let mut r2 = u64::from(len);
        r2 &= 8;
        let r2 = r10.wrapping_offset(-16).wrapping_add(offset(r2));
        store64(r10, -8, address(r0));
        let r0: u64 = 0;
        store64(r2, 0, r0);
        let _r2 = load64(r10, -8);
        ended()
    }

    holds!(
        stack_write_priv_vs_unpriv,
        stack_write_followed_by_read,
        => [LinuxSafe, XDP]
    );
    breaks!(
        stack_write_priv_vs_unpriv_unprivileged,
        stack_write_followed_by_read_unprivileged,
        stack_write_clobbers_spilled_regs,
        stack_write_clobbers_spilled_regs_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_var_off.c:316` to `:499`, the frame regions a helper
/// reads or writes at a variable offset ("indirect variable-offset stack
/// access, unbounded", "max out of bound", "zero-sized, max out of bound",
/// "min out of bound", "min_off < min_initialized", "priv vs unpriv",
/// "ok"): `bpf_getsockopt` writes 8 bytes at `r10 - 16 + bytes_received`,
/// `bytes_received` checked `s>= 0` alone; `bpf_map_lookup_elem` reads its
/// 8-byte key at `r10 - 8 + (len & 4)`, `r10 - 516 + (len & 4)` or `r10 -
/// 16 + (len & 4)` with the top 8 or 16 bytes written; and
/// `bpf_probe_read_kernel` writes 0 bytes at `r10 - 16 + (len & 63)`.
/// `__failure` with `__msg("invalid unbounded variable-offset write to
/// stack R4")`, `__msg("invalid variable-offset read from stack R2")`,
/// `__msg("invalid variable-offset write to stack R1")` and
/// `__msg("invalid variable-offset read from stack R2")` for the first
/// four; `__success __failure_unpriv __msg_unpriv("R2 variable stack access
/// prohibited for !root")` for the fifth and sixth; `SEC("lwt_in")
/// __success __retval(0)` for the seventh: the kernel ends the first four
/// loads and loads the last three programs for the privileged loader.
///
/// The unprivileged loader reads as
/// `access_min_off_min_initialized_unprivileged` and
/// `stack_access_priv_vs_unpriv_unprivileged`: the kernel ends both loads for
/// it.
const _: () = {
    static MAP_HASH_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1, 0);

    #[inline(never)]
    fn variable_offset_stack_access_unbounded(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        bytes_received: u64,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r2: u64 = 6;
        let r3: u64 = 28;
        let r4: u64 = 0;
        store64(r10, -16, r4);
        let r4: u64 = 0;
        store64(r10, -8, r4);
        let r4 = bytes_received;
        if r4.cast_signed() >= 0 {
            let r4 = r10.wrapping_offset(-16).wrapping_add(offset(r4));
            let r5: u64 = 8;
            bpf_getsockopt(
                context,
                i64::from(low32(r2).cast_signed()).cast_unsigned(),
                i64::from(low32(r3).cast_signed()).cast_unsigned(),
                r4,
                i64::from(low32(r5).cast_signed()).cast_unsigned(),
            );
        }
        0
    }

    #[inline(never)]
    fn access_max_out_of_bound(
        _context: &SkBuff<BPF_PROG_TYPE_LWT_IN>,
        len: u32,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2: u64 = 0;
        store64(r10, -8, r2);
        let mut r2 = u64::from(len);
        r2 &= 4;
        let r2 = r10.wrapping_offset(-8).wrapping_add(offset(r2));
        bpf_map_lookup_elem(map_hash_8b, r2);
        0
    }

    #[inline(never)]
    fn zero_sized_access_max_out_of_bound(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        len: u32,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r0: u64 = 0;
        store64(r10, -16, r0);
        store64(r10, -8, r0);
        let mut r1 = u64::from(len);
        r1 &= 63;
        let r1 = r10.wrapping_offset(-16).wrapping_add(offset(r1));
        let r2: u64 = 0;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            u64::from(low32(r2)),
            core::ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn access_min_out_of_bound(
        _context: &SkBuff<BPF_PROG_TYPE_LWT_IN>,
        len: u32,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = MaybeUninit::<[u8; 512]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(512);
        let r2: u64 = 0;
        store64(r10, -8, r2);
        let mut r2 = u64::from(len);
        r2 &= 4;
        let r2 = r10.wrapping_offset(-516).wrapping_add(offset(r2));
        bpf_map_lookup_elem(map_hash_8b, r2);
        0
    }

    #[inline(never)]
    fn access_min_off_min_initialized(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        len: u32,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let r2: u64 = 0;
        store64(r10, -8, r2);
        let mut r2 = u64::from(len);
        r2 &= 4;
        let r2 = r10.wrapping_offset(-16).wrapping_add(offset(r2));
        bpf_map_lookup_elem(map_hash_8b, r2);
        0
    }

    #[inline(never)]
    fn access_min_off_min_initialized_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        len: u32,
    ) -> u64 {
        unprivileged();
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let r2: u64 = 0;
        store64(r10, -8, r2);
        let mut r2 = u64::from(len);
        r2 &= 4;
        let r2 = r10.wrapping_offset(-16).wrapping_add(offset(r2));
        bpf_map_lookup_elem(map_hash_8b, r2);
        0
    }

    #[inline(never)]
    fn stack_access_priv_vs_unpriv(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        len: u32,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r2: u64 = 0;
        store64(r10, -16, r2);
        let r2: u64 = 0;
        store64(r10, -8, r2);
        let mut r2 = u64::from(len);
        r2 &= 4;
        let r2 = r10.wrapping_offset(-16).wrapping_add(offset(r2));
        bpf_map_lookup_elem(map_hash_8b, r2);
        0
    }

    #[inline(never)]
    fn stack_access_priv_vs_unpriv_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        len: u32,
    ) -> u64 {
        unprivileged();
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r2: u64 = 0;
        store64(r10, -16, r2);
        let r2: u64 = 0;
        store64(r10, -8, r2);
        let mut r2 = u64::from(len);
        r2 &= 4;
        let r2 = r10.wrapping_offset(-16).wrapping_add(offset(r2));
        bpf_map_lookup_elem(map_hash_8b, r2);
        0
    }

    #[inline(never)]
    fn variable_offset_stack_access_ok(
        _context: &SkBuff<BPF_PROG_TYPE_LWT_IN>,
        len: u32,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r2: u64 = 0;
        store64(r10, -16, r2);
        let r2: u64 = 0;
        store64(r10, -8, r2);
        let mut r2 = u64::from(len);
        r2 &= 4;
        let r2 = r10.wrapping_offset(-16).wrapping_add(offset(r2));
        bpf_map_lookup_elem(map_hash_8b, r2);
        0
    }

    holds!(
        access_min_off_min_initialized,
        stack_access_priv_vs_unpriv,
        variable_offset_stack_access_ok,
        => [LinuxSafe, XDP]
    );
    breaks!(
        variable_offset_stack_access_unbounded,
        access_max_out_of_bound,
        zero_sized_access_max_out_of_bound,
        access_min_out_of_bound,
        access_min_off_min_initialized_unprivileged,
        stack_access_priv_vs_unpriv_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_private_stack.c:25` to `:144`, "Private stack, single
/// prog", "No private stack", "Private stack, subtree > MAX_BPF_STACK" and
/// "Private stack, callback": an 8-byte store of 42 at `r10 - 256` or `r10
/// - 8`; a store at `r10 - 512` followed by a call of
/// `cumulative_stack_depth_subprog`, whose 32-byte frame brings the chain
/// to 544 bytes, which the kernel admits for a `kprobe` program running on
/// a private stack (`__msg("stack depth max 512")`, `__msg("subprog 0
/// (private_stack_nested_1) main {{.*}} stack 512")`, `__msg("subprog 1
/// (cumulative_stack_depth_subprog) static {{.*}} stack 32")`); and the
/// same chain under `bpf_loop` through `loop_callback`. `SEC("kprobe")`,
/// `SEC("raw_tp")`, `__success`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn private_stack_single_prog(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> u64 {
        let mut frame = [0_u8; 256];
        let r10 = frame.as_mut_ptr().wrapping_add(256);
        let r1: u64 = 42;
        store64(r10, -256, r1);
        0
    }

    #[inline(never)]
    fn no_private_stack_nested(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 42;
        store64(r10, -8, r1);
        0
    }

    #[inline(never)]
    fn cumulative_stack_depth_subprog() -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        let r1: u64 = 41;
        store64(r10, -32, r1);
        bpf_get_smp_processor_id()
    }

    #[inline(never)]
    fn private_stack_nested_1(_context: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r1: u64 = 42;
        store64(r10, -512, r1);
        cumulative_stack_depth_subprog();
        0
    }

    #[inline(never)]
    extern "C" fn loop_callback(_index: u64, _ctx: *mut u8) -> i64 {
        let _r0 = bpf_get_prandom_u32();
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r1: u64 = 42;
        store64(r10, -512, r1);
        cumulative_stack_depth_subprog();
        0
    }

    #[inline(never)]
    fn private_stack_callback(_context: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        let r1: u64 = 1;
        let r3: u64 = 0;
        let r4: u64 = 0;
        bpf_loop(
            u64::from(low32(r1)),
            loop_callback,
            core::ptr::with_exposed_provenance_mut(offset(r3)),
            r4,
        );
        0
    }

    holds!(
        private_stack_single_prog,
        no_private_stack_nested,
        => [LinuxSafe, XDP]
    );
    pending!(
        private_stack_nested_1,
        private_stack_callback,
        => [LinuxSafe, XDP]
    );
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
    fn private_stack_exception_main_prog(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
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
    fn private_stack_exception_sub_prog(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r1: u64 = 42;
        store64(r10, -512, r1);
        subprog_exception();
        0
    }

    holds!(
        private_stack_exception_main_prog,
        private_stack_exception_sub_prog,
        => [LinuxSafe, XDP]
    );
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
    /// `struct elem` (`progs/verifier_private_stack.c`, 272 bytes): `t` 0,
    /// `pad` 16.
    #[repr(C)]
    struct Elem {
        t: BpfTimer,
        pad: [u8; 256],
    }

    static ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 272, 1, 0).value::<Elem>();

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
    extern "C" fn timer_cb1(
        _map: *const BpfMap,
        key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        subprog1(key);
        0
    }

    #[inline(never)]
    extern "C" fn timer_cb2(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        0
    }

    #[inline(never)]
    fn private_stack_async_callback_1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        value: Option<&mut [u8; 272]>,
    ) -> u64 {
        let array = &raw const ARRAY;
        let mut array_key: i32 = 0;
        let Some(value) = value else {
            return 0;
        };
        let arr_timer = value.as_mut_ptr();
        bpf_timer_init(arr_timer, array, 1);
        bpf_timer_set_callback(arr_timer, timer_cb2);
        bpf_timer_start(arr_timer, 0, 0);
        subprog1(&raw mut array_key);
        0
    }

    #[inline(never)]
    fn private_stack_async_callback_2(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        value: Option<&mut [u8; 272]>,
    ) -> u64 {
        let array = &raw const ARRAY;
        let mut array_key: i32 = 0;
        let Some(value) = value else {
            return 0;
        };
        let arr_timer = value.as_mut_ptr();
        bpf_timer_init(arr_timer, array, 1);
        bpf_timer_set_callback(arr_timer, timer_cb1);
        bpf_timer_start(arr_timer, 0, 0);
        subprog1(&raw mut array_key);
        0
    }

    #[inline(never)]
    fn private_stack_max_depth(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let x: i32 = 0;
        subprog1(&raw const x);
        0
    }

    holds!(private_stack_max_depth => [LinuxSafe, XDP]);
    pending!(
        private_stack_async_callback_1,
        private_stack_async_callback_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_private_stack.c:378`, `dummy_test` ("private stack is not
/// supported, use a dummy test"): the program an architecture outside x86
/// and arm64 builds in place of the file, returning 0. `SEC("kprobe")
/// __success`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn dummy_test(_context: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        0
    }

    holds!(dummy_test => [LinuxSafe, XDP]);
};

/// `progs/test_stack_var_off.c:11`, `probe`: the
/// `tracepoint/syscalls/sys_enter_nanosleep` program returns 0 where the
/// upper half of `bpf_get_current_pid_tgid()` differs from the global
/// `test_pid`, copies the 4 bytes of the global `input` to the start of the
/// 16-byte frame buffer `stack_buf`, takes `len = stack_buf[0] & 0xf` and
/// `last = (len - 1) & 0xf`, writes 42 at the variable offset `len` and
/// stores the byte at the variable offset `last`, sign-extended, into the
/// global `probe_res`, a read of bytes the privileged loader may leave
/// unwritten; it returns 0. `prog_tests/stack_var_off.c` states
/// `CHECK(!skel, "skel_open", "failed to open skeleton\n")` on
/// `test_stack_var_off__open_and_load()`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn probe(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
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

    holds!(probe => [LinuxSafe, XDP]);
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

/// `3rd/ubpf/tests/stack3.data`, `stack3`: `stdw [%r10-256], 123; stdw
/// [%r10-512], 456; mov %r2, %r10; sub %r2, 256; ldxdw %r0, [%r2]; sub %r2,
/// 256; ldxdw %r1, [%r2]; add %r0, %r1`, both slots inside the stack the
/// interpreter checks (`-- result 0x243`): uBPF loads the program. The kernel
/// ends the same form, a subtraction from the frame pointer (`R2 subtraction
/// from stack pointer prohibited`, `progs/verifier_basic_stack.c`, "invalid
/// fp arithmetic"): the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn stack3() -> u64 {
        let mut frame = MaybeUninit::<[u8; 512]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(512);
        store64(r10, -256, 123);
        store64(r10, -512, 456);
        let mut r2 = r10;
        r2 = r2.wrapping_sub(256);
        let mut r0 = load64(r2, 0);
        r2 = r2.wrapping_sub(256);
        let r1 = load64(r2, 0);
        r0 = r0.wrapping_add(r1);
        r0
    }

    #[inline(never)]
    fn stack3_kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut frame = MaybeUninit::<[u8; 512]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(512);
        store64(r10, -256, 123);
        store64(r10, -512, 456);
        let mut r2 = r10;
        r2 = r2.wrapping_sub(256);
        let mut r0 = load64(r2, 0);
        r2 = r2.wrapping_sub(256);
        let r1 = load64(r2, 0);
        r0 = r0.wrapping_add(r1);
        r0
    }

    holds!(stack3 => [EBPF]);
    breaks!(stack3_kernel => [LinuxSafe, XDP]);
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
        let mut frame = MaybeUninit::<[u8; 512]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(512);
        store8(r10, 0, 0);
        ended()
    }

    #[inline(never)]
    fn err_stack_oob_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 512]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(512);
        store8(r10, 0, 0);
        ended()
    }

    #[inline(never)]
    fn err_address_overflow_offset() -> u64 {
        let _r6 = i64::from(-16_i32).cast_unsigned();
        ended()
    }

    #[inline(never)]
    fn err_address_overflow_offset_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r6 = i64::from(-16_i32).cast_unsigned();
        ended()
    }

    #[inline(never)]
    fn err_address_underflow() -> u64 {
        let _r6: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn err_address_underflow_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r6: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn err_integer_overflow_bounds() -> u64 {
        let mut r6: u64 = 0;
        r6 = r6.wrapping_sub(1);
        let _r6 = r6;
        ended()
    }

    #[inline(never)]
    fn err_integer_overflow_bounds_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r6: u64 = 0;
        r6 = r6.wrapping_sub(1);
        let _r6 = r6;
        ended()
    }

    breaks!(
        err_stack_oob,
        err_address_overflow_offset,
        err_address_underflow,
        err_integer_overflow_bounds,
        => [EBPF]
    );
    breaks!(
        err_stack_oob_kernel,
        err_address_overflow_offset_kernel,
        err_address_underflow_kernel,
        err_integer_overflow_bounds_kernel,
        => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:8689` to `:8799`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `BPF_STX_MEM`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:8689`, "BPF_STX_MEM | BPF_B" (`{ { 0, 0 } }`): the kernel and uBPF load
///   it.
/// - `:8711`, "BPF_STX_MEM | BPF_B, MSB set" (`{ { 0, 0 } }`): the kernel and
///   uBPF load it.
/// - `:8733`, "BPF_STX_MEM | BPF_H" (`{ { 0, 0 } }`): the kernel and uBPF load
///   it.
/// - `:8755`, "BPF_STX_MEM | BPF_H, MSB set" (`{ { 0, 0 } }`): the kernel and
///   uBPF load it.
/// - `:8777`, "BPF_STX_MEM | BPF_W" (`{ { 0, 0 } }`): the kernel and uBPF load
///   it.
/// - `:8799`, "BPF_STX_MEM | BPF_W, MSB set" (`{ { 0, 0 } }`): the kernel and
///   uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bpf_stx_mem_bpf_b(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn bpf_stx_mem_bpf_b_msb_set(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn bpf_stx_mem_bpf_h(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn bpf_stx_mem_bpf_h_msb_set(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn bpf_stx_mem_bpf_w(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn bpf_stx_mem_bpf_w_msb_set(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    holds!(
        bpf_stx_mem_bpf_b,
        bpf_stx_mem_bpf_b_msb_set,
        bpf_stx_mem_bpf_h,
        bpf_stx_mem_bpf_h_msb_set,
        bpf_stx_mem_bpf_w,
        bpf_stx_mem_bpf_w_msb_set,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:8822` to `:8835`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ST_MEM_B`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:8822`, "ST_MEM_B: Store/Load byte: max negative" (`{ { 0, 255 } }`): the
///   kernel and uBPF load it.
/// - `:8835`, "ST_MEM_B: Store/Load byte: max positive" (`{ { 0, 127 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn st_mem_b_store_load_byte_max_negative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store8(r10, -40, 255);
        let r0 = load8(r10, -40);
        r0
    }

    #[inline(never)]
    fn st_mem_b_store_load_byte_max_positive(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store16(r10, -40, 127);
        let r0 = load16(r10, -40);
        r0
    }

    holds!(
        st_mem_b_store_load_byte_max_negative,
        st_mem_b_store_load_byte_max_positive,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:8848`, the `INTERNAL` program of `tests[]` whose description
/// opens with `STX_MEM_B`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:8848`, "STX_MEM_B: Store/Load byte: max negative" (`{ { 0, 255 } }`):
///   the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn stx_mem_b_store_load_byte_max_negative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

/// `lib/test_bpf.c:8862` to `:8875`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ST_MEM_H`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:8862`, "ST_MEM_H: Store/Load half word: max negative" (`{ { 0, 65535 }
///   }`): the kernel and uBPF load it.
/// - `:8875`, "ST_MEM_H: Store/Load half word: max positive" (`{ { 0, 32767 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn st_mem_h_store_load_half_word_max_negative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store16(r10, -40, 65535);
        let r0 = load16(r10, -40);
        r0
    }

    #[inline(never)]
    fn st_mem_h_store_load_half_word_max_positive(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store16(r10, -40, 32767);
        let r0 = load16(r10, -40);
        r0
    }

    holds!(
        st_mem_h_store_load_half_word_max_negative,
        st_mem_h_store_load_half_word_max_positive,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:8888`, the `INTERNAL` program of `tests[]` whose description
/// opens with `STX_MEM_H`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:8888`, "STX_MEM_H: Store/Load half word: max negative" (`{ { 0, 65535 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn stx_mem_h_store_load_half_word_max_negative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

/// `lib/test_bpf.c:8902` to `:8915`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ST_MEM_W`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:8902`, "ST_MEM_W: Store/Load word: max negative" (`{ { 0, 0xffffffff }
///   }`): the kernel and uBPF load it.
/// - `:8915`, "ST_MEM_W: Store/Load word: max positive" (`{ { 0, 0x7fffffff }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn st_mem_w_store_load_word_max_negative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store32(r10, -40, 0xffffffff);
        let r0 = load32(r10, -40);
        r0
    }

    #[inline(never)]
    fn st_mem_w_store_load_word_max_positive(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store32(r10, -40, 0x7fffffff);
        let r0 = load32(r10, -40);
        r0
    }

    holds!(
        st_mem_w_store_load_word_max_negative,
        st_mem_w_store_load_word_max_positive,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:8928`, the `INTERNAL` program of `tests[]` whose description
/// opens with `STX_MEM_W`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:8928`, "STX_MEM_W: Store/Load word: max negative" (`{ { 0, 0xffffffff }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn stx_mem_w_store_load_word_max_negative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

/// `lib/test_bpf.c:8942` to `:8973`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ST_MEM_DW`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:8942`, "ST_MEM_DW: Store/Load double word: max negative" (`{ { 0,
///   0xffffffff } }`): the kernel and uBPF load it.
/// - `:8955`, "ST_MEM_DW: Store/Load double word: max negative 2" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:8973`, "ST_MEM_DW: Store/Load double word: max positive" (`{ { 0,
///   0x7fffffff } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn st_mem_dw_store_load_double_word_max_negative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store64(r10, -40, 0xffffffffffffffff);
        let r0 = load64(r10, -40);
        r0
    }

    #[inline(never)]
    fn st_mem_dw_store_load_double_word_max_negative_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn st_mem_dw_store_load_double_word_max_positive(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0 = u64::from(1_u32);
        store64(r10, -40, 0x7fffffff);
        let r0 = load64(r10, -40);
        r0
    }

    holds!(
        st_mem_dw_store_load_double_word_max_negative,
        st_mem_dw_store_load_double_word_max_negative_2,
        st_mem_dw_store_load_double_word_max_positive,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:8986` to `:9018`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `STX_MEM_DW`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:8986`, "STX_MEM_DW: Store/Load double word: max negative" (`{ { 0,
///   0xffffffff } }`): the kernel and uBPF load it.
/// - `:9000`, "STX_MEM_DW: Store double word: first word in memory" (`{ { 0,
///   0x89abcdef } }`): the kernel and uBPF load it.
/// - `:9018`, "STX_MEM_DW: Store double word: second word in memory" (`{ { 0,
///   0x1234567 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn stx_mem_dw_store_load_double_word_max_negative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0: u64 = 0;
        let r1: u64 = 0xffffffffffffffff;
        store64(r10, -40, r1);
        let r0 = load64(r10, -40);
        r0
    }

    #[inline(never)]
    fn stx_mem_dw_store_double_word_first_word_in_memory(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0: u64 = 0;
        let r1: u64 = 0x123456789abcdef;
        store64(r10, -40, r1);
        let r0 = load32(r10, -40);
        r0
    }

    #[inline(never)]
    fn stx_mem_dw_store_double_word_second_word_in_memory(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 40];
        let r10 = frame.as_mut_ptr().wrapping_add(40);
        let _r0: u64 = 0;
        let r1: u64 = 0x123456789abcdef;
        store64(r10, -40, r1);
        let r0 = load32(r10, -36);
        r0
    }

    holds!(
        stx_mem_dw_store_load_double_word_max_negative,
        stx_mem_dw_store_double_word_first_word_in_memory,
        stx_mem_dw_store_double_word_second_word_in_memory,
        => [EBPF, LinuxSafe, XDP]
    );
};
