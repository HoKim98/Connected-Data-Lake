//! Helper arguments: the memory and size pairs a helper reads or writes, the
//! bounds of a variable size on the frame, a map value and the packet, the
//! sizes of zero and the null pointers each argument type admits, the
//! frame bytes an unprivileged loader writes before a helper reads them,
//! map values handed to helpers at constant and variable offsets, the
//! stack trace and ring buffer helpers, cgroup storage, the size argument
//! of a kfunc, the integer pointers a helper writes, and the helper calls
//! the JIT inlines.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_helper_access_var_len.c`:
//!   `bitwise_and_jmp_correct_bounds`, `stack_bitwise_and_zero_included`,
//!   `bitwise_and_jmp_wrong_max`, `memory_stack_jmp_correct_bounds`,
//!   `stack_jmp_signed_correct_bounds`, `memory_stack_jmp_bounds_offset`,
//!   `memory_stack_jmp_wrong_max`, `stack_jmp_no_max_check`,
//!   `stack_jmp_no_min_check`, `jmp_signed_no_min_check`,
//!   `memory_map_jmp_correct_bounds`, `memory_map_jmp_wrong_max`,
//!   `map_adjusted_jmp_correct_bounds`, `map_adjusted_jmp_wrong_max`,
//!   `ptr_to_mem_or_null_1` to `ptr_to_mem_or_null_13`,
//!   `variable_memory_8_bytes_leak`, `bytes_no_leak_init_memory`.
//! - `progs/verifier_helper_value_access.c`: all forty-five programs,
//!   `access_to_map_full_range` to `access_to_map_negative_range`,
//!   `via_const_imm_full_range` to `const_reg_negative_range_adjustment_2`,
//!   `map_via_variable_full_range` to `via_variable_wrong_max_check_1`,
//!   `bounds_check_using_good_access_1` to `check_using_s_bad_access_2`, and
//!   `lookup_helper_access_to_map` to `via_variable_wrong_max_check_2`.
//! - `progs/verifier_bpf_get_stack.c`: `stack_return_r0_within_range`,
//!   `return_r0_range_is_refined`.
//! - `progs/verifier_ringbuf.c`: `ringbuf_invalid_reservation_offset_1`,
//!   `ringbuf_invalid_reservation_offset_2`, `passing_rb_mem_to_helpers`.
//! - `progs/verifier_cgroup_storage.c`: `valid_cgroup_storage_access`,
//!   `invalid_cgroup_storage_access_1` to `invalid_cgroup_storage_access_6`,
//!   `per_cpu_cgroup_storage_access`, `cpu_cgroup_storage_access_1` to
//!   `cpu_cgroup_storage_access_6`, `non_zero_flags_on_a_pruned_path`.
//! - `progs/verifier_mem_size_reg.c`: `dynptr_slice_null_buf_size_precise`.
//! - `progs/verifier_int_ptr.c`: `arg_ptr_to_long_uninitialized`,
//!   `ptr_to_long_half_uninitialized`, `arg_ptr_to_long_misaligned`,
//!   `to_long_size_sizeof_long`, `arg_ptr_to_long_initialized`.
//! - `progs/verifier_jit_inline.c`: `inline_bpf_get_current_task`,
//!   `inline_bpf_get_smp_processor_id`.
//! - `verifier/event_output.c`: the ten programs "perfevent for sockops" to
//!   "perfevent for cgroup sockopt".
//! - `prog_tests/flow_dissector_load_bytes.c`: `flow_dissector_load_bytes`.
//!
//! `struct test_val` holds 48 bytes (`index` and `foo[11]`, `foo` at 4) and
//! `struct other_val` 16 (`foo` 0, `bar` 8); `map_hash_48b` and
//! `map_array_48b` hold one `struct test_val` per key, `map_hash_16b` one
//! `struct other_val` and `map_hash_8b` one 8-byte value per 8-byte key;
//! `map_ringbuf` is a 4096-byte ring buffer; `cgroup_storage` and
//! `percpu_cgroup_storage` hold 64-byte values (`TEST_DATA_LEN`). The
//! context of a `tracepoint` program is the 2048 bytes of
//! `PERF_MAX_TRACE_SIZE`; the `iter/task` context answers `meta->seq` and
//! `task`, null or a task, as raw pointer arguments.

use core::{mem::MaybeUninit, ptr};

use super::*;

/// `progs/verifier_helper_access_var_len.c:34` to `:314`, a variable size on
/// the frame ("helper access to variable memory: stack, bitwise AND + JMP,
/// correct bounds" to "stack, JMP (signed), no min check"): the size round
/// trips through the frame slot `r1 - 128` (`r10 - 192`) and goes to
/// `bpf_probe_read_kernel(r10 - 64, size, 0)` in a `tracepoint` program or
/// to `bpf_ringbuf_output(map_ringbuf, r10 - 64, size, 0)` in a `socket`
/// program, whose frame stays unwritten at `r10 - 64` (the zero slot at `r10
/// - 128` sets the frame size): 16 `& 64` past `0 < size`; `prandom & 64`;
/// the context word at 8 `& 65`; 16 past `size <= 64` and `0 < size`, and
/// past their signed forms; the context word past `size <= 64` and `0 <
/// size`, plus 1; the context word past `size <= 65` and `0 < size`; the
/// context word past `0 < size` alone; `prandom` past `size <= 64`; and the
/// context word past the signed `size <= 64` alone, whose exit on the other
/// side returns `r0` unwritten. `__success`, `__success __failure_unpriv
/// __msg_unpriv("invalid read from stack R2 off -64+0 size 64")
/// __retval(0)`, `__failure __msg("invalid write to stack R1 off=-64
/// size=65")`, `__success` (twice), `__failure __msg("invalid write to
/// stack R1 off=-64 size=65")` (twice), `__failure __msg("R2 min value is
/// negative, either use unsigned or 'var &= const'")`, `__success
/// __failure_unpriv __msg_unpriv("invalid read from stack R2 off -64+0 size
/// 64") __retval(0)` and `__failure __msg("R2 min value is negative")`: the
/// kernel loads three programs and ends the load of seven, two of them for
/// the unprivileged loader alone.
const _: () = {
    #[inline(never)]
    fn bitwise_and_jmp_correct_bounds() -> u64 {
        let mut frame = MaybeUninit::<[u8; 192]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(192);
        let r1 = r10.wrapping_offset(-64);
        let r0: u64 = 0;
        store64(r10, -64, r0);
        store64(r10, -56, r0);
        store64(r10, -48, r0);
        store64(r10, -40, r0);
        store64(r10, -32, r0);
        store64(r10, -24, r0);
        store64(r10, -16, r0);
        store64(r10, -8, r0);
        let r2: u64 = 16;
        store64(r1, -128, r2);
        let mut r2 = load64(r1, -128);
        r2 &= 64;
        let r4: u64 = 0;
        if r4 < r2 {
            let r3: u64 = 0;
            bpf_probe_read_kernel(
                r1,
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn stack_bitwise_and_zero_included(map_ringbuf: *const u8, r0: u32) -> u64 {
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r6: u64 = 0;
        store64(r10, -128, r6);
        let mut r3 = u64::from(r0);
        r3 &= 64;
        let r1 = map_ringbuf;
        let r2 = r10.wrapping_offset(-64);
        let r4: u64 = 0;
        bpf_ringbuf_output(r1, r2, r3, r4).cast_unsigned()
    }

    #[inline(never)]
    fn bitwise_and_jmp_wrong_max(context: &[u8; 2048]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 192]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(192);
        let r2 = load64(context.as_ptr(), 8);
        let r1 = r10.wrapping_offset(-64);
        store64(r1, -128, r2);
        let mut r2 = load64(r1, -128);
        r2 &= 65;
        let r4: u64 = 0;
        if r4 < r2 {
            let r3: u64 = 0;
            bpf_probe_read_kernel(
                r1,
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn memory_stack_jmp_correct_bounds() -> u64 {
        let mut frame = MaybeUninit::<[u8; 192]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(192);
        let r1 = r10.wrapping_offset(-64);
        let r0: u64 = 0;
        store64(r10, -64, r0);
        store64(r10, -56, r0);
        store64(r10, -48, r0);
        store64(r10, -40, r0);
        store64(r10, -32, r0);
        store64(r10, -24, r0);
        store64(r10, -16, r0);
        store64(r10, -8, r0);
        let r2: u64 = 16;
        store64(r1, -128, r2);
        let r2 = load64(r1, -128);
        if r2 > 64 {
            return 0;
        }
        let r4: u64 = 0;
        if r4 < r2 {
            let r3: u64 = 0;
            bpf_probe_read_kernel(
                r1,
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn stack_jmp_signed_correct_bounds() -> u64 {
        let mut frame = MaybeUninit::<[u8; 192]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(192);
        let r1 = r10.wrapping_offset(-64);
        let r0: u64 = 0;
        store64(r10, -64, r0);
        store64(r10, -56, r0);
        store64(r10, -48, r0);
        store64(r10, -40, r0);
        store64(r10, -32, r0);
        store64(r10, -24, r0);
        store64(r10, -16, r0);
        store64(r10, -8, r0);
        let r2: u64 = 16;
        store64(r1, -128, r2);
        let r2 = load64(r1, -128);
        if r2.cast_signed() > 64 {
            return 0;
        }
        let r4: u64 = 0;
        if r4.cast_signed() < r2.cast_signed() {
            let r3: u64 = 0;
            bpf_probe_read_kernel(
                r1,
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn memory_stack_jmp_bounds_offset(context: &[u8; 2048]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 192]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(192);
        let r2 = load64(context.as_ptr(), 8);
        let r1 = r10.wrapping_offset(-64);
        store64(r1, -128, r2);
        let mut r2 = load64(r1, -128);
        if r2 > 64 {
            return 0;
        }
        let r4: u64 = 0;
        if r4 < r2 {
            r2 = r2.wrapping_add(1);
            let r3: u64 = 0;
            bpf_probe_read_kernel(
                r1,
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn memory_stack_jmp_wrong_max(context: &[u8; 2048]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 192]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(192);
        let r2 = load64(context.as_ptr(), 8);
        let r1 = r10.wrapping_offset(-64);
        store64(r1, -128, r2);
        let r2 = load64(r1, -128);
        if r2 > 65 {
            return 0;
        }
        let r4: u64 = 0;
        if r4 < r2 {
            let r3: u64 = 0;
            bpf_probe_read_kernel(
                r1,
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn stack_jmp_no_max_check(context: &[u8; 2048]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 192]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(192);
        let r2 = load64(context.as_ptr(), 8);
        let r1 = r10.wrapping_offset(-64);
        store64(r1, -128, r2);
        let r2 = load64(r1, -128);
        let r4: u64 = 0;
        if r4 < r2 {
            let r3: u64 = 0;
            bpf_probe_read_kernel(
                r1,
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn stack_jmp_no_min_check(map_ringbuf: *const u8, r0: u32) -> u64 {
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r6: u64 = 0;
        store64(r10, -128, r6);
        let r3 = u64::from(r0);
        if r3 <= 64 {
            let r1 = map_ringbuf;
            let r2 = r10.wrapping_offset(-64);
            let r4: u64 = 0;
            bpf_ringbuf_output(r1, r2, r3, r4);
        }
        0
    }

    #[inline(never)]
    fn jmp_signed_no_min_check(context: &[u8; 2048]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 192]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(192);
        let r2 = load64(context.as_ptr(), 8);
        let r1 = r10.wrapping_offset(-64);
        store64(r1, -128, r2);
        let r2 = load64(r1, -128);
        if r2.cast_signed() > 64 {
            return ended();
        }
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        );
        0
    }

    holds!(
        bitwise_and_jmp_correct_bounds,
        memory_stack_jmp_correct_bounds,
        stack_jmp_signed_correct_bounds,
        => [LinuxSafe, XDP]
    );
    breaks!(
        stack_bitwise_and_zero_included,
        bitwise_and_jmp_wrong_max,
        memory_stack_jmp_bounds_offset,
        memory_stack_jmp_wrong_max,
        stack_jmp_no_max_check,
        stack_jmp_no_min_check,
        jmp_signed_no_min_check,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_helper_access_var_len.c:316` to `:446`, a variable size
/// on a map value ("helper access to variable memory: map, JMP, correct
/// bounds", "map, JMP, wrong max", "map adjusted, JMP, correct bounds", "map
/// adjusted, JMP, wrong max"): past the null check of the lookup of key 0
/// in `map_hash_48b`, the size round trips through `r10 - 128` and goes to
/// `bpf_probe_read_kernel(value, size, 0)` past the signed checks `size <=
/// sizeof(struct test_val)` (48) and `0 < size`, the size 48 and then the
/// context word at 8 against the bound `sizeof(struct test_val) + 1`; and
/// to `bpf_probe_read_kernel(value + 20, size, 0)` with the size 48 against
/// the bound `sizeof(struct test_val) - 20` and the context word against
/// `sizeof(struct test_val) - 19`. `__success`, `__failure __msg("invalid
/// access to map value, value_size=48 off=0 size=49")`, `__success` and
/// `__failure __msg("R1 min value is outside of the allowed memory
/// range")`: the kernel loads the first and the third program and ends the
/// load of the second and the fourth.
const _: () = {
    #[inline(never)]
    fn memory_map_jmp_correct_bounds(value: Option<&mut [u8; 48]>) -> u64 {
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r2: u64 = 48;
        store64(r10, -128, r2);
        let r2 = load64(r10, -128);
        if r2.cast_signed() <= 48 && 0 < r2.cast_signed() {
            let r3: u64 = 0;
            bpf_probe_read_kernel(
                r1,
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn memory_map_jmp_wrong_max(
        context: &[u8; 2048],
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r6 = load64(context.as_ptr(), 8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r2 = r6;
        store64(r10, -128, r2);
        let r2 = load64(r10, -128);
        if r2.cast_signed() <= 48 + 1 && 0 < r2.cast_signed() {
            let r3: u64 = 0;
            bpf_probe_read_kernel(
                r1,
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn map_adjusted_jmp_correct_bounds(value: Option<&mut [u8; 48]>) -> u64 {
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr().wrapping_add(20);
        let r2: u64 = 48;
        store64(r10, -128, r2);
        let r2 = load64(r10, -128);
        if r2.cast_signed() <= 48 - 20 && 0 < r2.cast_signed() {
            let r3: u64 = 0;
            bpf_probe_read_kernel(
                r1,
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn map_adjusted_jmp_wrong_max(
        context: &[u8; 2048],
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r6 = load64(context.as_ptr(), 8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr().wrapping_add(20);
        let r2 = r6;
        store64(r10, -128, r2);
        let r2 = load64(r10, -128);
        if r2.cast_signed() <= 48 - 19 && 0 < r2.cast_signed() {
            let r3: u64 = 0;
            bpf_probe_read_kernel(
                r1,
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    holds!(
        memory_map_jmp_correct_bounds,
        map_adjusted_jmp_correct_bounds,
        => [LinuxSafe, XDP]
    );
    breaks!(
        memory_map_jmp_wrong_max,
        map_adjusted_jmp_wrong_max,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_helper_access_var_len.c:449` to `:621`, the null pointer
/// and the zero size of `bpf_csum_diff`, whose `from` takes null
/// (`ARG_PTR_TO_MEM_OR_NULL`), in a `tc` program ("helper access to variable
/// memory: size = 0 allowed on NULL (ARG_PTR_TO_MEM_OR_NULL)" to "size
/// possible = 0 allowed on != NULL packet pointer (ARG_PTR_TO_MEM_OR_NULL)"):
/// `from = 0` with size 0; `from = 0` with the context word `len` round
/// tripped through `r10 - 128` and `& 64`; the frame slot `r10 - 8` (stored
/// 0) with size `0 & 8`; the 8-byte value of `map_hash_8b` with size 0; the
/// frame slot with the value word at most 8 (stored there); the value with
/// its own word at most 8; and the packet past the check of 8 bytes with
/// its first word at most 8. Each returns the answer of `bpf_csum_diff`,
/// and a failed check returns `r0` (the null value of the lookup, or the
/// moved packet pointer). `__success __retval(0)`, `__failure __msg("R1
/// type=scalar expected=fp")` and `__success __retval(0)` for the other
/// five, the last with `__flag(BPF_F_ANY_ALIGNMENT)`: the kernel loads six
/// programs and ends the load of the second.
const _: () = {
    #[inline(never)]
    fn ptr_to_mem_or_null_1() -> u64 {
        let r1: u64 = 0;
        let r2: u64 = 0;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            ptr::with_exposed_provenance(offset(r1)),
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
            low32(r4),
            low32(r5),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_2(context: &[u8; 192]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r2 = load32(context.as_ptr(), 0);
        let r1: u64 = 0;
        store64(r10, -128, r2);
        let mut r2 = load64(r10, -128);
        r2 &= 64;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            ptr::with_exposed_provenance(offset(r1)),
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
            low32(r4),
            low32(r5),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_3() -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r1 = r10.wrapping_offset(-8);
        let mut r2: u64 = 0;
        store64(r1, 0, r2);
        r2 &= 8;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
            low32(r4),
            low32(r5),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_4(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_ptr();
        let r2: u64 = 0;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
            low32(r4),
            low32(r5),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_5(value: Option<&[u8; 8]>) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r2 = load64(r0.as_ptr(), 0);
        if r2 > 8 {
            return address(r0.as_ptr());
        }
        let r1 = r10.wrapping_offset(-8);
        store64(r1, 0, r2);
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
            low32(r4),
            low32(r5),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_6(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_ptr();
        let r2 = load64(r0.as_ptr(), 0);
        if r2 > 8 {
            return address(r0.as_ptr());
        }
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
            low32(r4),
            low32(r5),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_7(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r6 = packet.start;
        let r3 = packet.end;
        let r0 = r6.wrapping_add(8);
        if r0 > r3 {
            return address(r0);
        }
        let r1 = r6;
        let r2 = load64(r6, 0);
        if r2 > 8 {
            return address(r0);
        }
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
            low32(r4),
            low32(r5),
        )
        .cast_unsigned()
    }

    holds!(
        ptr_to_mem_or_null_1,
        ptr_to_mem_or_null_3,
        ptr_to_mem_or_null_4,
        ptr_to_mem_or_null_5,
        ptr_to_mem_or_null_6,
        ptr_to_mem_or_null_7,
        => [LinuxSafe, XDP]
    );
    breaks!(ptr_to_mem_or_null_2 => [LinuxSafe, XDP]);
};

/// `progs/verifier_helper_access_var_len.c:622` to `:821`, the null pointer
/// and the zero size of `bpf_probe_read_kernel`, whose `dst` takes a non-null
/// pointer alone (`!ARG_PTR_TO_MEM_OR_NULL`), in a `tracepoint` program
/// ("helper access to variable memory: size = 0 not allowed on NULL
/// (!ARG_PTR_TO_MEM_OR_NULL)" to "size possible = 0 allowed on != NULL map
/// pointer (!ARG_PTR_TO_MEM_OR_NULL)"): `dst = 0` with size 0 and 1; `r10 - 8`
/// with size 0; the 8-byte value of `map_hash_8b` with size 0; `r10 - 8` and
/// the value with the value word at most 8; then "8 bytes leak", a `socket`
/// program that writes the frame bytes `r10 - 64` to `r10 - 8` apart from
/// `r10 - 32` and hands `bpf_ringbuf_output` 1 to 64 of them (`prandom & 63
/// + 1`), and "8 bytes no leak (init memory)", a `tracepoint` program that
/// writes the 64 bytes and reads 32 of them back through
/// `bpf_probe_read_kernel` before the load of `r10 - 16`. Each returns the
/// answer of its last helper, and a failed check returns `r0` (the null
/// value of the lookup or the value pointer). `__failure __msg("R1
/// type=scalar expected=fp")` (twice), `__success` (four times), `__success
/// __failure_unpriv __msg_unpriv("invalid read from stack R2 off -64+32
/// size 64") __retval(0)` and `__success`: the kernel loads five programs
/// and ends the load of three, one of them for the unprivileged loader
/// alone.
const _: () = {
    #[inline(never)]
    fn ptr_to_mem_or_null_8() -> u64 {
        let r1: u64 = 0;
        let r2: u64 = 0;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            ptr::with_exposed_provenance_mut(offset(r1)),
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_9() -> u64 {
        let r1: u64 = 0;
        let r2: u64 = 1;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            ptr::with_exposed_provenance_mut(offset(r1)),
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_10() -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r1 = r10.wrapping_offset(-8);
        let r2: u64 = 0;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_11(value: Option<&mut [u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r2: u64 = 0;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_12(value: Option<&[u8; 8]>) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r2 = load64(r0.as_ptr(), 0);
        if r2 > 8 {
            return address(r0.as_ptr());
        }
        let r1 = r10.wrapping_offset(-8);
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_13(value: Option<&mut [u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r2 = load64(r1, 0);
        if r2 > 8 {
            return address(r1);
        }
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn variable_memory_8_bytes_leak(map_ringbuf: *const u8, r0: u32) -> u64 {
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r6: u64 = 0;
        store64(r10, -128, r6);
        let mut r3 = u64::from(r0);
        let r1 = map_ringbuf;
        let r2 = r10.wrapping_offset(-64);
        let r0: u64 = 0;
        store64(r10, -64, r0);
        store64(r10, -56, r0);
        store64(r10, -48, r0);
        store64(r10, -40, r0);
        store64(r10, -24, r0);
        store64(r10, -16, r0);
        store64(r10, -8, r0);
        r3 &= 63;
        r3 = r3.wrapping_add(1);
        let r4: u64 = 0;
        bpf_ringbuf_output(r1, r2, r3, r4);
        0
    }

    #[inline(never)]
    fn bytes_no_leak_init_memory() -> u64 {
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        let mut r1 = r10;
        let _r0: u64 = 0;
        let r0: u64 = 0;
        store64(r10, -64, r0);
        store64(r10, -56, r0);
        store64(r10, -48, r0);
        store64(r10, -40, r0);
        store64(r10, -32, r0);
        store64(r10, -24, r0);
        store64(r10, -16, r0);
        store64(r10, -8, r0);
        r1 = r1.wrapping_offset(-64);
        let mut r2: u64 = 0;
        r2 &= 32;
        r2 = r2.wrapping_add(32);
        let r3: u64 = 0;
        let r0 = bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        );
        let _r1 = load64(r10, -16);
        r0.cast_unsigned()
    }

    holds!(
        ptr_to_mem_or_null_10,
        ptr_to_mem_or_null_11,
        ptr_to_mem_or_null_12,
        ptr_to_mem_or_null_13,
        bytes_no_leak_init_memory,
        => [LinuxSafe, XDP]
    );
    breaks!(
        ptr_to_mem_or_null_8,
        ptr_to_mem_or_null_9,
        variable_memory_8_bytes_leak,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_helper_value_access.c:41` to `:203`, the 48-byte value of
/// `map_hash_48b` handed to a helper of a `tracepoint` program past the null
/// check of the lookup of key 0 ("helper access to map: full range" to
/// "negative range"): `bpf_probe_read_kernel(value, size, 0)` with `size`
/// `sizeof(struct test_val)` (48) and 8, `bpf_trace_printk(value, 0)`,
/// `bpf_trace_printk(value, word & 4)` (`word` the first 8 bytes of the
/// value), and `bpf_probe_read_kernel(value, size, 0)` with `size`
/// `sizeof(struct test_val) + 8` (56) and -8. Each returns the answer of the
/// helper, 0 for a null value. `__success` (twice), `__failure __msg("R2
/// invalid zero-sized read: u64=[0,0]")`, `__failure __msg("R2 invalid
/// zero-sized read: u64=[0,4]")`, `__failure __msg("invalid access to map
/// value, value_size=48 off=0 size=56")` and `__failure __msg("R2 min value
/// is negative")`: the kernel loads the first two programs and ends the
/// load of the other four.
const _: () = {
    #[inline(never)]
    fn access_to_map_full_range(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r2: u64 = 48;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn access_to_map_partial_range(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r2: u64 = 8;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn access_to_map_empty_range(value: Option<&[u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_ptr();
        let r2: u64 = 0;
        bpf_trace_printk(r1, low32(r2)).cast_unsigned()
    }

    #[inline(never)]
    fn access_to_map_possibly_empty_range(value: Option<&[u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_ptr();
        let mut r7 = load64(r0.as_ptr(), 0);
        r7 &= 4;
        let mut r2: u64 = 0;
        r2 = r2.wrapping_add(r7);
        bpf_trace_printk(r1, low32(r2)).cast_unsigned()
    }

    #[inline(never)]
    fn map_out_of_bound_range(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r2: u64 = 48 + 8;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn access_to_map_negative_range(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r2: u64 = (-8_i64).cast_unsigned();
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    holds!(
        access_to_map_full_range,
        access_to_map_partial_range,
        => [LinuxSafe, XDP]
    );
    breaks!(
        access_to_map_empty_range,
        access_to_map_possibly_empty_range,
        map_out_of_bound_range,
        access_to_map_negative_range,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_helper_value_access.c:204` to `:533`, the value moved by
/// `offsetof(struct test_val, foo)` (4) through an immediate ("helper access
/// to adjusted map (via const imm): full range" to "negative range (<
/// adjustment)") and through a register holding it ("... (via const reg):
/// full range" to "negative range (< adjustment)", whose empty range moves
/// the value by `r3 = 0`): `bpf_probe_read_kernel(value + 4, size, 0)` with
/// `size` `sizeof(struct test_val) - offsetof(struct test_val, foo)` (44)
/// and 8, `bpf_trace_printk(value + 4, 0)`, and `bpf_probe_read_kernel`
/// with `size` 44 + 8 (52), -8 and -1. `__success` (twice), `__failure
/// __msg("R2 invalid zero-sized read")`, `__failure __msg("invalid access
/// to map value, value_size=48 off=4 size=52")` and `__failure __msg("R2
/// min value is negative")` (twice), for each of the two forms: the kernel
/// loads four programs and ends the load of eight.
const _: () = {
    #[inline(never)]
    fn via_const_imm_full_range(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr().wrapping_add(4);
        let r2: u64 = 48 - 4;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn via_const_imm_partial_range(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr().wrapping_add(4);
        let r2: u64 = 8;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn via_const_imm_empty_range(value: Option<&[u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_ptr().wrapping_add(4);
        let r2: u64 = 0;
        bpf_trace_printk(r1, low32(r2)).cast_unsigned()
    }

    #[inline(never)]
    fn imm_out_of_bound_range(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr().wrapping_add(4);
        let r2: u64 = 48 - 4 + 8;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn const_imm_negative_range_adjustment_1(
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr().wrapping_add(4);
        let r2: u64 = (-8_i64).cast_unsigned();
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn const_imm_negative_range_adjustment_2(
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr().wrapping_add(4);
        let r2: u64 = (-1_i64).cast_unsigned();
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn via_const_reg_full_range(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3: u64 = 4;
        let r1 = r0.as_mut_ptr().wrapping_add(offset(r3));
        let r2: u64 = 48 - 4;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn via_const_reg_partial_range(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3: u64 = 4;
        let r1 = r0.as_mut_ptr().wrapping_add(offset(r3));
        let r2: u64 = 8;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn via_const_reg_empty_range(value: Option<&[u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3: u64 = 0;
        let r1 = r0.as_ptr().wrapping_add(offset(r3));
        let r2: u64 = 0;
        bpf_trace_printk(r1, low32(r2)).cast_unsigned()
    }

    #[inline(never)]
    fn reg_out_of_bound_range(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3: u64 = 4;
        let r1 = r0.as_mut_ptr().wrapping_add(offset(r3));
        let r2: u64 = 48 - 4 + 8;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn const_reg_negative_range_adjustment_1(
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3: u64 = 4;
        let r1 = r0.as_mut_ptr().wrapping_add(offset(r3));
        let r2: u64 = (-8_i64).cast_unsigned();
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn const_reg_negative_range_adjustment_2(
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3: u64 = 4;
        let r1 = r0.as_mut_ptr().wrapping_add(offset(r3));
        let r2: u64 = (-1_i64).cast_unsigned();
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    holds!(
        via_const_imm_full_range,
        via_const_imm_partial_range,
        via_const_reg_full_range,
        via_const_reg_partial_range,
        => [LinuxSafe, XDP]
    );
    breaks!(
        via_const_imm_empty_range,
        imm_out_of_bound_range,
        const_imm_negative_range_adjustment_1,
        const_imm_negative_range_adjustment_2,
        via_const_reg_empty_range,
        reg_out_of_bound_range,
        const_reg_negative_range_adjustment_1,
        const_reg_negative_range_adjustment_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_helper_value_access.c:535` to `:676`, the value moved by
/// its own first 4 bytes `word` ("helper access to adjusted map (via
/// variable): full range" to "wrong max check"): past `word <=
/// offsetof(struct test_val, foo)` (4), `bpf_probe_read_kernel(value + word,
/// size, 0)` with `size` 44 and 8 and `bpf_trace_printk(value + word, 0)`;
/// with `word` unchecked, a 1-byte `bpf_probe_read_kernel`; and past the check,
/// the size 44 + 1 (45). A failed check returns the value pointer.
/// `__success` (twice), `__failure __msg("R2 invalid zero-sized read")`,
/// `__failure __msg("R1 unbounded memory access")` and `__failure
/// __msg("invalid access to map value, value_size=48 off=4 size=45")`: the
/// kernel loads the first two programs and ends the load of the other
/// three.
const _: () = {
    #[inline(never)]
    fn map_via_variable_full_range(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr();
        let r3 = load32(r0, 0);
        if r3 > 4 {
            return address(r0);
        }
        let r1 = r0.wrapping_add(offset(r3));
        let r2: u64 = 48 - 4;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn map_via_variable_partial_range(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr();
        let r3 = load32(r0, 0);
        if r3 > 4 {
            return address(r0);
        }
        let r1 = r0.wrapping_add(offset(r3));
        let r2: u64 = 8;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn map_via_variable_empty_range(value: Option<&[u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_ptr();
        let r3 = load32(r0, 0);
        if r3 > 4 {
            return address(r0);
        }
        let r1 = r0.wrapping_add(offset(r3));
        let r2: u64 = 0;
        bpf_trace_printk(r1, low32(r2)).cast_unsigned()
    }

    #[inline(never)]
    fn via_variable_no_max_check_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr();
        let r3 = load32(r0, 0);
        let r1 = r0.wrapping_add(offset(r3));
        let r2: u64 = 1;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn via_variable_wrong_max_check_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr();
        let r3 = load32(r0, 0);
        if r3 > 4 {
            return address(r0);
        }
        let r1 = r0.wrapping_add(offset(r3));
        let r2: u64 = 48 - 4 + 1;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_unsigned()
    }

    holds!(
        map_via_variable_full_range,
        map_via_variable_partial_range,
        => [LinuxSafe, XDP]
    );
    breaks!(
        map_via_variable_empty_range,
        via_variable_no_max_check_1,
        via_variable_wrong_max_check_1,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_helper_value_access.c:679` to `:973`, a 1-byte store of
/// 0 at `value + word`, `word` the first 4 bytes of the value (the first 8
/// for the two `bad access` programs of the signed checks), on the side of
/// a bounds check ("helper access to map: bounds check using <, good
/// access" to "bounds check using s<=, bad access"): on the side `word <
/// 32` and on the side `word >= 32`; on the side `word <= 32` and on the
/// side `word > 32`; on the side `word s< 32` past `word s>= 0`, past `word
/// s>= -3` (twice), on the side `word s<= 32` past `word s> 0`, past `word
/// s> -3` (twice). Each returns 0. `__success`, `__failure __msg("R1
/// unbounded memory access")`, `__success`, `__failure __msg("R1 unbounded
/// memory access")`, `__success` (twice), `__failure __msg("R1 min value is
/// negative")`, `__success` (twice) and `__failure __msg("R1 min value is
/// negative")`: the kernel loads six programs and ends the load of four.
const _: () = {
    #[inline(never)]
    fn bounds_check_using_good_access_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0);
        if r3 < 32 {
            store8(r1.wrapping_add(offset(r3)), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn bounds_check_using_bad_access_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0);
        if r3 >= 32 {
            store8(r1.wrapping_add(offset(r3)), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn bounds_check_using_good_access_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0);
        if r3 <= 32 {
            store8(r1.wrapping_add(offset(r3)), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn bounds_check_using_bad_access_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0);
        if r3 > 32 {
            store8(r1.wrapping_add(offset(r3)), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn check_using_s_good_access_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0).cast_signed();
        if r3 < 32 && r3 >= 0 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn using_s_good_access_2_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0).cast_signed();
        if r3 < 32 && r3 >= -3 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn check_using_s_bad_access_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load64(r1, 0).cast_signed();
        if r3 < 32 && r3 >= -3 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn check_using_s_good_access_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0).cast_signed();
        if r3 <= 32 && r3 > 0 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn using_s_good_access_2_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0).cast_signed();
        if r3 <= 32 && r3 > -3 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn check_using_s_bad_access_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load64(r1, 0).cast_signed();
        if r3 <= 32 && r3 > -3 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    holds!(
        bounds_check_using_good_access_1,
        bounds_check_using_good_access_2,
        check_using_s_good_access_1,
        using_s_good_access_2_1,
        check_using_s_good_access_2,
        using_s_good_access_2_2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        bounds_check_using_bad_access_1,
        bounds_check_using_bad_access_2,
        check_using_s_bad_access_1,
        check_using_s_bad_access_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_helper_value_access.c:975` to `:1283`, the 16-byte value
/// of `map_hash_16b` (`struct other_val`, `foo` 0 and `bar` 8) handed to a
/// map helper of a `tracepoint` program past the null check of the lookup
/// of key 0 ("map lookup helper access to map" to "map helper access to
/// adjusted map (via variable): wrong max check"): the value as the key of
/// a lookup in `map_hash_16b`; the value as the key and the value of
/// `bpf_map_update_elem(map_hash_16b, value, value, 0)`; the 8-byte value of
/// `map_hash_8b` as both; the value moved by `offsetof(struct other_val,
/// bar)` (8), by `sizeof(struct other_val) - 4` (12) and by -4, through an
/// immediate and through a register, as the key of a lookup; and the value
/// moved by its own first 4 bytes `word`, past `word <= offsetof(struct
/// other_val, bar)`, with `word` unchecked, and past `word <=
/// offsetof(struct other_val, bar) + 1`. Each returns the answer of the
/// helper, the value pointer where a check fails, 0 for a null value.
/// `__success` (twice), `__failure __msg("invalid access to map value,
/// value_size=8 off=0 size=16")`, `__success`, `__failure __msg("invalid
/// access to map value, value_size=16 off=12 size=8")`, `__failure
/// __msg("R2 min value is negative")`, `__success` and the same two
/// failures for the register form, `__success`, `__failure __msg("R2
/// unbounded memory access, make sure to bounds check any such access")`
/// and `__failure __msg("invalid access to map value, value_size=16 off=9
/// size=8")`: the kernel loads five programs and ends the load of seven.
const _: () = {
    #[inline(never)]
    fn lookup_helper_access_to_map(
        map_hash_16b: *const u8,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r2 = r0.as_ptr();
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1, r2))
    }

    #[inline(never)]
    fn update_helper_access_to_map(
        map_hash_16b: *const u8,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r4: u64 = 0;
        let r3 = r0.as_ptr();
        let r2 = r0.as_ptr();
        let r1 = map_hash_16b;
        bpf_map_update_elem(r1, r2, r3, r4).cast_unsigned()
    }

    #[inline(never)]
    fn access_to_map_wrong_size(
        map_hash_16b: *const u8,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r4: u64 = 0;
        let r3 = r0.as_ptr();
        let r2 = r0.as_ptr();
        let r1 = map_hash_16b;
        bpf_map_update_elem(r1, r2, r3, r4).cast_unsigned()
    }

    #[inline(never)]
    fn adjusted_map_via_const_imm(
        map_hash_16b: *const u8,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r2 = r0.as_ptr().wrapping_add(8);
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1, r2))
    }

    #[inline(never)]
    fn imm_out_of_bound_1(
        map_hash_16b: *const u8,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r2 = r0.as_ptr().wrapping_add(16 - 4);
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1, r2))
    }

    #[inline(never)]
    fn imm_out_of_bound_2(
        map_hash_16b: *const u8,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r2 = r0.as_ptr().wrapping_offset(-4);
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1, r2))
    }

    #[inline(never)]
    fn adjusted_map_via_const_reg(
        map_hash_16b: *const u8,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3: u64 = 8;
        let r2 = r0.as_ptr().wrapping_add(offset(r3));
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1, r2))
    }

    #[inline(never)]
    fn reg_out_of_bound_1(
        map_hash_16b: *const u8,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3: u64 = 16 - 4;
        let r2 = r0.as_ptr().wrapping_add(offset(r3));
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1, r2))
    }

    #[inline(never)]
    fn reg_out_of_bound_2(
        map_hash_16b: *const u8,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3: i64 = -4;
        let r2 = r0.as_ptr().wrapping_offset(r3 as isize);
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1, r2))
    }

    #[inline(never)]
    fn to_adjusted_map_via_variable(
        map_hash_16b: *const u8,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3 = load32(r0.as_ptr(), 0);
        if r3 > 8 {
            return address(r0.as_ptr());
        }
        let r2 = r0.as_ptr().wrapping_add(offset(r3));
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1, r2))
    }

    #[inline(never)]
    fn via_variable_no_max_check_2(
        map_hash_16b: *const u8,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3 = load32(r0.as_ptr(), 0);
        let r2 = r0.as_ptr().wrapping_add(offset(r3));
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1, r2))
    }

    #[inline(never)]
    fn via_variable_wrong_max_check_2(
        map_hash_16b: *const u8,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3 = load32(r0.as_ptr(), 0);
        if r3 > 8 + 1 {
            return address(r0.as_ptr());
        }
        let r2 = r0.as_ptr().wrapping_add(offset(r3));
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1, r2))
    }

    holds!(
        lookup_helper_access_to_map,
        update_helper_access_to_map,
        adjusted_map_via_const_imm,
        adjusted_map_via_const_reg,
        to_adjusted_map_via_variable,
        => [LinuxSafe, XDP]
    );
    breaks!(
        access_to_map_wrong_size,
        imm_out_of_bound_1,
        imm_out_of_bound_2,
        reg_out_of_bound_1,
        reg_out_of_bound_2,
        via_variable_no_max_check_2,
        via_variable_wrong_max_check_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bpf_get_stack.c:29` and `:80`, "bpf_get_stack return R0
/// within range" and "bpf_get_task_stack return R0 range is refined": a
/// `tracepoint` program hands `bpf_get_stack(ctx, value, 24, 256)` the
/// 48-byte value of `map_hash_48b` (24 is `sizeof(struct test_val) / 2`),
/// sign-extends the low 32 bits of the answer into `r8` and, where `r8`
/// is 0 and above, hands `bpf_get_stack` the value moved by `r8` with the
/// remaining `24 - r8` bytes, past the check that the end `value + r8 + (24
/// - r8)` stays below `value + 24`; and an `iter/task` program hands
/// `bpf_get_task_stack(task, value, 48, 0)` the 48-byte value of
/// `map_array_48b` past the null checks of the value and of `ctx->task`,
/// and, where the answer is above 0, writes that many bytes of the value
/// to `ctx->meta->seq` (`bpf_seq_write`). Each returns the answer of its
/// last helper, 0 where a check fails. `__success` (twice): the kernel
/// loads both programs.
const _: () = {
    #[inline(never)]
    fn stack_return_r0_within_range(
        context: *const u8,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let r6 = context;
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r7 = r0.as_mut_ptr();
        let mut r9: u64 = 48 / 2;
        let r1 = r6;
        let r2 = r7;
        let r3: u64 = 48 / 2;
        let r4: u64 = 256;
        let r0 = bpf_get_stack(r1, r2, low32(r3), r4).cast_unsigned();
        let r1: u64 = 0;
        let mut r8 = r0;
        r8 <<= 32;
        r8 = (r8.cast_signed() >> 32).cast_unsigned();
        if r1.cast_signed() > r8.cast_signed() {
            return r0;
        }
        r9 = r9.wrapping_sub(r8);
        let r2 = r7.wrapping_add(offset(r8));
        let mut r1 = r9;
        r1 <<= 32;
        r1 = (r1.cast_signed() >> 32).cast_unsigned();
        let r3 = r2.wrapping_add(offset(r1));
        let r5: u64 = 48 / 2;
        let r1 = r7.wrapping_add(offset(r5));
        if r3 >= r1 {
            return r0;
        }
        let r1 = r6;
        let r3 = r9;
        let r4: u64 = 0;
        bpf_get_stack(r1, r2, low32(r3), r4).cast_unsigned()
    }

    #[inline(never)]
    fn return_r0_range_is_refined(
        seq: *const u8,
        task: *const u8,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let r6 = seq;
        let r7 = task;
        let _r2: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        if r7.is_null() {
            return 0;
        }
        let r1 = r7;
        let r2 = r0.as_mut_ptr();
        let r9 = r2;
        let r3: u64 = 48;
        let r4: u64 = 0;
        let r0 = bpf_get_task_stack(r1, r2, low32(r3), r4);
        if r0 <= 0 {
            return 0;
        }
        let r1 = r6;
        let r2 = r9;
        let r3 = r0.cast_unsigned();
        bpf_seq_write(r1, r2, low32(r3));
        0
    }

    holds!(
        stack_return_r0_within_range,
        return_r0_range_is_refined,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ringbuf.c:13` to `:125`, "ringbuf: invalid reservation
/// offset 1", "... 2" and "ringbuf: check passing rb mem to helpers": 8
/// bytes `bpf_ringbuf_reserve` answers from `map_ringbuf`, spilled to `r10 -
/// 8` past the null check and filled into `r7`, take an 8-byte store of 0
/// before `bpf_ringbuf_submit(r7 + 0xcafe, 0)`, and `r7 += 0xcafe` before the
/// store and the submit; and an XDP program hands the reservation to
/// `bpf_fib_lookup(ctx, mem, 8, 0)` before the submit. Each returns 0.
/// `__failure __msg("R1 must have zero offset when passed to release
/// func") __failure_unpriv`, `__failure __msg("R7 min value is outside of
/// the allowed memory range") __failure_unpriv` and `__success
/// __retval(0)`: the kernel ends the load of the first two programs and
/// loads the third.
const _: () = {
    #[inline(never)]
    fn ringbuf_invalid_reservation_offset_1(map_ringbuf: *const u8) -> u64 {
        let _r1: u64 = 0;
        let r0 = bpf_ringbuf_reserve(map_ringbuf, 8, 0);
        let r6 = r0;
        if r0.is_null() {
            return 0;
        }
        let slot = r6;
        let r7 = slot;
        let r1: u64 = 0;
        store64(r7, 0, r1);
        let mut r1 = r7;
        r1 = r1.wrapping_add(0xcafe);
        let r2: u64 = 0;
        bpf_ringbuf_submit(r1, r2);
        0
    }

    #[inline(never)]
    fn ringbuf_invalid_reservation_offset_2(map_ringbuf: *const u8) -> u64 {
        let _r1: u64 = 0;
        let r0 = bpf_ringbuf_reserve(map_ringbuf, 8, 0);
        let r6 = r0;
        if r0.is_null() {
            return 0;
        }
        let slot = r6;
        let mut r7 = slot;
        r7 = r7.wrapping_add(0xcafe);
        let r1: u64 = 0;
        store64(r7, 0, r1);
        let r1 = r7;
        let r2: u64 = 0;
        bpf_ringbuf_submit(r1, r2);
        0
    }

    #[inline(never)]
    fn passing_rb_mem_to_helpers(
        context: *const u8,
        map_ringbuf: *const u8,
    ) -> u64 {
        let r6 = context;
        let _r1: u64 = 0;
        let r0 = bpf_ringbuf_reserve(map_ringbuf, 8, 0);
        let r7 = r0;
        if r0.is_null() {
            return 0;
        }
        let r1 = r6;
        let r2 = r0;
        let r3: u64 = 8;
        let r4: u64 = 0;
        bpf_fib_lookup(r1, r2, low32(r3).cast_signed(), low32(r4));
        let r1 = r7;
        let r2: u64 = 0;
        bpf_ringbuf_submit(r1, r2);
        0
    }

    holds!(passing_rb_mem_to_helpers => [LinuxSafe, XDP]);
    breaks!(
        ringbuf_invalid_reservation_offset_1,
        ringbuf_invalid_reservation_offset_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_mem_size_reg.c:14`, `dynptr_slice_null_buf_size_precise`:
/// a `tc` program initializes a dynptr over its packet
/// (`bpf_dynptr_from_skb`), asks `bpf_dynptr_slice` for 8 bytes at 0 with
/// a null buffer, and returns the first byte of the slice, sign-extended
/// from `char`, 0 for a null slice. `__success __log_level(2)
/// __msg("mark_precise: frame0: regs=r4 stack= before")`: the kernel loads
/// the program and marks the size `r4` precise.
const _: () = {
    #[inline(never)]
    fn dynptr_slice_null_buf_size_precise(skb: *const u8) -> u64 {
        let mut dptr = MaybeUninit::<[u8; 16]>::uninit();
        let dptr = dptr.as_mut_ptr().cast::<u8>();
        bpf_dynptr_from_skb(skb, 0, dptr);
        let p = bpf_dynptr_slice(dptr, 0, ptr::null_mut(), 8);
        if !p.is_null() {
            return i64::from(low8(load8(p, 0)).cast_signed()).cast_unsigned();
        }
        0
    }

    holds!(dynptr_slice_null_buf_size_precise => [LinuxSafe, XDP]);
};

/// `progs/verifier_jit_inline.c:7` and `:24`, `inline_bpf_get_current_task`
/// and `inline_bpf_get_smp_processor_id`: an `fentry` program calls
/// `bpf_get_current_task` and `bpf_get_smp_processor_id` and returns 0.
/// `__success __retval(0)`, with the inlined form the JIT emits per
/// architecture (`__jited("\taddq\t%gs:{{.*}}, %rax")` on x86-64, `mrs x8,
/// SP_EL0` on arm64, `mv a5, tp` on riscv64, `move $a5, $tp` and `ld.wu $a5,
/// $tp, 16` on loongarch): the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn inline_bpf_get_current_task() -> u64 {
        bpf_get_current_task();
        0
    }

    #[inline(never)]
    fn inline_bpf_get_smp_processor_id() -> u64 {
        bpf_get_smp_processor_id();
        0
    }

    holds!(
        inline_bpf_get_current_task,
        inline_bpf_get_smp_processor_id,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_int_ptr.c:8` to `:155`, the `unsigned long *res` of
/// `bpf_strtoul` ("arg pointer to long uninitialized", "... half-
/// uninitialized", "... misaligned", "... size < sizeof(long)", "...
/// initialized"): the buffer `r10 - 8` holds `0x00303036` and 4 of its bytes
/// go to `bpf_strtoul`; `res` is `r10 - 16` unwritten (`socket`), `r10 - 16`
/// with its low 4 bytes written (`socket`), `r10 - 20` with 4 bytes written
/// there and 8 at `r10 - 16` (`cgroup/sysctl`), `r10 - 4` past a buffer at
/// `r10 - 16` with 4 bytes written there (`cgroup/sysctl`), and `r10 - 16`
/// written in full (`cgroup/sysctl`). Each returns 1, the second 0.
/// `__success`, `__success __retval(0)`, `__failure __msg("misaligned stack
/// access off -20+0 size 8")`, `__failure __msg("invalid write to stack R4
/// off=-4 size=8")` and `__success`: the kernel loads three programs and
/// ends the load of two.
const _: () = {
    #[inline(never)]
    fn arg_ptr_to_long_uninitialized() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = r10.wrapping_offset(-8);
        let r0: u64 = 0x00303036;
        store64(r7, 0, r0);
        let r1 = r7;
        let r2: u64 = 4;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        let r4 = r7;
        bpf_strtoul(r1, r2, r3, r4.cast());
        1
    }

    #[inline(never)]
    fn ptr_to_long_half_uninitialized() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = r10.wrapping_offset(-8);
        let r0: u64 = 0x00303036;
        store64(r7, 0, r0);
        let r1 = r7;
        let r2: u64 = 4;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        store32(r7, 0, r0);
        let r4 = r7;
        bpf_strtoul(r1, r2, r3, r4.cast());
        0
    }

    #[inline(never)]
    fn arg_ptr_to_long_misaligned() -> u64 {
        let mut frame = MaybeUninit::<[u8; 20]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(20);
        let mut r7 = r10.wrapping_offset(-8);
        let r0: u64 = 0x00303036;
        store64(r7, 0, r0);
        let _r1 = r7;
        let _r2: u64 = 4;
        let _r3: u64 = 0;
        r7 = r7.wrapping_offset(-12);
        let r0: u64 = 0;
        store32(r7, 0, r0);
        store64(r7, 4, r0);
        let _r4 = r7;
        let _r0 = ended();
        1
    }

    #[inline(never)]
    fn to_long_size_sizeof_long() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = r10.wrapping_offset(-16);
        let r0: u64 = 0x00303036;
        store64(r7, 0, r0);
        let r1 = r7;
        let r2: u64 = 4;
        let r3: u64 = 0;
        r7 = r7.wrapping_add(12);
        store32(r7, 0, r0);
        let r4 = r7;
        bpf_strtoul(r1, r2, r3, r4.cast());
        1
    }

    #[inline(never)]
    fn arg_ptr_to_long_initialized() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = r10.wrapping_offset(-8);
        let r0: u64 = 0x00303036;
        store64(r7, 0, r0);
        let r1 = r7;
        let r2: u64 = 4;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        store64(r7, 0, r0);
        let r4 = r7;
        bpf_strtoul(r1, r2, r3, r4.cast());
        1
    }

    holds!(
        arg_ptr_to_long_uninitialized,
        ptr_to_long_half_uninitialized,
        arg_ptr_to_long_initialized,
        => [LinuxSafe, XDP]
    );
    breaks!(
        arg_ptr_to_long_misaligned,
        to_long_size_sizeof_long,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_cgroup_storage.c:30` to `:166`, the cgroup storage of a
/// `cgroup/skb` program ("valid cgroup storage access", "invalid cgroup
/// storage access 1" to "6"): `bpf_get_local_storage(map, flags)` answers
/// the 64-byte (`TEST_DATA_LEN`) value of `cgroup_storage`; the programs
/// load 4 bytes at 0 and return them `& 1`, take the map
/// `map_hash_8b`, load the map from the unknown fd 1 (`BPF_LD_MAP_FD`),
/// load 4 bytes at 256 and at -2 (`__flag(BPF_F_ANY_ALIGNMENT)`), and pass
/// the flags 7 and the context pointer. `__success __success_unpriv
/// __retval(0)`, `__failure __msg("cannot pass map_type 1 into func
/// bpf_get_local_storage")`, `__failure __msg("fd 1 is not pointing to
/// valid bpf_map")`, `__failure __msg("invalid access to map value,
/// value_size=64 off=256 size=4")`, `__failure __msg("invalid access to map
/// value, value_size=64 off=-2 size=4")`, `__failure
/// __msg("get_local_storage() doesn't support non-zero flags")`, each with
/// `__failure_unpriv`, and `__failure __msg("get_local_storage() doesn't
/// support non-zero flags") __msg_unpriv("R2 leaks addr into helper
/// function")`: the kernel loads the first program and ends the load of
/// the other six.
const _: () = {
    #[inline(never)]
    fn valid_cgroup_storage_access(cgroup_storage: *const u8) -> u64 {
        let r2: u64 = 0;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1, r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_1(map_hash_8b: *const u8) -> u64 {
        let r2: u64 = 0;
        let r1 = map_hash_8b;
        let r0 = bpf_get_local_storage(r1, r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_2() -> u64 {
        let _r2: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_3(cgroup_storage: *const u8) -> u64 {
        let r2: u64 = 0;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1, r2);
        let mut r1 = load32(r0, 256);
        r1 = r1.wrapping_add(1);
        let _r1 = r1;
        0
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_4(cgroup_storage: *const u8) -> u64 {
        let r2: u64 = 0;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1, r2);
        let mut r1 = load32(r0, -2);
        let r0 = r1;
        r1 = r1.wrapping_add(1);
        let _r1 = r1;
        r0
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_5(cgroup_storage: *const u8) -> u64 {
        let r2: u64 = 7;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1, r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_6(
        context: *const u8,
        cgroup_storage: *const u8,
    ) -> u64 {
        let r2 = address(context);
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1, r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    holds!(valid_cgroup_storage_access => [LinuxSafe, XDP]);
    breaks!(
        invalid_cgroup_storage_access_1,
        invalid_cgroup_storage_access_2,
        invalid_cgroup_storage_access_3,
        invalid_cgroup_storage_access_4,
        invalid_cgroup_storage_access_5,
        invalid_cgroup_storage_access_6,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_cgroup_storage.c:169` to `:305`, the same seven programs
/// on the per-CPU cgroup storage ("valid per-cpu cgroup storage access",
/// "invalid per-cpu cgroup storage access 1" to "6"): the 64-byte value of
/// `percpu_cgroup_storage`, apart from "4", which the source spells with
/// `cgroup_storage`. The verdicts of the block above: the kernel loads the
/// first program and ends the load of the other six.
const _: () = {
    #[inline(never)]
    fn per_cpu_cgroup_storage_access(percpu_cgroup_storage: *const u8) -> u64 {
        let r2: u64 = 0;
        let r1 = percpu_cgroup_storage;
        let r0 = bpf_get_local_storage(r1, r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_1(map_hash_8b: *const u8) -> u64 {
        let r2: u64 = 0;
        let r1 = map_hash_8b;
        let r0 = bpf_get_local_storage(r1, r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_2() -> u64 {
        let _r2: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_3(percpu_cgroup_storage: *const u8) -> u64 {
        let r2: u64 = 0;
        let r1 = percpu_cgroup_storage;
        let r0 = bpf_get_local_storage(r1, r2);
        let mut r1 = load32(r0, 256);
        r1 = r1.wrapping_add(1);
        let _r1 = r1;
        0
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_4(cgroup_storage: *const u8) -> u64 {
        let r2: u64 = 0;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1, r2);
        let mut r1 = load32(r0, -2);
        let r0 = r1;
        r1 = r1.wrapping_add(1);
        let _r1 = r1;
        r0
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_5(percpu_cgroup_storage: *const u8) -> u64 {
        let r2: u64 = 7;
        let r1 = percpu_cgroup_storage;
        let r0 = bpf_get_local_storage(r1, r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_6(
        context: *const u8,
        percpu_cgroup_storage: *const u8,
    ) -> u64 {
        let r2 = address(context);
        let r1 = percpu_cgroup_storage;
        let r0 = bpf_get_local_storage(r1, r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    holds!(per_cpu_cgroup_storage_access => [LinuxSafe, XDP]);
    breaks!(
        cpu_cgroup_storage_access_1,
        cpu_cgroup_storage_access_2,
        cpu_cgroup_storage_access_3,
        cpu_cgroup_storage_access_4,
        cpu_cgroup_storage_access_5,
        cpu_cgroup_storage_access_6,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_cgroup_storage.c:314`, `non_zero_flags_on_a_pruned_path`
/// ("non-zero flags on a pruned path"): `r2 = 1`, and `r2 = 0` where
/// `bpf_get_prandom_u32` answers a value other than 0, before
/// `bpf_get_local_storage(cgroup_storage, r2)`; the program returns 0.
/// `__failure __flag(BPF_F_TEST_STATE_FREQ) __msg("get_local_storage()
/// doesn't support non-zero flags")`: the kernel ends the load on the path
/// `r2 = 1`.
const _: () = {
    #[inline(never)]
    fn non_zero_flags_on_a_pruned_path(
        cgroup_storage: *const u8,
        r0: u32,
    ) -> u64 {
        let mut r2: u64 = 1;
        if r0 != 0 {
            r2 = 0;
        }
        let r1 = cgroup_storage;
        bpf_get_local_storage(r1, r2);
        0
    }

    breaks!(non_zero_flags_on_a_pruned_path => [LinuxSafe, XDP]);
};

/// `verifier/event_output.c:40` to `:119`, the program `__PERF_EVENT_INSNS__`
/// (`r2 = 5` stored at `r10 - 8`, then `bpf_perf_event_output(ctx, map, 0,
/// r10 - 8, 8)` with the map of `fixup_map_event_output`, returning 1) as a
/// `sockops`, `tc`, `lwt_out`, XDP, socket filter, `sk_skb`, `cgroup/skb`,
/// `cgroup/dev`, `cgroup/sysctl` and `cgroup/setsockopt` program ("perfevent
/// for sockops" to "perfevent for cgroup sockopt"). Each row spells one
/// program: its line and its name. `.result = ACCEPT, .retval = 1` (ten
/// times): the kernel loads the ten programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro perf_event($($line:literal $name:ident;)+) {
        $(
            #[inline(never)]
            fn $name(context: *const u8, map: *const u8) -> u64 {
                let mut frame = [0_u8; 8];
                let r10 = frame.as_mut_ptr().wrapping_add(8);
                let r2: u64 = 5;
                store64(r10, -8, r2);
                let r4 = r10.wrapping_offset(-8);
                let r2 = map;
                let r3: u64 = 0;
                let r5: u64 = 8;
                bpf_perf_event_output(context, r2, r3, r4, r5);
                1
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    perf_event! {
        40 perfevent_for_sockops;
        48 perfevent_for_tc;
        56 perfevent_for_lwt_out;
        64 perfevent_for_xdp;
        72 perfevent_for_socket_filter;
        80 perfevent_for_sk_skb;
        88 perfevent_for_cgroup_skb;
        96 perfevent_for_cgroup_dev;
        104 perfevent_for_cgroup_sysctl;
        112 perfevent_for_cgroup_sockopt;
    }
};

/// `prog_tests/flow_dissector_load_bytes.c:5`, `flow_dissector_load_bytes`:
/// a `BPF_PROG_TYPE_FLOW_DISSECTOR` program calls `bpf_skb_load_bytes(ctx,
/// 0, r10 - 1, 1)` into one frame byte, which the flow dissector context
/// without an skb answers with an error, and returns `BPF_OK` (0) for an
/// error and `BPF_DROP` (2) for 0. `ASSERT_GE(fd, 0)` with the run answering
/// `BPF_OK`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn flow_dissector_load_bytes(context: *const u8) -> u64 {
        let mut frame = [0_u8; 1];
        let r10 = frame.len();
        let r1 = context;
        let r2: u64 = 0;
        let r3 = r10 - 1;
        let r4: u64 = 1;
        let r0 = bpf_skb_load_bytes(
            r1,
            low32(r2),
            frame.as_mut_ptr().wrapping_add(r3),
            low32(r4),
        )
        .cast_unsigned();
        if r0 != 0 {
            return 0;
        }
        2
    }

    holds!(flow_dissector_load_bytes => [LinuxSafe, XDP]);
};
