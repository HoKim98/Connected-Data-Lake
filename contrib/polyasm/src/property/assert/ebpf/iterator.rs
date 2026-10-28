//! Iterators: the open-coded iterators of the frame (`struct bpf_iter_num`,
//! `bpf_iter_bits`, `bpf_iter_task_vma`, `bpf_iter_css_task`,
//! `bpf_iter_task`, `bpf_iter_css`, `bpf_iter_testmod_seq`) that a `_new`
//! kfunc initializes, a `_next` kfunc steps while it answers non-null and a
//! `_destroy` kfunc ends on every path; the loops the kernel walks to a
//! fixed point of their states however many steps they take; the frame
//! bytes of an iterator, which the kernel keeps out of every access but the
//! iterator kfuncs; and the pointers a `_next` answers, which hold only while
//! the iterator stands.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_bits_iter.c`: "bits iter without destroy", "uninitialized
//!   iter in ->next()", "uninitialized iter in ->destroy()", "null pointer",
//!   "bits copy", "bits memalloc", "bit index", "bits too big", "fewer words",
//!   "zero words", "huge words", "max words", "bad words", each under the name
//!   of its function.
//! - `progs/iters.c`: `iter_err_unsafe_c_loop`, `iter_err_unsafe_asm_loop`,
//!   `iter_num_new_inlined`, `iter_while_loop`, `iter_while_loop_auto_cleanup`,
//!   `iter_for_loop`, `iter_bpf_for_each_macro`, `iter_bpf_for_macro`,
//!   `iter_pragma_unroll_loop`, `iter_manual_unroll_loop`,
//!   `iter_multiple_sequential_loops`, `iter_limit_cond_break_loop`,
//!   `iter_obfuscate_counter`, `iter_search_loop`, `iter_array_fill`,
//!   `iter_nested_iters`, `iter_nested_deeply_iters`, `iter_subprog_iters`,
//!   `iter_err_too_permissive1` to `iter_err_too_permissive3`,
//!   `iter_tricky_but_fine`, `iter_stack_array_loop`,
//!   `iter_pass_iter_ptr_to_subprog`, `delayed_read_mark`,
//!   `delayed_precision_mark`, `loop_state_deps1` to `loop_state_deps3`,
//!   `triple_continue`, `widen_spill`, `checkpoint_states_deletion`,
//!   `iter_arr_with_actual_elem_count`, `iter_subprog_check_stacksafe`,
//!   `iter_new_bad_arg`, `iter_next_bad_arg`, `iter_destroy_bad_arg`,
//!   `clean_live_states`, `absent_mark_in_the_middle_state` to
//!   `absent_mark_in_the_middle_state4`, `stack_misc_vs_scalar_in_a_loop`,
//!   `loop_counter_precision_2nd_iter`.
//! - `progs/iters_looping.c`: `force_clang_to_emit_btf_for_externs`,
//!   `consume_first_item_only`, `missing_null_check_fail`,
//!   `wrong_sized_read_fail`, `simplest_loop`, `widening_stack_size_bug`.
//! - `progs/iters_state_safety.c`: `force_clang_to_emit_btf_for_externs`,
//!   `create_and_destroy`, `destroy_fp0_fail`,
//!   `create_and_forget_to_destroy_fail`, `destroy_without_creating_fail`,
//!   `compromise_iter_w_direct_write_fail`,
//!   `compromise_iter_w_direct_write_and_skip_destroy_fail`,
//!   `compromise_iter_w_helper_write_fail`, `leak_iter_from_subprog_fail`,
//!   `valid_stack_reuse`, `double_create_fail`, `double_destroy_fail`,
//!   `next_without_new_fail`, `next_after_destroy_fail`,
//!   `read_from_iter_slot_fail`,
//!   `stacksafe_should_not_conflate_stack_spill_and_iter`.
//! - `progs/iters_task_failure.c`: `iter_tasks_without_lock`,
//!   `iter_css_without_lock`, `iter_tasks_lock_and_unlock`,
//!   `iter_tasks_rcu_state_pruning`, `iter_css_lock_and_unlock`,
//!   `iter_css_task_for_each`.
//! - `progs/iters_testmod.c`: `iter_next_trusted`, `iter_next_trusted_or_null`,
//!   `iter_next_rcu`, `iter_next_rcu_or_null`, `iter_next_rcu_not_trusted`,
//!   `iter_next_ptr_mem_not_trusted`, `iter_ret_rcu_test_protected`,
//!   `iter_ret_rcu_test_type`, `iter_ret_rcu_test_protected_nostruct`,
//!   `iter_ret_rcu_test_type_nostruct`.
//! - `progs/iters_testmod_seq.c`: `testmod_seq_empty`, `testmod_seq_full`,
//!   `testmod_seq_truncated`, `testmod_seq_getter_before_bad`,
//!   `testmod_seq_getter_after_bad`, `testmod_seq_getter_good`.
//! - `progs/iter_buf_null_fail.c`: `iter_buf_null_deref`,
//!   `iter_buf_null_check_ok`.
//! - `progs/verifier_ptr_to_buf.c`: "PTR_TO_BUF: reject negative const offset",
//!   under the name of its function.
//!
//! An iterator of the frame reads as a local `MaybeUninit` of its size (8
//! bytes for `bpf_iter_num`, 16 for `bpf_iter_bits`), or a zeroed array
//! where its initializer zeroes it, handed to its kfuncs through
//! `as_mut_ptr().cast()`. `bpf_for_each(type, cur, args...)` and
//! `bpf_repeat(n)` read as [`for_each_num`], [`for_each_bits`] and
//! [`repeat`], the loops the macros expand to with the destroy their
//! `cleanup` attribute runs at the end of the scope, and `bpf_for(i, start,
//! end)` as [`bpf_for`]. `bpf_printk(fmt, args...)` reads as
//! [`bpf_trace_printk`] on the format with its terminating zero, each
//! argument computed into a local before the call.

use core::{mem::MaybeUninit, ptr};

use super::*;

/// `bpf_for(i, start, end) body`: a `bpf_iter_num` iterator over `start` to
/// `end`, the body run with `i` the number each step answers while the
/// answer stands non-null and `i` lies in `start..end`, and the iterator
/// destroyed past the loop.
#[rustc_macro_transparency = "semiopaque"]
macro bpf_for($i:ident in $start:expr, $end:expr => $body:block) {{
    let mut it = MaybeUninit::<u64>::uninit();
    let it = it.as_mut_ptr().cast::<u8>();
    bpf_iter_num_new(it, $start, $end);
    loop {
        let t = bpf_iter_num_next(it);
        if t.is_null() {
            break;
        }
        let $i = low32(load32(t, 0)).cast_signed();
        if !($start..$end).contains(&$i) {
            break;
        }
        $body
    }
    bpf_iter_num_destroy(it);
}}

/// `bpf_for_each(num, v, start, end) body`: a `bpf_iter_num` iterator over
/// `start` to `end`, the body run with `v` the pointer each step answers
/// while it stands non-null, and the iterator destroyed past the loop.
#[rustc_macro_transparency = "semiopaque"]
macro for_each_num($v:ident in $start:expr, $end:expr => $body:block) {{
    let mut it = MaybeUninit::<u64>::uninit();
    let it = it.as_mut_ptr().cast::<u8>();
    bpf_iter_num_new(it, $start, $end);
    loop {
        let $v = bpf_iter_num_next(it);
        if $v.is_null() {
            break;
        }
        $body
    }
    bpf_iter_num_destroy(it);
}}

/// `bpf_repeat(n) body`: [`for_each_num`] over `0` to `n` with the answer
/// of each step left unread.
#[rustc_macro_transparency = "semiopaque"]
macro repeat($n:expr => $body:block) {{
    let mut it = MaybeUninit::<u64>::uninit();
    let it = it.as_mut_ptr().cast::<u8>();
    bpf_iter_num_new(it, 0, $n);
    loop {
        if bpf_iter_num_next(it).is_null() {
            break;
        }
        $body
    }
    bpf_iter_num_destroy(it);
}}

/// `bpf_for_each(bits, bit, unsafe_ptr, nr_words) body`: a `bpf_iter_bits`
/// iterator over the `nr_words` 8-byte words at `unsafe_ptr`, the body run
/// with `bit` the pointer to the index of each set bit while it stands
/// non-null, and the iterator destroyed past the loop.
#[rustc_macro_transparency = "semiopaque"]
macro for_each_bits($bit:ident in $ptr:expr, $nr_words:expr => $body:block) {{
    let mut it = MaybeUninit::<[u64; 2]>::uninit();
    let it = it.as_mut_ptr().cast::<u8>();
    bpf_iter_bits_new(it, $ptr, $nr_words);
    loop {
        let $bit = bpf_iter_bits_next(it);
        if $bit.is_null() {
            break;
        }
        $body
    }
    bpf_iter_bits_destroy(it);
}}

/// `bpf_printk(fmt, ...)`: [`bpf_trace_printk`] on the format, its size
/// the bytes of the format with the terminating zero.
#[inline(always)]
fn printk(fmt: &[u8]) {
    bpf_trace_printk(fmt.as_ptr(), u32::try_from(fmt.len()).unwrap_or(0));
}

/// `progs/verifier_bits_iter.c:20` to `:53`, the state of a `bpf_iter_bits`
/// iterator: an iterator over the 1 word of a local, stepped once and kept
/// at `exit` in an `iter.s/cgroup` program; and a zeroed iterator handed to
/// `bpf_iter_bits_next` and to `bpf_iter_bits_destroy`. `__failure` with
/// `__msg("Unreleased reference")` and `__msg("expected an initialized
/// iter_bits as R1")` (twice): the kernel ends the three loads.
const _: () = {
    #[inline(never)]
    fn no_destroy() -> u64 {
        let mut it = MaybeUninit::<[u64; 2]>::uninit();
        let data: u64 = 1;
        bpf_iter_bits_new(
            it.as_mut_ptr().cast(),
            ptr::from_ref(&data).cast(),
            1,
        );
        bpf_iter_bits_next(it.as_mut_ptr().cast());
        0
    }

    #[inline(never)]
    fn next_uninit() -> u64 {
        let mut it = [0_u64; 2];
        bpf_iter_bits_next(it.as_mut_ptr().cast());
        0
    }

    #[inline(never)]
    fn destroy_uninit() -> u64 {
        let mut it = [0_u64; 2];
        bpf_iter_bits_destroy(it.as_mut_ptr().cast());
        0
    }

    breaks!(no_destroy, next_uninit, destroy_uninit, => [LinuxSafe, XDP]);
};

/// `progs/verifier_bits_iter.c:55` to `:232`, the words a `bpf_iter_bits`
/// iterator walks in `syscall` programs: a null pointer, first to
/// `bpf_iter_bits_new` (`-EINVAL`) and then to the loop; the 1 word
/// `0xf7310`; 2 words of `0xf0` bytes; the 1 word `0x100`, keeping the last
/// index past 0; 4 words of `0xff` bytes over 512 words; 1 and 0 of the 2
/// words `{0x1, 0xff}`; 67108865 of 8 words of 1; the 511 words of the
/// global `bits_array` with the words 0 and 510 set; and the address -4095
/// over 1 and 4 words (`-EFAULT`). `__success` with `__retval(0)`,
/// `__retval(10)`, `__retval(64)`, `__retval(8)`, `__retval(0)`,
/// `__retval(1)`, `__retval(0)`, `__retval(0)`, `__retval(4)` and
/// `__retval(0)`: the kernel loads the ten programs.
const _: () = {
    #[inline(never)]
    fn null_pointer() -> u64 {
        let mut iter = MaybeUninit::<[u64; 2]>::uninit();
        let mut nr: i32 = 0;
        let err = bpf_iter_bits_new(iter.as_mut_ptr().cast(), ptr::null(), 1);
        bpf_iter_bits_destroy(iter.as_mut_ptr().cast());
        if err != -22 {
            return 1;
        }
        for_each_bits!(_bit in ptr::null(), 1 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn bits_copy() -> u64 {
        let data: u64 = 0xf7310;
        let mut nr: i32 = 0;
        for_each_bits!(_bit in ptr::from_ref(&data).cast(), 1 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn bits_memalloc() -> u64 {
        let data = [0xf0f0_f0f0_f0f0_f0f0_u64; 2];
        let mut nr: i32 = 0;
        for_each_bits!(_bit in data.as_ptr().cast(), 2 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn bit_index() -> u64 {
        let data: u64 = 0x100;
        let mut bit_idx: i32 = 0;
        for_each_bits!(bit in ptr::from_ref(&data).cast(), 1 => {
            if low32(load32(bit, 0)) == 0 {
                continue;
            }
            bit_idx = low32(load32(bit, 0)).cast_signed();
        });
        i64::from(bit_idx).cast_unsigned()
    }

    #[inline(never)]
    fn bits_too_big() -> u64 {
        let data = [u64::MAX; 4];
        let mut nr: i32 = 0;
        for_each_bits!(_bit in data.as_ptr().cast(), 512 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn fewer_words() -> u64 {
        let data: [u64; 2] = [0x1, 0xff];
        let mut nr: i32 = 0;
        for_each_bits!(_bit in data.as_ptr().cast(), 1 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn zero_words() -> u64 {
        let data: [u64; 2] = [0x1, 0xff];
        let mut nr: i32 = 0;
        for_each_bits!(_bit in data.as_ptr().cast(), 0 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn huge_words() -> u64 {
        let data: [u64; 8] = [0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1];
        let mut nr: i32 = 0;
        for_each_bits!(_bit in data.as_ptr().cast(), 67108865 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn max_words(bits_array: &mut [u64; 511]) -> u64 {
        let mut nr: i32 = 0;
        bits_array[0] = (1_u64 << 63) | 1;
        bits_array[510] = (1_u64 << 33) | (1_u64 << 32);
        for_each_bits!(bit in bits_array.as_ptr().cast(), 511 => {
            let bit = low32(load32(bit, 0)).cast_signed();
            if nr == 0 && bit != 0 {
                break;
            }
            if nr == 2 && bit != 32672 {
                break;
            }
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn bad_words() -> u64 {
        let bad_addr = ptr::with_exposed_provenance::<u8>(offset(
            i64::from(-4095_i32).cast_unsigned(),
        ));
        let mut iter = MaybeUninit::<[u64; 2]>::uninit();
        let err = bpf_iter_bits_new(iter.as_mut_ptr().cast(), bad_addr, 1);
        bpf_iter_bits_destroy(iter.as_mut_ptr().cast());
        if err != -14 {
            return 1;
        }
        let mut nr: i32 = 0;
        for_each_bits!(_bit in bad_addr, 1 => {
            nr = nr.wrapping_add(1);
        });
        if nr != 0 {
            return 2;
        }
        let err = bpf_iter_bits_new(iter.as_mut_ptr().cast(), bad_addr, 4);
        bpf_iter_bits_destroy(iter.as_mut_ptr().cast());
        if err != -14 {
            return 3;
        }
        nr = 0;
        for_each_bits!(_bit in bad_addr, 4 => {
            nr = nr.wrapping_add(1);
        });
        if nr != 0 {
            return 4;
        }
        0
    }

    holds!(
        null_pointer,
        bits_copy,
        bits_memalloc,
        bit_index,
        bits_too_big,
        fewer_words,
        zero_words,
        huge_words,
        max_words,
        bad_words,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters.c:29` to `:89`, the counter of a `bpf_iter_num` loop over 0
/// to 1000, started from the global `zero` and stepped once per element:
/// the C program stores 123 into `small_arr[i]` past the loop, and the asm
/// program stores the counter at `small_arr + (r6 << 2)`. `SEC("?raw_tp")`
/// with `__failure` and `__msg("math between map_value pointer and register
/// with unbounded min value is not allowed")` and `__msg("unbounded memory
/// access")`: the kernel ends both loads.
const _: () = {
    #[inline(never)]
    fn iter_err_unsafe_c_loop(zero: &i32, small_arr: &mut [i32; 16]) -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        let mut i = *zero;
        bpf_iter_num_new(it, 0, 1000);
        loop {
            let v = bpf_iter_num_next(it);
            if v.is_null() {
                break;
            }
            i = i.wrapping_add(1);
        }
        bpf_iter_num_destroy(it);
        small_arr[offset(i64::from(i).cast_unsigned())] = 123;
        0
    }

    #[inline(never)]
    fn iter_err_unsafe_asm_loop(zero: &i32, small_arr: &mut [i32; 16]) -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        let mut r6 = u64::from((*zero).cast_unsigned());
        bpf_iter_num_new(it, 0, 1000);
        loop {
            let r0 = bpf_iter_num_next(it);
            if r0.is_null() {
                break;
            }
            r6 = r6.wrapping_add(1);
        }
        bpf_iter_num_destroy(it);
        let mut r1 = small_arr.as_mut_ptr().cast::<u8>();
        let mut r2 = r6;
        r2 <<= 2;
        r1 = r1.wrapping_add(offset(r2));
        store32(r1, 0, r6);
        0
    }

    breaks!(
        iter_err_unsafe_c_loop,
        iter_err_unsafe_asm_loop,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters.c:91` to `:342`, `bpf_iter_num` loops of `raw_tp` programs:
/// the naked asm loop over 0 to `bpf_get_prandom_u32() & 0xffff`, which the
/// kernel inlines (the `__xlated` lines of `bpf_iter_num_new`,
/// `bpf_iter_num_next` and `bpf_iter_num_destroy`, `__arch_x86_64
/// __arch_arm64`); a `while` loop over 0 to 3, with an explicit destroy and
/// with the destroy the `cleanup` attribute runs; a `for` loop over 5 to 10;
/// `bpf_for_each(num, v, 5, 10)` and `bpf_for(i, 5, 10)`; three steps of an
/// iterator over 0 to 2 in a loop the compiler keeps rolled; four steps of
/// an iterator over 100 to 200; and the four loops in sequence on one
/// iterator. Each loop prints its numbers through `bpf_printk`. `__success`
/// (nine times): the kernel loads the nine programs.
const _: () = {
    #[inline(never)]
    fn iter_num_new_inlined(r0: u32) -> u64 {
        let mut frame = MaybeUninit::<u64>::uninit();
        let r6 = frame.as_mut_ptr().cast::<u8>();
        let mut r3 = u64::from(r0);
        r3 &= 0xffff;
        let r1 = r6;
        bpf_iter_num_new(r1, 0, low32(r3).cast_signed());
        loop {
            let r1 = r6;
            if bpf_iter_num_next(r1).is_null() {
                break;
            }
        }
        let r1 = r6;
        bpf_iter_num_destroy(r1);
        0
    }

    #[inline(never)]
    fn iter_while_loop() -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, 3);
        loop {
            let v = bpf_iter_num_next(it);
            if v.is_null() {
                break;
            }
            let _v = load32(v, 0);
            printk(b"ITER_BASIC: E1 VAL: v=%d\0");
        }
        bpf_iter_num_destroy(it);
        0
    }

    #[inline(never)]
    fn iter_while_loop_auto_cleanup() -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, 3);
        loop {
            let v = bpf_iter_num_next(it);
            if v.is_null() {
                break;
            }
            let _v = load32(v, 0);
            printk(b"ITER_BASIC: E1 VAL: v=%d\0");
        }
        bpf_iter_num_destroy(it);
        0
    }

    #[inline(never)]
    fn iter_for_loop() -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 5, 10);
        let mut v = bpf_iter_num_next(it);
        while !v.is_null() {
            let _v = load32(v, 0);
            printk(b"ITER_BASIC: E2 VAL: v=%d\0");
            v = bpf_iter_num_next(it);
        }
        bpf_iter_num_destroy(it);
        0
    }

    #[inline(never)]
    fn iter_bpf_for_each_macro() -> u64 {
        for_each_num!(v in 5, 10 => {
            let _v = load32(v, 0);
            printk(b"ITER_BASIC: E2 VAL: v=%d\0");
        });
        0
    }

    #[inline(never)]
    fn iter_bpf_for_macro() -> u64 {
        bpf_for!(_i in 5, 10 => {
            printk(b"ITER_BASIC: E2 VAL: v=%d\0");
        });
        0
    }

    #[inline(never)]
    fn iter_pragma_unroll_loop() -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, 2);
        let mut i: i32 = 0;
        while i < 3 {
            let v = bpf_iter_num_next(it);
            let _v = if v.is_null() { u64::MAX } else { load32(v, 0) };
            printk(b"ITER_BASIC: E3 VAL: i=%d v=%d\0");
            i += 1;
        }
        bpf_iter_num_destroy(it);
        0
    }

    #[inline(never)]
    fn iter_manual_unroll_loop() -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 100, 200);
        let v = bpf_iter_num_next(it);
        let _v = if v.is_null() { u64::MAX } else { load32(v, 0) };
        printk(b"ITER_BASIC: E4 VAL: v=%d\0");
        let v = bpf_iter_num_next(it);
        let _v = if v.is_null() { u64::MAX } else { load32(v, 0) };
        printk(b"ITER_BASIC: E4 VAL: v=%d\0");
        let v = bpf_iter_num_next(it);
        let _v = if v.is_null() { u64::MAX } else { load32(v, 0) };
        printk(b"ITER_BASIC: E4 VAL: v=%d\0");
        let v = bpf_iter_num_next(it);
        let _v = if v.is_null() { u64::MAX } else { load32(v, 0) };
        printk(b"ITER_BASIC: E4 VAL: v=%d\n\0");
        bpf_iter_num_destroy(it);
        0
    }

    #[inline(never)]
    fn iter_multiple_sequential_loops() -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, 3);
        loop {
            let v = bpf_iter_num_next(it);
            if v.is_null() {
                break;
            }
            let _v = load32(v, 0);
            printk(b"ITER_BASIC: E1 VAL: v=%d\0");
        }
        bpf_iter_num_destroy(it);
        bpf_iter_num_new(it, 5, 10);
        let mut v = bpf_iter_num_next(it);
        while !v.is_null() {
            let _v = load32(v, 0);
            printk(b"ITER_BASIC: E2 VAL: v=%d\0");
            v = bpf_iter_num_next(it);
        }
        bpf_iter_num_destroy(it);
        bpf_iter_num_new(it, 0, 2);
        let mut i: i32 = 0;
        while i < 3 {
            let v = bpf_iter_num_next(it);
            let _v = if v.is_null() { u64::MAX } else { load32(v, 0) };
            printk(b"ITER_BASIC: E3 VAL: i=%d v=%d\0");
            i += 1;
        }
        bpf_iter_num_destroy(it);
        bpf_iter_num_new(it, 100, 200);
        let v = bpf_iter_num_next(it);
        let _v = if v.is_null() { u64::MAX } else { load32(v, 0) };
        printk(b"ITER_BASIC: E4 VAL: v=%d\0");
        let v = bpf_iter_num_next(it);
        let _v = if v.is_null() { u64::MAX } else { load32(v, 0) };
        printk(b"ITER_BASIC: E4 VAL: v=%d\0");
        let v = bpf_iter_num_next(it);
        let _v = if v.is_null() { u64::MAX } else { load32(v, 0) };
        printk(b"ITER_BASIC: E4 VAL: v=%d\0");
        let v = bpf_iter_num_next(it);
        let _v = if v.is_null() { u64::MAX } else { load32(v, 0) };
        printk(b"ITER_BASIC: E4 VAL: v=%d\n\0");
        bpf_iter_num_destroy(it);
        0
    }

    holds!(
        iter_num_new_inlined,
        iter_while_loop,
        iter_while_loop_auto_cleanup,
        iter_for_loop,
        iter_bpf_for_each_macro,
        iter_bpf_for_macro,
        iter_pragma_unroll_loop,
        iter_manual_unroll_loop,
        iter_multiple_sequential_loops,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters.c:344` to `:471`, loop bodies with state: a loop over 0 to
/// 10 that sums the numbers and breaks past four steps; a loop over 0 to 10
/// whose counter starts from the global `zero` and picks 123 for the first
/// step and `i * 3 + 1` for the others; a search for the number 2 whose
/// pointer the program loads past the loop, before the destroy; and two
/// `bpf_for` loops over the 256 numbers of the global `arr`, which fill it
/// with `i * 2` and sum it. `SEC("raw_tp") __success` (four times): the
/// kernel loads the four programs.
const _: () = {
    #[inline(never)]
    fn iter_limit_cond_break_loop() -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        let mut i: i32 = 0;
        let mut sum: i32 = 0;
        bpf_iter_num_new(it, 0, 10);
        loop {
            let v = bpf_iter_num_next(it);
            if v.is_null() {
                break;
            }
            let v = low32(load32(v, 0)).cast_signed();
            printk(b"ITER_SIMPLE: i=%d v=%d\0");
            sum = sum.wrapping_add(v);
            i = i.wrapping_add(1);
            if i > 3 {
                break;
            }
        }
        bpf_iter_num_destroy(it);
        let _sum = sum;
        printk(b"ITER_SIMPLE: sum=%d\n\0");
        0
    }

    #[inline(never)]
    fn iter_obfuscate_counter(zero: &i32) -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        let mut sum: i32 = 0;
        let mut i = *zero;
        bpf_iter_num_new(it, 0, 10);
        loop {
            let v = bpf_iter_num_next(it);
            if v.is_null() {
                break;
            }
            i = i.wrapping_add(1);
            let x = if i == 1 {
                123
            } else {
                i.wrapping_mul(3).wrapping_add(1)
            };
            let _v = load32(v, 0);
            printk(b"ITER_OBFUSCATE_COUNTER: i=%d v=%d x=%d\0");
            sum = sum.wrapping_add(x);
        }
        bpf_iter_num_destroy(it);
        let _sum = sum;
        printk(b"ITER_OBFUSCATE_COUNTER: sum=%d\n\0");
        0
    }

    #[inline(never)]
    fn iter_search_loop() -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        let mut elem = ptr::null::<u8>();
        let mut found = false;
        bpf_iter_num_new(it, 0, 10);
        loop {
            let v = bpf_iter_num_next(it);
            if v.is_null() {
                break;
            }
            let _v = load32(v, 0);
            printk(b"ITER_SEARCH_LOOP: v=%d\0");
            if low32(load32(v, 0)) == 2 {
                found = true;
                elem = v;
            }
        }
        if found {
            let _elem = load32(elem, 0);
            printk(b"ITER_SEARCH_LOOP: FOUND IT = %d!\n\0");
        } else {
            printk(b"ITER_SEARCH_LOOP: NOT FOUND IT!\n\0");
        }
        bpf_iter_num_destroy(it);
        0
    }

    #[inline(never)]
    fn iter_array_fill(arr: &mut [i32; 256]) -> u64 {
        bpf_for!(i in 0, 256 => {
            arr[offset(u64::from(i.cast_unsigned()))] = i.wrapping_mul(2);
        });
        let mut sum: i32 = 0;
        bpf_for!(i in 0, 256 => {
            sum = sum.wrapping_add(arr[offset(u64::from(i.cast_unsigned()))]);
        });
        let _sum = sum;
        printk(b"ITER_ARRAY_FILL: sum=%d (should be %d)\n\0");
        0
    }

    holds!(
        iter_limit_cond_break_loop,
        iter_obfuscate_counter,
        iter_search_loop,
        iter_array_fill,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters.c:473` to `:607`, nested `bpf_for` loops over the 4 rows and
/// 5 columns of the global `static int arr2d[4][5]`, which fill it with `row
/// * col`, zero the globals `arr2d_row_sums` and `arr2d_col_sums` and sum
/// the rows and the columns, then print the sums; five nested `bpf_repeat(10)`
/// loops counting their steps, the outermost broken past its first step;
/// and the same fill and sums through the local functions
/// `fill_inner_dimension(row)` and `sum_inner_dimension(row)`, which reach the
/// globals directly. `SEC("raw_tp") __success` (three times): the kernel loads
/// the three programs.
const _: () = {
    static mut ARR2D: [[i32; 5]; 4] = [[0; 5]; 4];
    static mut ARR2D_ROW_SUMS: [i32; 4] = [0; 4];
    static mut ARR2D_COL_SUMS: [i32; 5] = [0; 5];

    /// The `int` of a `bpf_for` number as an index.
    #[inline(always)]
    fn index(i: i32) -> usize {
        offset(u64::from(i.cast_unsigned()))
    }

    #[inline(never)]
    fn iter_nested_iters(
        arr2d: &mut [[i32; 5]; 4],
        arr2d_row_sums: &mut [i32; 4],
        arr2d_col_sums: &mut [i32; 5],
    ) -> u64 {
        bpf_for!(row in 0, 4 => {
            bpf_for!(col in 0, 5 => {
                arr2d[index(row)][index(col)] = row.wrapping_mul(col);
            });
        });
        let mut sum: i32 = 0;
        bpf_for!(row in 0, 4 => {
            arr2d_row_sums[index(row)] = 0;
        });
        bpf_for!(col in 0, 5 => {
            arr2d_col_sums[index(col)] = 0;
        });
        bpf_for!(row in 0, 4 => {
            bpf_for!(col in 0, 5 => {
                let value = arr2d[index(row)][index(col)];
                sum = sum.wrapping_add(value);
                arr2d_row_sums[index(row)] =
                    arr2d_row_sums[index(row)].wrapping_add(value);
                arr2d_col_sums[index(col)] =
                    arr2d_col_sums[index(col)].wrapping_add(value);
            });
        });
        let _sum = sum;
        printk(b"ITER_NESTED_ITERS: total sum=%d\0");
        bpf_for!(row in 0, 4 => {
            let _sum = arr2d_row_sums[index(row)];
            printk(b"ITER_NESTED_ITERS: row #%d sum=%d\0");
        });
        bpf_for!(col in 0, 5 => {
            let _sum = arr2d_col_sums[index(col)];
            let _end: &[u8] = if col == 5 - 1 { b"\n\0" } else { b"\0" };
            printk(b"ITER_NESTED_ITERS: col #%d sum=%d%s\0");
        });
        0
    }

    #[inline(never)]
    fn iter_nested_deeply_iters() -> u64 {
        let mut sum: i32 = 0;
        repeat!(10 => {
            repeat!(10 => {
                repeat!(10 => {
                    repeat!(10 => {
                        repeat!(10 => {
                            sum = sum.wrapping_add(1);
                        });
                    });
                });
            });
            break;
        });
        i64::from(sum).cast_unsigned()
    }

    #[inline(never)]
    fn fill_inner_dimension(row: i32) {
        let arr2d = &raw mut ARR2D;
        bpf_for!(col in 0, 5 => {
            // SAFETY: `arr2d` names the global `arr2d` of the program, which
            // its functions reach one at a time.
            unsafe { (*arr2d)[index(row)][index(col)] = row.wrapping_mul(col) };
        });
    }

    #[inline(never)]
    fn sum_inner_dimension(row: i32) -> i32 {
        let arr2d = &raw const ARR2D;
        let row_sums = &raw mut ARR2D_ROW_SUMS;
        let col_sums = &raw mut ARR2D_COL_SUMS;
        let mut sum: i32 = 0;
        bpf_for!(col in 0, 5 => {
            // SAFETY: `arr2d`, `row_sums` and `col_sums` name the globals
            // of the program, which its functions reach one at a time.
            unsafe {
                let value = (*arr2d)[index(row)][index(col)];
                sum = sum.wrapping_add(value);
                (*row_sums)[index(row)] =
                    (*row_sums)[index(row)].wrapping_add(value);
                (*col_sums)[index(col)] =
                    (*col_sums)[index(col)].wrapping_add(value);
            }
        });
        sum
    }

    #[inline(never)]
    fn iter_subprog_iters() -> u64 {
        let row_sums = &raw mut ARR2D_ROW_SUMS;
        let col_sums = &raw mut ARR2D_COL_SUMS;
        bpf_for!(row in 0, 4 => {
            fill_inner_dimension(row);
        });
        let mut sum: i32 = 0;
        bpf_for!(row in 0, 4 => {
            // SAFETY: `row_sums` names the global `arr2d_row_sums`.
            unsafe { (*row_sums)[index(row)] = 0 };
        });
        bpf_for!(col in 0, 5 => {
            // SAFETY: `col_sums` names the global `arr2d_col_sums`.
            unsafe { (*col_sums)[index(col)] = 0 };
        });
        bpf_for!(row in 0, 4 => {
            sum = sum.wrapping_add(sum_inner_dimension(row));
        });
        let _sum = sum;
        printk(b"ITER_SUBPROG_ITERS: total sum=%d\0");
        bpf_for!(row in 0, 4 => {
            // SAFETY: `row_sums` names the global `arr2d_row_sums`.
            let _sum = unsafe { (*row_sums)[index(row)] };
            printk(b"ITER_SUBPROG_ITERS: row #%d sum=%d\0");
        });
        bpf_for!(col in 0, 5 => {
            // SAFETY: `col_sums` names the global `arr2d_col_sums`.
            let _sum = unsafe { (*col_sums)[index(col)] };
            let _end: &[u8] = if col == 5 - 1 { b"\n\0" } else { b"\0" };
            printk(b"ITER_SUBPROG_ITERS: col #%d sum=%d%s\0");
        });
        0
    }

    holds!(
        iter_nested_iters,
        iter_nested_deeply_iters,
        iter_subprog_iters,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters.c:609` to `:703`, a lookup of the key 0 of `hash_map` and a
/// `bpf_repeat(1000000)` loop: the answer, past its null check, overwritten
/// by `NULL` in the loop or by a second lookup, then stored through; a
/// lookup in the loop with a flag `found`, stored through where the flag
/// stands; and a lookup in the loop that breaks past its null check with
/// the flag, stored through where the flag stands. `SEC("?raw_tp")` with
/// `__failure` and `__msg("invalid mem access 'scalar'")`, `__msg("invalid
/// mem access 'map_value_or_null'")` (twice), and `SEC("raw_tp") __success`:
/// the kernel ends the first three loads and loads the fourth.
const _: () = {
    #[inline(never)]
    fn iter_err_too_permissive1(hash_map: *const u8) -> u64 {
        let key: i32 = 0;
        let mut map_val =
            bpf_map_lookup_elem(hash_map, ptr::from_ref(&key).cast());
        if map_val.is_null() {
            return 0;
        }
        repeat!(1000000 => {
            map_val = ptr::null_mut();
        });
        store32(map_val, 0, 123);
        0
    }

    #[inline(never)]
    fn iter_err_too_permissive2(hash_map: *const u8) -> u64 {
        let key: i32 = 0;
        let mut map_val =
            bpf_map_lookup_elem(hash_map, ptr::from_ref(&key).cast());
        if map_val.is_null() {
            return 0;
        }
        repeat!(1000000 => {
            map_val = bpf_map_lookup_elem(hash_map, ptr::from_ref(&key).cast());
        });
        store32(map_val, 0, 123);
        0
    }

    #[inline(never)]
    fn iter_err_too_permissive3(hash_map: *const u8) -> u64 {
        let key: i32 = 0;
        let mut map_val = ptr::null_mut();
        let mut found = false;
        repeat!(1000000 => {
            map_val = bpf_map_lookup_elem(hash_map, ptr::from_ref(&key).cast());
            found = true;
        });
        if found {
            store32(map_val, 0, 123);
        }
        0
    }

    #[inline(never)]
    fn iter_tricky_but_fine(hash_map: *const u8) -> u64 {
        let key: i32 = 0;
        let mut map_val = ptr::null_mut();
        let mut found = false;
        repeat!(1000000 => {
            map_val = bpf_map_lookup_elem(hash_map, ptr::from_ref(&key).cast());
            if !map_val.is_null() {
                found = true;
                break;
            }
        });
        if found {
            store32(map_val, 0, 123);
        }
        0
    }

    breaks!(
        iter_err_too_permissive1,
        iter_err_too_permissive2,
        iter_err_too_permissive3,
        => [LinuxSafe, XDP]
    );
    holds!(iter_tricky_but_fine => [LinuxSafe, XDP]);
};

/// `progs/iters.c:705` to `:806`, frame arrays and iterators handed on: two
/// `long[16]` arrays zeroed through `bpf_probe_read_kernel(arr, sizeof(arr),
/// 0)`, a `bpf_for` loop that writes an odd index of the first and
/// continues or an even index of the second and breaks, and a loop summing
/// both; and an iterator over the length of an `int[16]` or `int[32]` array
/// handed to the local functions `fill(it, arr, n, mul)` and `sum(it, arr,
/// n)`, which step it and access `arr[i]` past the check `i >= n` (unsigned
/// in `sum`). `SEC("raw_tp") __success` (twice): the kernel loads both
/// programs.
const _: () = {
    #[inline(never)]
    fn iter_stack_array_loop() -> u64 {
        let mut arr1 = [0_i64; 16];
        let mut arr2 = [0_i64; 16];
        let mut sum: i64 = 0;
        bpf_probe_read_kernel(arr1.as_mut_ptr().cast(), 128, ptr::null());
        bpf_probe_read_kernel(arr2.as_mut_ptr().cast(), 128, ptr::null());
        bpf_for!(i in 0, 16 => {
            let index = offset(u64::from(i.cast_unsigned()));
            if i & 1 != 0 {
                arr1[index] = i64::from(i);
                continue;
            } else {
                arr2[index] = i64::from(i);
                break;
            }
        });
        bpf_for!(i in 0, 16 => {
            let index = offset(u64::from(i.cast_unsigned()));
            sum = sum.wrapping_add(arr1[index].wrapping_add(arr2[index]));
        });
        sum.cast_unsigned()
    }

    #[inline(never)]
    fn fill(it: *mut u8, arr: *mut u8, n: u32, mul: i32) {
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if i.cast_unsigned() >= n {
                break;
            }
            let element =
                arr.wrapping_add(offset(u64::from(i.cast_unsigned())) * 4);
            store32(element, 0, u64::from(i.wrapping_mul(mul).cast_unsigned()));
        }
    }

    #[inline(never)]
    fn sum(it: *mut u8, arr: *const u8, n: u32) -> i32 {
        let mut sum: i32 = 0;
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if i.cast_unsigned() >= n {
                break;
            }
            let element =
                arr.wrapping_add(offset(u64::from(i.cast_unsigned())) * 4);
            sum = sum.wrapping_add(low32(load32(element, 0)).cast_signed());
        }
        sum
    }

    #[inline(never)]
    fn iter_pass_iter_ptr_to_subprog() -> u64 {
        let mut arr1 = [0_i32; 16];
        let mut arr2 = [0_i32; 32];
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        let n: i32 = 16;
        bpf_iter_num_new(it, 0, n);
        fill(it, arr1.as_mut_ptr().cast(), n.cast_unsigned(), 2);
        bpf_iter_num_destroy(it);
        let n: i32 = 32;
        bpf_iter_num_new(it, 0, n);
        fill(it, arr2.as_mut_ptr().cast(), n.cast_unsigned(), 10);
        bpf_iter_num_destroy(it);
        let n: i32 = 16;
        bpf_iter_num_new(it, 0, n);
        let _sum1 = sum(it, arr1.as_ptr().cast(), n.cast_unsigned());
        bpf_iter_num_destroy(it);
        let n: i32 = 32;
        bpf_iter_num_new(it, 0, n);
        let _sum2 = sum(it, arr2.as_ptr().cast(), n.cast_unsigned());
        bpf_iter_num_destroy(it);
        printk(b"sum1=%d, sum2=%d\0");
        0
    }

    holds!(
        iter_stack_array_loop,
        iter_pass_iter_ptr_to_subprog,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters.c:808` to `:956`, the marks the kernel keeps across
/// iterator steps, in naked asm programs that step an iterator at `r10 - 8`
/// over 0 to 10: `r7` holds `r10 - 16` on the first step and `0xdead` past
/// a step where `r6`, counted from `bpf_get_prandom_u32()`, misses 42, and
/// the step where it hits 42 hands `r7` to `bpf_probe_read_user(r7, 8,
/// 0xdeadbeef)`; and `r7` holds -16, then -33 past a step where `r6` hits
/// 42, and the other steps load 8 bytes at `r10 + r7` into `r8`, which the
/// program returns. `SEC("?raw_tp")` with `__failure` and `__msg("R1
/// type=scalar expected=fp")` and `__msg("math between fp pointer and
/// register with unbounded")`: the kernel ends both loads. `r7` of the first
/// program reads as an `Option` of the frame pointer, `None` where it holds
/// the scalar `0xdead`, which the call takes as memory alone where it holds
/// the pointer.
const _: () = {
    #[inline(never)]
    fn delayed_read_mark(r0: u32) -> u64 {
        let mut frame = [0_u64; 2];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = Some(r10.wrapping_offset(-16));
        store64(r10, -16, 0);
        let mut r6 = u64::from(r0);
        bpf_iter_num_new(r10.wrapping_offset(-8), 0, 10);
        loop {
            if bpf_iter_num_next(r10.wrapping_offset(-8)).is_null() {
                break;
            }
            r6 = r6.wrapping_add(1);
            if r6 != 42 {
                r7 = None;
                continue;
            }
            match r7 {
                Some(r1) => {
                    bpf_probe_read_user(
                        r1,
                        8,
                        ptr::with_exposed_provenance(offset(0xdeadbeef)),
                    );
                }
                None => {
                    ended();
                }
            }
        }
        bpf_iter_num_destroy(r10.wrapping_offset(-8));
        0
    }

    #[inline(never)]
    fn delayed_precision_mark(r0: u32) -> u64 {
        let mut frame = [0_u64; 2];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r10 = base.wrapping_add(16);
        let mut r8: u64 = 0;
        store64(r10, -16, r8);
        let mut r7 = i64::from(-16_i32).cast_unsigned();
        let mut r6 = u64::from(r0);
        bpf_iter_num_new(r10.wrapping_offset(-8), 0, 10);
        loop {
            if bpf_iter_num_next(r10.wrapping_offset(-8)).is_null() {
                break;
            }
            if r6 == 42 {
                r7 = i64::from(-33_i32).cast_unsigned();
                r6 = u64::from(bpf_get_prandom_u32());
                continue;
            }
            let r0 = base.wrapping_add(offset(16_u64.wrapping_add(r7)));
            r8 = load64(r0, 0);
            r6 = u64::from(bpf_get_prandom_u32());
        }
        bpf_iter_num_destroy(r10.wrapping_offset(-8));
        r8
    }

    breaks!(delayed_read_mark, delayed_precision_mark, => [LinuxSafe, XDP]);
};

/// `progs/iters.c:958` to `:1374`, the states of nested iterator loops
/// under `BPF_F_TEST_STATE_FREQ`, an outer iterator at `r10 - 16` and an
/// inner one at `r10 - 8`, each over 0 to 10: the inner loop flips `r6`
/// between 0 and 1, sets `r7` to 1 on the flip back, skips a step where
/// `bpf_get_prandom_u32()` answers 42, and stores 7 at `r10 + r8` where `r7`
/// stands at 1, `r8` starting at -24 and set to -25 past each inner loop,
/// or by a second inner loop of the same shape; and a loop of one iterator
/// over 0 to 10 behind a count down from 10, which stores 7 at `r10 + r8`
/// where `bpf_get_prandom_u32()` answers 77 and sets `r8` to -25 where it
/// answers 42, the other branch of the first `bpf_get_prandom_u32()`
/// stepping an iterator over 0 to 5 to its end. `SEC("?raw_tp")` with
/// `__failure __msg("math between fp pointer and register with
/// unbounded") __flag(BPF_F_TEST_STATE_FREQ)` (three times): the kernel ends
/// the three loads. The frame of each program holds the 24 bytes down to
/// `r10 - 24`.
const _: () = {
    #[inline(never)]
    #[allow(unused_assignments)]
    fn loop_state_deps1() -> u64 {
        let mut frame = [0_u64; 3];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r10 = base.wrapping_add(24);
        let j = r10.wrapping_offset(-16);
        let i = r10.wrapping_offset(-8);
        bpf_iter_num_new(j, 0, 10);
        let mut r6: u64 = 0;
        let mut r7: u64 = 0;
        let mut r8 = i64::from(-24_i32).cast_unsigned();
        loop {
            if bpf_iter_num_next(j).is_null() {
                break;
            }
            bpf_iter_num_new(i, 0, 10);
            r6 = 0;
            r7 = 0;
            loop {
                if bpf_iter_num_next(i).is_null() {
                    break;
                }
                if r6 == 1 {
                    r6 = 0;
                    r7 = 1;
                    continue;
                }
                if r6 != 0 {
                    continue;
                }
                r6 = 1;
                if bpf_get_prandom_u32() == 42 {
                    continue;
                }
                if r7 != 1 {
                    continue;
                }
                let r0 = base.wrapping_add(offset(24_u64.wrapping_add(r8)));
                store64(r0, 0, 7);
                bpf_iter_num_destroy(i);
                bpf_iter_num_destroy(j);
                return 0;
            }
            bpf_iter_num_destroy(i);
            r6 = 0;
            r7 = 0;
            r8 = i64::from(-25_i32).cast_unsigned();
        }
        bpf_iter_num_destroy(j);
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn loop_state_deps2() -> u64 {
        let mut frame = [0_u64; 3];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r10 = base.wrapping_add(24);
        let j = r10.wrapping_offset(-16);
        let i = r10.wrapping_offset(-8);
        bpf_iter_num_new(j, 0, 10);
        let mut r6: u64 = 0;
        let mut r7: u64 = 0;
        let mut r8 = i64::from(-24_i32).cast_unsigned();
        loop {
            if bpf_iter_num_next(j).is_null() {
                break;
            }
            bpf_iter_num_new(i, 0, 10);
            r6 = 0;
            r7 = 0;
            loop {
                if bpf_iter_num_next(i).is_null() {
                    break;
                }
                if r6 == 1 {
                    r6 = 0;
                    r7 = 1;
                    continue;
                }
                if r6 != 0 {
                    continue;
                }
                r6 = 1;
                if bpf_get_prandom_u32() == 42 {
                    continue;
                }
                if r7 != 1 {
                    continue;
                }
                let r0 = base.wrapping_add(offset(24_u64.wrapping_add(r8)));
                store64(r0, 0, 7);
                bpf_iter_num_destroy(i);
                bpf_iter_num_destroy(j);
                return 0;
            }
            bpf_iter_num_destroy(i);
            bpf_iter_num_new(i, 0, 10);
            r6 = 0;
            r7 = 0;
            loop {
                if bpf_iter_num_next(i).is_null() {
                    break;
                }
                if r6 == 1 {
                    r6 = 0;
                    r7 = 1;
                    continue;
                }
                if r6 != 0 {
                    continue;
                }
                r6 = 1;
                if bpf_get_prandom_u32() == 42 {
                    continue;
                }
                if r7 != 1 {
                    continue;
                }
                r6 = 0;
                r8 = i64::from(-25_i32).cast_unsigned();
            }
            bpf_iter_num_destroy(i);
        }
        bpf_iter_num_destroy(j);
        0
    }

    #[inline(never)]
    fn loop_state_deps3(r0: u32) -> u64 {
        let mut frame = [0_u64; 3];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r10 = base.wrapping_add(24);
        let i = r10.wrapping_offset(-8);
        if r0 != 24 {
            bpf_iter_num_new(i, 0, 5);
            while !bpf_iter_num_next(i).is_null() {}
            bpf_iter_num_destroy(i);
            return 0;
        }
        let mut r0: u64 = 10;
        loop {
            r0 -= 1;
            if r0 == 0 {
                break;
            }
        }
        bpf_iter_num_new(i, 0, 10);
        let mut r8 = i64::from(-24_i32).cast_unsigned();
        loop {
            if bpf_iter_num_next(i).is_null() {
                break;
            }
            if bpf_get_prandom_u32() == 77 {
                let r0 = base.wrapping_add(offset(24_u64.wrapping_add(r8)));
                store64(r0, 0, 7);
                break;
            }
            if bpf_get_prandom_u32() == 42 {
                r8 = i64::from(-25_i32).cast_unsigned();
            }
        }
        bpf_iter_num_destroy(i);
        0
    }

    breaks!(
        loop_state_deps1,
        loop_state_deps2,
        loop_state_deps3,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters.c:1376` to `:1610`, loops whose states the kernel brings to
/// a fixed point, each stepping an iterator at `r10 - 8` over 0 to 10: a
/// body of three `bpf_get_prandom_u32() != 42` checks that continue; a
/// counter at `r10 - 16` loaded, increased and stored back each step; and
/// six lookups of `amap` per step on the key the step answers (spilled at
/// `r10 - 16`), three kept in `r6` to `r8` and three spilled at `r10 - 24`
/// to `r10 - 40`, each counted in `r9` where it stands non-null.
/// `SEC("?raw_tp") __success` (twice) and `SEC("raw_tp") __success`: the
/// kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn triple_continue() -> u64 {
        let mut frame = [0_u64; 1];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        bpf_iter_num_new(r10.wrapping_offset(-8), 0, 10);
        loop {
            if bpf_iter_num_next(r10.wrapping_offset(-8)).is_null() {
                break;
            }
            if bpf_get_prandom_u32() != 42 {
                continue;
            }
            if bpf_get_prandom_u32() != 42 {
                continue;
            }
            if bpf_get_prandom_u32() != 42 {
                continue;
            }
        }
        bpf_iter_num_destroy(r10.wrapping_offset(-8));
        0
    }

    #[inline(never)]
    fn widen_spill() -> u64 {
        let mut frame = [0_u64; 2];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        store64(r10, -16, 0);
        bpf_iter_num_new(r10.wrapping_offset(-8), 0, 10);
        loop {
            if bpf_iter_num_next(r10.wrapping_offset(-8)).is_null() {
                break;
            }
            let mut r0 = load64(r10, -16);
            r0 = r0.wrapping_add(1);
            store64(r10, -16, r0);
        }
        bpf_iter_num_destroy(r10.wrapping_offset(-8));
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn checkpoint_states_deletion(amap: *const u8) -> u64 {
        let mut frame = [0_u64; 5];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let mut r6: *mut u8 = ptr::null_mut();
        let mut r7: *mut u8 = ptr::null_mut();
        let mut r8: *mut u8 = ptr::null_mut();
        store64(r10, -24, address(r6));
        store64(r10, -32, address(r6));
        store64(r10, -40, address(r6));
        let mut r9: u64 = 0;
        bpf_iter_num_new(r10.wrapping_offset(-8), 0, 10);
        loop {
            let r0 = bpf_iter_num_next(r10.wrapping_offset(-8));
            if r0.is_null() {
                break;
            }
            store64(r10, -16, address(r0));
            let key = r10.wrapping_offset(-16);
            r6 = bpf_map_lookup_elem(amap, key);
            r7 = bpf_map_lookup_elem(amap, key);
            r8 = bpf_map_lookup_elem(amap, key);
            store64(r10, -24, address(bpf_map_lookup_elem(amap, key)));
            store64(r10, -32, address(bpf_map_lookup_elem(amap, key)));
            store64(r10, -40, address(bpf_map_lookup_elem(amap, key)));
            if !r6.is_null() {
                r9 = r9.wrapping_add(1);
            }
            if !r7.is_null() {
                r9 = r9.wrapping_add(1);
            }
            if !r8.is_null() {
                r9 = r9.wrapping_add(1);
            }
            if load64(r10, -24) != 0 {
                r9 = r9.wrapping_add(1);
            }
            if load64(r10, -32) != 0 {
                r9 = r9.wrapping_add(1);
            }
            if load64(r10, -40) != 0 {
                r9 = r9.wrapping_add(1);
            }
        }
        bpf_iter_num_destroy(r10.wrapping_offset(-8));
        0
    }

    holds!(
        triple_continue,
        widen_spill,
        checkpoint_states_deletion,
        => [LinuxSafe, XDP]
    );
};

/// `*(u64 *)(r10 + off) = value` at a register offset of a frame of `len`
/// bytes whose start `base` addresses: the kernel takes the offset each
/// path holds as a constant and ends an 8-byte access off an 8-byte
/// boundary (`misaligned stack access`), the frame taking strict alignment.
#[inline(always)]
fn frame_store64(base: *mut u8, len: u64, off: u64, value: u64) {
    if off % 8 != 0 {
        ended();
    }
    store64(base.wrapping_add(offset(len.wrapping_add(off))), 0, value);
}

/// `progs/iters.c:1612` to `:1733`, loops bounded by globals and iterator
/// arguments outside the frame: a `bpf_for` loop over the `n` of the global
/// `loop_data` past the check `n > ARRAY_SIZE(loop_data.data)`, summing
/// `loop_data.data[i]`; a `bpf_for` loop up to the global `upper` that calls
/// the local function `nest_1(select_n)`, which reads the current comm or
/// the global `global` through the local function `nest_2`, storing 1 into
/// the global `result` and returning where it answers false, and 2 past the
/// loop; `bpf_iter_num_new`, `bpf_iter_num_next` and `bpf_iter_num_destroy`
/// on the global `global_it`; and seven nested `bpf_for` loops over 0 to 10
/// whose innermost body stores 42 into an uninitialized `char buf[1]` where
/// `bpf_get_prandom_u32()` answers non-zero and prints it. `SEC("raw_tp")`
/// with `__success` (twice), `__failure __msg("R1 expected pointer to an
/// iterator on stack")` (three times) and `__success`: the kernel loads the
/// first two and the last programs and ends the other three. `struct
/// loop_data` holds `data[32]` and `n` as `int`.
const _: () = {
    static mut GLOBAL: u64 = 0;

    /// The `struct { int data[32]; int n; }` of the global `loop_data`.
    #[repr(C)]
    struct LoopData {
        data: [i32; 32],
        n: i32,
    }

    #[inline(never)]
    fn iter_arr_with_actual_elem_count(loop_data: &LoopData) -> u64 {
        let n = loop_data.n;
        let mut sum: i32 = 0;
        if i64::from(n).cast_unsigned() > 32 {
            return 0;
        }
        bpf_for!(i in 0, n => {
            let index = offset(u64::from(i.cast_unsigned()));
            sum = sum.wrapping_add(loop_data.data[index]);
        });
        i64::from(sum).cast_unsigned()
    }

    #[inline(never)]
    fn nest_2(str: *const u8) -> bool {
        if load8(str, 0) == u64::from(b't') {
            return true;
        }
        if load8(str, 1) == u64::from(b'e') {
            return true;
        }
        if load8(str, 2) == u64::from(b's') {
            return true;
        }
        if load8(str, 3) == u64::from(b't') {
            return true;
        }
        false
    }

    #[inline(never)]
    fn nest_1(n: i32) -> bool {
        match n {
            0 => {
                let mut comm = MaybeUninit::<[u8; 16]>::uninit();
                if bpf_get_current_comm(comm.as_mut_ptr().cast(), 16) != 0 {
                    return false;
                }
                nest_2(comm.as_ptr().cast())
            }
            1 => nest_2((&raw const GLOBAL).cast()),
            _ => false,
        }
    }

    #[inline(never)]
    fn iter_subprog_check_stacksafe(
        upper: &u32,
        select_n: &u32,
        result: &mut u32,
    ) -> u64 {
        let mut returned = false;
        bpf_for!(_i in 0, (*upper).cast_signed() => {
            if !nest_1((*select_n).cast_signed()) {
                *result = 1;
                returned = true;
                break;
            }
        });
        if returned {
            return 0;
        }
        *result = 2;
        0
    }

    #[inline(never)]
    fn iter_new_bad_arg(global_it: &mut u64) -> u64 {
        let _r1 = ptr::from_mut(global_it);
        ended();
        0
    }

    #[inline(never)]
    fn iter_next_bad_arg(global_it: &mut u64) -> u64 {
        let _r1 = ptr::from_mut(global_it);
        ended();
        0
    }

    #[inline(never)]
    fn iter_destroy_bad_arg(global_it: &mut u64) -> u64 {
        let _r1 = ptr::from_mut(global_it);
        ended();
        0
    }

    #[inline(never)]
    fn clean_live_states() -> u64 {
        let mut buf = MaybeUninit::<[u8; 1]>::uninit();
        bpf_for!(_i in 0, 10 => {
            bpf_for!(_j in 0, 10 => {
                bpf_for!(_k in 0, 10 => {
                    bpf_for!(_l in 0, 10 => {
                        bpf_for!(_m in 0, 10 => {
                            bpf_for!(_n in 0, 10 => {
                                bpf_for!(_o in 0, 10 => {
                                    if bpf_get_prandom_u32() != 0 {
                                        store8(buf.as_mut_ptr().cast(), 0, 42);
                                    }
                                    let _buf = buf.as_ptr();
                                    printk(b"%s\0");
                                });
                            });
                        });
                    });
                });
            });
        });
        0
    }

    holds!(
        iter_arr_with_actual_elem_count,
        iter_subprog_check_stacksafe,
        clean_live_states,
        => [LinuxSafe, XDP]
    );
    breaks!(
        iter_new_bad_arg,
        iter_next_bad_arg,
        iter_destroy_bad_arg,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters.c:1735` to `:2189`, marks the kernel takes in the middle of
/// a loop under `BPF_F_TEST_STATE_FREQ`: an 8-byte store of 7 at `r10 + r6`,
/// `r6` -32, or -31 where a `bpf_get_prandom_u32()` before the loop
/// matches the first one (`r8`), on the steps where a call inside the loop
/// matches `r8`, past a call of the local function `noop`; the same with a
/// jump into the loop; the same in the local function `loop1(num, iter)`,
/// called with -32 and through `loop1_wrapper(iter)`, which picks -32 or
/// -31; and in the callback `loop_cb4` of `bpf_loop(7, ...)`, which stores
/// 42 at its own `r10` plus the 8 bytes at `ctx - 16` and sets them to -31,
/// both where a call exceeds the 8 bytes at `ctx - 8`; nine bytes at `r10 -
/// 15` to `r10 - 79` stored, then 8-byte stores at `r10 - 16` to `r10 - 80`
/// where a call answers 42, each step; and the callback `loop_cb5`, which
/// stores its index into `small_arr[*ctx]` and 100500 into `*ctx`, under
/// `bpf_loop(1 or 2, ...)`. `SEC("?raw_tp")` and `SEC("raw_tp")` with
/// `__failure __msg("misaligned stack access off -31+0 size 8")` (three
/// times), `__failure __msg("math between fp pointer and register with
/// unbounded min value is not allowed")`, `__success` and `__failure
/// __msg("memory access is {{.*}} and is outside of the object of size
/// 64")`: the kernel loads the fifth program and ends the other five.
const _: () = {
    static mut SMALL_ARR: [i32; 16] = [0; 16];

    #[inline(never)]
    fn noop() -> u64 {
        0
    }

    #[inline(never)]
    fn absent_mark_in_the_middle_state(r8: u32, r0: u32) -> u64 {
        let mut frame = [0_u64; 4];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r10 = base.wrapping_add(32);
        let _r7: u64 = 0;
        let mut r6 = i64::from(-32_i32).cast_unsigned();
        store64(r10, -16, 0);
        bpf_iter_num_new(r10.wrapping_offset(-8), 0, 10);
        if r0 == r8 {
            r6 = i64::from(-31_i32).cast_unsigned();
        }
        loop {
            noop();
            if bpf_iter_num_next(r10.wrapping_offset(-8)).is_null() {
                break;
            }
            if bpf_get_prandom_u32() == r8 {
                frame_store64(base, 32, r6, 7);
            }
        }
        bpf_iter_num_destroy(r10.wrapping_offset(-8));
        0
    }

    #[inline(never)]
    fn absent_mark_in_the_middle_state2(r8: u32, r0: u32, r0_2: u32) -> u64 {
        let mut frame = [0_u64; 4];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r10 = base.wrapping_add(32);
        let _r7: u64 = 0;
        let mut r6 = i64::from(-32_i32).cast_unsigned();
        store64(r10, -16, 0);
        bpf_iter_num_new(r10.wrapping_offset(-8), 0, 10);
        'jump_into_loop: {
            if r0 == r8 {
                r6 = i64::from(-31_i32).cast_unsigned();
                break 'jump_into_loop;
            }
            if r0_2 == r8 {
                break 'jump_into_loop;
            }
        }
        loop {
            if bpf_iter_num_next(r10.wrapping_offset(-8)).is_null() {
                break;
            }
            if bpf_get_prandom_u32() == r8 {
                frame_store64(base, 32, r6, 7);
            }
        }
        bpf_iter_num_destroy(r10.wrapping_offset(-8));
        0
    }

    #[inline(never)]
    fn loop1(num: u64, iter: *mut u8) -> u64 {
        let mut frame = [0_u64; 4];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r6 = num;
        let r7 = iter;
        let r8 = bpf_get_prandom_u32();
        loop {
            if bpf_iter_num_next(r7).is_null() {
                break;
            }
            if bpf_get_prandom_u32() == r8 {
                frame_store64(base, 32, r6, 7);
            }
        }
        0
    }

    #[inline(never)]
    fn loop1_wrapper(iter: *mut u8) -> u64 {
        let mut r6 = i64::from(-32_i32).cast_unsigned();
        let r7 = iter;
        let r8 = bpf_get_prandom_u32();
        if bpf_get_prandom_u32() == r8 {
            r6 = i64::from(-31_i32).cast_unsigned();
        }
        loop1(r6, r7);
        0
    }

    #[inline(never)]
    fn absent_mark_in_the_middle_state3() -> u64 {
        let mut frame = [0_u64; 1];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        bpf_iter_num_new(r10.wrapping_offset(-8), 0, 10);
        loop1(i64::from(-32_i32).cast_unsigned(), r10.wrapping_offset(-8));
        bpf_iter_num_destroy(r10.wrapping_offset(-8));
        bpf_iter_num_new(r10.wrapping_offset(-8), 0, 10);
        loop1_wrapper(r10.wrapping_offset(-8));
        bpf_iter_num_destroy(r10.wrapping_offset(-8));
        0
    }

    #[inline(never)]
    extern "C" fn loop_cb4(_index: u64, ctx: *mut u8) -> i64 {
        let mut frame = [0_u64; 4];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r9 = ctx;
        let r8 = load64(r9, -8);
        let r6 = load64(r9, -16);
        if u64::from(bpf_get_prandom_u32()) > r8 {
            frame_store64(base, 32, r6, 42);
        }
        if u64::from(bpf_get_prandom_u32()) > r8 {
            store64(r9, -16, i64::from(-31_i32).cast_unsigned());
        }
        0
    }

    #[inline(never)]
    fn absent_mark_in_the_middle_state4(r0: u32) -> u64 {
        let mut frame = [0_u64; 2];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let _r8 = r0;
        store64(r10, -8, u64::from(r0));
        store64(r10, -16, i64::from(-32_i32).cast_unsigned());
        bpf_loop(7, loop_cb4, r10, 0);
        0
    }

    /// `maybe_change_stack_slot(off)`: an 8-byte store of the answer of
    /// `bpf_get_prandom_u32()` at `r10 + off` where it stands at 42.
    #[rustc_macro_transparency = "semiopaque"]
    macro maybe_change_stack_slot($r10:ident, $off:expr) {
        let r0 = bpf_get_prandom_u32();
        if r0 == 42 {
            store64($r10, $off, u64::from(r0));
        }
    }

    #[inline(never)]
    fn stack_misc_vs_scalar_in_a_loop() -> u64 {
        let mut frame = [0_u64; 10];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(80);
        store8(r10, -15, 1);
        store8(r10, -23, 1);
        store8(r10, -31, 1);
        store8(r10, -39, 1);
        store8(r10, -47, 1);
        store8(r10, -55, 1);
        store8(r10, -63, 1);
        store8(r10, -71, 1);
        store8(r10, -79, 1);
        bpf_iter_num_new(r10.wrapping_offset(-8), 0, 10);
        loop {
            if bpf_iter_num_next(r10.wrapping_offset(-8)).is_null() {
                break;
            }
            maybe_change_stack_slot!(r10, -16);
            maybe_change_stack_slot!(r10, -24);
            maybe_change_stack_slot!(r10, -32);
            maybe_change_stack_slot!(r10, -40);
            maybe_change_stack_slot!(r10, -48);
            maybe_change_stack_slot!(r10, -56);
            maybe_change_stack_slot!(r10, -64);
            maybe_change_stack_slot!(r10, -72);
            maybe_change_stack_slot!(r10, -80);
        }
        bpf_iter_num_destroy(r10.wrapping_offset(-8));
        0
    }

    #[inline(never)]
    extern "C" fn loop_cb5(i: u64, ctx: *mut u8) -> i64 {
        let small_arr = &raw mut SMALL_ARR;
        let index = offset(load64(ctx, 0));
        // SAFETY: `small_arr` names the global `small_arr` of the program,
        // which the callback writes alone.
        unsafe { (*small_arr)[index] = low32(i).cast_signed() };
        store64(ctx, 0, 100500);
        0
    }

    #[inline(never)]
    fn loop_counter_precision_2nd_iter(r0: u32) -> u64 {
        let mut frame = [0_u64; 1];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        store64(r10, -8, 0);
        let r1: u32 = if r0 == 42 { 2 } else { 1 };
        bpf_loop(r1, loop_cb5, r10.wrapping_offset(-8), 0);
        0
    }

    holds!(stack_misc_vs_scalar_in_a_loop => [LinuxSafe, XDP]);
    breaks!(
        absent_mark_in_the_middle_state,
        absent_mark_in_the_middle_state2,
        absent_mark_in_the_middle_state3,
        absent_mark_in_the_middle_state4,
        loop_counter_precision_2nd_iter,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters_looping.c:17` to `:216`, single steps and loops of a
/// `bpf_iter_num` iterator over 0 to 1000 or 0 to 10: `bpf_repeat(0)`; the
/// first number loaded past its null check, or before its null check, or as 8
/// bytes; the numbers summed in `r6` under `BPF_F_TEST_STATE_FREQ`; and a
/// `socket` program calling the local function
/// `iterator_with_diff_stack_depth(x)` twice, first with 0 and then with 42,
/// which stores 8 bytes of 0 at `r10 - 128` where `x` misses 42 and steps an
/// iterator to its end. `SEC("?raw_tp")` and `SEC("socket")` with
/// `__success` (twice), `__failure __msg("R0 invalid mem access 'scalar'")`,
/// `__failure __msg("invalid access to memory, mem_size=4 off=0 size=8")
/// __msg("R0 min value is outside of the allowed memory range")`, `__success
/// __log_level(2)` and `__success`: the kernel loads the first two and the
/// last two programs and ends the other two.
const _: () = {
    #[inline(never)]
    fn force_clang_to_emit_btf_for_externs() -> u64 {
        repeat!(0 => {});
        0
    }

    #[inline(never)]
    fn consume_first_item_only() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        let r0 = bpf_iter_num_next(iter);
        if !r0.is_null() {
            let _r0 = load32(r0, 0);
        }
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn missing_null_check_fail() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        let r0 = bpf_iter_num_next(iter);
        let _r1 = load32(r0, 0);
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn wrong_sized_read_fail() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        let r0 = bpf_iter_num_next(iter);
        if !r0.is_null() {
            let _r0 = load64(r0, 0);
        }
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn simplest_loop() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        let mut r6: u64 = 0;
        bpf_iter_num_new(iter, 0, 10);
        loop {
            let r0 = bpf_iter_num_next(iter);
            if r0.is_null() {
                break;
            }
            r6 = r6.wrapping_add(load32(r0, 0));
        }
        bpf_iter_num_destroy(iter);
        let _r6 = r6;
        0
    }

    #[inline(never)]
    fn iterator_with_diff_stack_depth(x: i32) {
        let mut frame = [0_u64; 16];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        if x != 42 {
            store64(r10, -128, 0);
        }
        bpf_iter_num_new(iter, 0, 10);
        while !bpf_iter_num_next(iter).is_null() {}
        bpf_iter_num_destroy(iter);
    }

    #[inline(never)]
    fn widening_stack_size_bug() -> u64 {
        let mut r6: u64 = 0;
        let mut r1: u64 = 0;
        loop {
            iterator_with_diff_stack_depth(low32(r1).cast_signed());
            r1 = 42;
            r6 += 1;
            if r6 >= 2 {
                break;
            }
        }
        0
    }

    holds!(
        force_clang_to_emit_btf_for_externs,
        consume_first_item_only,
        simplest_loop,
        widening_stack_size_bug,
        => [LinuxSafe, XDP]
    );
    breaks!(
        missing_null_check_fail,
        wrong_sized_read_fail,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters_state_safety.c:17` to `:448`, the state of a
/// `bpf_iter_num` iterator slot over 0 to 1000: `bpf_repeat(0)`; a create
/// and a destroy; a destroy of `r10` itself; a create kept at `exit`; a destroy
/// of a fresh slot; the answer of the create stored over the first 8
/// bytes of the slot, then a destroy or a return; `bpf_probe_read_kernel` of 1
/// byte into the slot at offset 7, then a destroy; a create kept in the
/// local function `subprog_with_iter`; two create and destroy pairs on one
/// slot; a create twice; a destroy twice; a step on a fresh slot; a step past
/// the destroy; the 8 bytes of the slot at `r10 - 24` and the 8 bytes past
/// it loaded and the larger returned; and, under `BPF_F_TEST_STATE_FREQ`, a
/// fork on two `bpf_get_prandom_u32()` answers whose second path creates an
/// iterator in the slot and spills `r6` over it, the first spilling `r6`
/// alone. `SEC("?raw_tp")` with `__success` (twice), `__failure` and
/// `__msg("cannot pass in iter at an offset=0")`, `__msg("Unreleased
/// reference id=1")`, `__msg("expected an initialized iter_num as R1")`
/// (twice), `__msg("Unreleased reference id=1")`, `__msg("expected an
/// initialized iter_num as R1")`, `__msg("returning from callee:")
/// __msg("Unreleased reference id=1")`, `__success`, `__msg("expected
/// uninitialized iter_num as R1")`, `__msg("expected an initialized iter_num
/// as R1")` (three times), `__msg("invalid read from stack")` and
/// `__msg("Unreleased reference")`: the kernel loads the first two and the
/// tenth programs and ends the other thirteen.
const _: () = {
    #[inline(never)]
    fn force_clang_to_emit_btf_for_externs() -> u64 {
        repeat!(0 => {});
        0
    }

    #[inline(never)]
    fn create_and_destroy() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn destroy_fp0_fail() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        ended();
        0
    }

    #[inline(never)]
    fn create_and_forget_to_destroy_fail() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        0
    }

    #[inline(never)]
    fn destroy_without_creating_fail() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn compromise_iter_w_direct_write_fail() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        let r0 = bpf_iter_num_new(iter, 0, 1000);
        store64(iter, 0, i64::from(r0).cast_unsigned());
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn compromise_iter_w_direct_write_and_skip_destroy_fail() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        let r0 = bpf_iter_num_new(iter, 0, 1000);
        store64(iter, 0, i64::from(r0).cast_unsigned());
        0
    }

    #[inline(never)]
    fn compromise_iter_w_helper_write_fail() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        bpf_probe_read_kernel(iter.wrapping_add(7), 1, ptr::null());
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn subprog_with_iter() {
        let mut iter = MaybeUninit::<u64>::uninit();
        bpf_iter_num_new(iter.as_mut_ptr().cast(), 0, 1);
    }

    #[inline(never)]
    fn leak_iter_from_subprog_fail() -> u64 {
        subprog_with_iter();
        0
    }

    #[inline(never)]
    fn valid_stack_reuse() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_destroy(iter);
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn double_create_fail() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn double_destroy_fail() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_destroy(iter);
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn next_without_new_fail() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_next(iter);
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn next_after_destroy_fail() -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_destroy(iter);
        bpf_iter_num_next(iter);
        0
    }

    #[inline(never)]
    fn read_from_iter_slot_fail() -> u64 {
        let mut frame = [0_u64; 3];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let r6 = r10.wrapping_offset(-24);
        bpf_iter_num_new(r6, 0, 1000);
        let r7 = ended();
        let r8 = load64(r6, 8);
        bpf_iter_num_destroy(r6);
        if r7 > r8 { r7 } else { r8 }
    }

    #[inline(never)]
    fn stacksafe_should_not_conflate_stack_spill_and_iter(
        r6: u32,
        r7: u32,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        let r6 = u64::from(r6);
        let r7 = u64::from(r7);
        if r6 > r7 {
            bpf_iter_num_new(iter, 0, 1000);
            store64(iter, 0, r6);
        } else {
            store64(iter, 0, r6);
        }
        store64(iter, 0, r6);
        0
    }

    holds!(
        force_clang_to_emit_btf_for_externs,
        create_and_destroy,
        valid_stack_reuse,
        => [LinuxSafe, XDP]
    );
    breaks!(
        destroy_fp0_fail,
        create_and_forget_to_destroy_fail,
        destroy_without_creating_fail,
        compromise_iter_w_direct_write_fail,
        compromise_iter_w_direct_write_and_skip_destroy_fail,
        compromise_iter_w_helper_write_fail,
        leak_iter_from_subprog_fail,
        double_create_fail,
        double_destroy_fail,
        next_without_new_fail,
        next_after_destroy_fail,
        read_from_iter_slot_fail,
        stacksafe_should_not_conflate_stack_spill_and_iter,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters_task_failure.c:17` to `:151`, the RCU regions of the task
/// and cgroup iterators of sleepable `fentry.s` programs: `bpf_for_each(task,
/// pos, NULL, BPF_TASK_ITER_ALL_PROCS)` outside an RCU region, and with the
/// region closed and opened again inside the loop; `bpf_for_each(css, pos,
/// root_css, BPF_CGROUP_ITER_DESCENDANTS_POST)` over the `self` of the
/// cgroup `bpf_cgroup_from_id(bpf_get_current_cgroup_id())` answers, the
/// same two ways; a task iterator under `BPF_F_TEST_STATE_FREQ` whose
/// `bpf_iter_task_next` follows, on the path where `bpf_get_prandom_u32()`
/// answers 0, a close and an open of the region; and `bpf_for_each(css_task,
/// task, css, CSS_TASK_ITER_PROCS)` in a plain `fentry` program.
/// `SEC("?fentry.s/" SYS_PREFIX "sys_getpgid")` with `__failure` and
/// `__msg("kernel func bpf_iter_task_new requires RCU critical section
/// protection")`, `__msg("kernel func bpf_iter_css_new requires RCU critical
/// section protection")`, `__msg("expected an RCU CS when using
/// bpf_iter_task_next")` (twice), `__msg("expected an RCU CS when using
/// bpf_iter_css_next")`, and `SEC("?fentry/" SYS_PREFIX "sys_getpgid")
/// __failure __msg("css_task_iter is only allowed in bpf_lsm, bpf_iter and
/// sleepable progs")`: the kernel ends the six loads.
const _: () = {
    #[inline(never)]
    fn iter_tasks_without_lock() -> u64 {
        let mut it = MaybeUninit::<[u64; 3]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_task_new(it, ptr::null(), 0);
        while !bpf_iter_task_next(it).is_null() {}
        bpf_iter_task_destroy(it);
        0
    }

    #[inline(never)]
    fn iter_css_without_lock(cg_id: u64) -> u64 {
        let cgrp = bpf_cgroup_from_id(cg_id);
        if cgrp.is_null() {
            return 0;
        }
        let root_css = cgrp;
        let mut it = MaybeUninit::<[u64; 3]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_css_new(it, root_css, 3);
        while !bpf_iter_css_next(it).is_null() {}
        bpf_iter_css_destroy(it);
        bpf_cgroup_release(cgrp);
        0
    }

    #[inline(never)]
    fn iter_tasks_lock_and_unlock() -> u64 {
        bpf_rcu_read_lock();
        let mut it = MaybeUninit::<[u64; 3]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_task_new(it, ptr::null(), 0);
        while !bpf_iter_task_next(it).is_null() {
            bpf_rcu_read_unlock();
            bpf_rcu_read_lock();
        }
        bpf_iter_task_destroy(it);
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn iter_tasks_rcu_state_pruning(r0: u32) -> u64 {
        let mut it = MaybeUninit::<[u64; 3]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_rcu_read_lock();
        bpf_iter_task_new(it, ptr::null(), 0);
        if r0 == 0 {
            bpf_rcu_read_unlock();
            bpf_rcu_read_lock();
        } else {
            bpf_rcu_read_lock();
            bpf_rcu_read_unlock();
        }
        bpf_iter_task_next(it);
        bpf_iter_task_destroy(it);
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn iter_css_lock_and_unlock(cg_id: u64) -> u64 {
        let cgrp = bpf_cgroup_from_id(cg_id);
        if cgrp.is_null() {
            return 0;
        }
        let root_css = cgrp;
        bpf_rcu_read_lock();
        let mut it = MaybeUninit::<[u64; 3]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_css_new(it, root_css, 3);
        while !bpf_iter_css_next(it).is_null() {
            bpf_rcu_read_unlock();
            bpf_rcu_read_lock();
        }
        bpf_iter_css_destroy(it);
        bpf_rcu_read_unlock();
        bpf_cgroup_release(cgrp);
        0
    }

    #[inline(never)]
    fn iter_css_task_for_each(cg_id: u64) -> u64 {
        let cgrp = bpf_cgroup_from_id(cg_id);
        if cgrp.is_null() {
            return 0;
        }
        let _css = cgrp;
        ended();
        bpf_cgroup_release(cgrp);
        0
    }

    breaks!(
        iter_tasks_without_lock,
        iter_css_without_lock,
        iter_tasks_lock_and_unlock,
        iter_tasks_rcu_state_pruning,
        iter_css_lock_and_unlock,
        iter_css_task_for_each,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters_testmod.c:11` to `:171`, the pointers iterators and
/// `bpf_testmod` kfuncs answer: the memory area `bpf_iter_task_vma_next`
/// answers for the current task, handed to `bpf_kfunc_trusted_vma_test`
/// past its null check and before it; the task `bpf_iter_task_next`
/// answers, handed to `bpf_kfunc_rcu_task_test` past its null check and before
/// it, and to `bpf_kfunc_trusted_task_test`; the number `bpf_iter_num_next`
/// answers, handed to `bpf_kfunc_trusted_num_test`; and, in sleepable programs,
/// the `pid` of `bpf_kfunc_ret_rcu_test()` and the first 4 bytes of
/// `bpf_kfunc_ret_rcu_test_nostruct(4)` loaded outside an RCU region, and both
/// answers handed to `bpf_this_cpu_ptr` inside one. `SEC("raw_tp/sys_enter")`
/// with `__success`, `__failure __msg("Possibly NULL pointer passed to trusted
/// R1")`, `__success`, `__failure __msg("Possibly NULL pointer passed to
/// trusted R1")`, `__failure __msg("R1 must be referenced or trusted")` and
/// `__failure __msg("R1 cannot write into rdonly_mem")`, and `SEC("?fentry.s/"
/// SYS_PREFIX "sys_getpgid")` with `__failure` and `__msg("kernel func
/// bpf_kfunc_ret_rcu_test requires RCU critical section protection")`,
/// `__msg("R1 type=rcu_ptr_or_null_ expected=")`, `__msg("kernel func
/// bpf_kfunc_ret_rcu_test_nostruct requires RCU critical section
/// protection")` and `__msg("R1 type=rdonly_rcu_mem_or_null expected=")`:
/// the kernel loads the first and the third programs and ends the other
/// eight.
const _: () = {
    #[inline(never)]
    fn iter_next_trusted() -> u64 {
        let cur_task = bpf_get_current_task_btf();
        let mut vma_it = MaybeUninit::<u64>::uninit();
        let vma_it = vma_it.as_mut_ptr().cast::<u8>();
        bpf_iter_task_vma_new(vma_it, cur_task, 0);
        let vma_ptr = bpf_iter_task_vma_next(vma_it);
        if !vma_ptr.is_null() {
            bpf_kfunc_trusted_vma_test(vma_ptr);
        }
        bpf_iter_task_vma_destroy(vma_it);
        0
    }

    #[inline(never)]
    fn iter_next_trusted_or_null() -> u64 {
        let cur_task = bpf_get_current_task_btf();
        let mut vma_it = MaybeUninit::<u64>::uninit();
        let vma_it = vma_it.as_mut_ptr().cast::<u8>();
        bpf_iter_task_vma_new(vma_it, cur_task, 0);
        let vma_ptr = bpf_iter_task_vma_next(vma_it);
        bpf_kfunc_trusted_vma_test(vma_ptr);
        bpf_iter_task_vma_destroy(vma_it);
        0
    }

    #[inline(never)]
    fn iter_next_rcu() -> u64 {
        let cur_task = bpf_get_current_task_btf();
        let mut task_it = MaybeUninit::<[u64; 3]>::uninit();
        let task_it = task_it.as_mut_ptr().cast::<u8>();
        bpf_iter_task_new(task_it, ptr::from_ref(cur_task), 0);
        let task_ptr = bpf_iter_task_next(task_it);
        if !task_ptr.is_null() {
            bpf_kfunc_rcu_task_test(task_ptr);
        }
        bpf_iter_task_destroy(task_it);
        0
    }

    #[inline(never)]
    fn iter_next_rcu_or_null() -> u64 {
        let cur_task = bpf_get_current_task_btf();
        let mut task_it = MaybeUninit::<[u64; 3]>::uninit();
        let task_it = task_it.as_mut_ptr().cast::<u8>();
        bpf_iter_task_new(task_it, ptr::from_ref(cur_task), 0);
        let task_ptr = bpf_iter_task_next(task_it);
        bpf_kfunc_rcu_task_test(task_ptr);
        bpf_iter_task_destroy(task_it);
        0
    }

    #[inline(never)]
    fn iter_next_rcu_not_trusted() -> u64 {
        let cur_task = bpf_get_current_task_btf();
        let mut task_it = MaybeUninit::<[u64; 3]>::uninit();
        let task_it = task_it.as_mut_ptr().cast::<u8>();
        bpf_iter_task_new(task_it, ptr::from_ref(cur_task), 0);
        let task_ptr = bpf_iter_task_next(task_it);
        if !task_ptr.is_null() {
            ended();
        }
        bpf_iter_task_destroy(task_it);
        0
    }

    #[inline(never)]
    fn iter_next_ptr_mem_not_trusted() -> u64 {
        let mut num_it = MaybeUninit::<u64>::uninit();
        let num_it = num_it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(num_it, 0, 10);
        let num_ptr = bpf_iter_num_next(num_it);
        if !num_ptr.is_null() {
            ended();
        }
        bpf_iter_num_destroy(num_it);
        0
    }

    #[inline(never)]
    fn iter_ret_rcu_test_protected() -> u64 {
        let p = bpf_kfunc_ret_rcu_test();
        load32(p.cast(), 0)
    }

    #[inline(never)]
    fn iter_ret_rcu_test_type() -> u64 {
        bpf_rcu_read_lock();
        let _p = bpf_kfunc_ret_rcu_test();
        ended();
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn iter_ret_rcu_test_protected_nostruct() -> u64 {
        let p = bpf_kfunc_ret_rcu_test_nostruct(4);
        load32(p, 0)
    }

    #[inline(never)]
    fn iter_ret_rcu_test_type_nostruct() -> u64 {
        bpf_rcu_read_lock();
        let _p = bpf_kfunc_ret_rcu_test_nostruct(4);
        ended();
        bpf_rcu_read_unlock();
        0
    }

    holds!(iter_next_trusted, iter_next_rcu, => [LinuxSafe, XDP]);
    breaks!(
        iter_next_trusted_or_null,
        iter_next_rcu_or_null,
        iter_next_rcu_not_trusted,
        iter_next_ptr_mem_not_trusted,
        iter_ret_rcu_test_protected,
        iter_ret_rcu_test_type,
        iter_ret_rcu_test_protected_nostruct,
        iter_ret_rcu_test_type_nostruct,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters_testmod_seq.c:18` to `:127`, the `bpf_iter_testmod_seq`
/// iterator of 16 bytes: `bpf_for_each(testmod_seq, i, 1000, 0)`, `(1000,
/// 1000)` and `(10, 2000000)`, the last broken past 1000000 steps counted
/// from the global `zero`, each sum stored in a global; and
/// `bpf_iter_testmod_seq_value(0, &it)` before any create, past the
/// destroy, and between the loop over `(100, 100)` and the destroy, its
/// answer multiplying the sum. `SEC("raw_tp/sys_enter") __success
/// __log_level(2)` with
/// `__msg("fp-16=iter_testmod_seq(id=1,state=active,depth=0)")
/// __msg("fp-16=iter_testmod_seq(id=1,state=drained,depth=0)") __msg("call
/// bpf_iter_testmod_seq_destroy")` (three times), `SEC("?raw_tp")
/// __failure __msg("expected an initialized iter_testmod_seq as R2")` (twice)
/// and `SEC("?socket") __success __retval(1000000)`: the kernel loads the
/// first three and the last programs and ends the other two.
const _: () = {
    /// `bpf_for_each(testmod_seq, i, value, cnt) body`.
    #[rustc_macro_transparency = "semiopaque"]
    macro for_each_seq($i:ident in $value:expr, $cnt:expr => $body:block) {{
        let mut it = MaybeUninit::<[u64; 2]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_testmod_seq_new(it, $value, $cnt);
        loop {
            let $i = bpf_iter_testmod_seq_next(it);
            if $i.is_null() {
                break;
            }
            $body
        }
        bpf_iter_testmod_seq_destroy(it);
    }}

    #[inline(never)]
    fn testmod_seq_empty(res_empty: &mut i64) -> u64 {
        let mut sum: i64 = 0;
        for_each_seq!(i in 1000, 0 => {
            sum = sum.wrapping_add(load64(i, 0).cast_signed());
        });
        *res_empty = 1_i64.wrapping_add(sum);
        0
    }

    #[inline(never)]
    fn testmod_seq_full(res_full: &mut i64) -> u64 {
        let mut sum: i64 = 0;
        for_each_seq!(i in 1000, 1000 => {
            sum = sum.wrapping_add(load64(i, 0).cast_signed());
        });
        *res_full = sum;
        0
    }

    #[inline(never)]
    fn testmod_seq_truncated(zero: &i32, res_truncated: &mut i64) -> u64 {
        let mut sum: i64 = 0;
        let mut cnt = *zero;
        for_each_seq!(i in 10, 2000000 => {
            sum = sum.wrapping_add(load64(i, 0).cast_signed());
            cnt = cnt.wrapping_add(1);
            if cnt >= 1000000 {
                break;
            }
        });
        *res_truncated = sum;
        0
    }

    #[inline(never)]
    fn testmod_seq_getter_before_bad() -> u64 {
        let mut it = MaybeUninit::<[u64; 2]>::uninit();
        bpf_iter_testmod_seq_value(0, it.as_mut_ptr().cast()).cast_unsigned()
    }

    #[inline(never)]
    fn testmod_seq_getter_after_bad() -> u64 {
        let mut it = MaybeUninit::<[u64; 2]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        let mut sum: i64 = 0;
        bpf_iter_testmod_seq_new(it, 100, 100);
        loop {
            let v = bpf_iter_testmod_seq_next(it);
            if v.is_null() {
                break;
            }
            sum = sum.wrapping_add(load64(v, 0).cast_signed());
        }
        bpf_iter_testmod_seq_destroy(it);
        sum.wrapping_add(bpf_iter_testmod_seq_value(0, it))
            .cast_unsigned()
    }

    #[inline(never)]
    fn testmod_seq_getter_good() -> u64 {
        let mut it = MaybeUninit::<[u64; 2]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        let mut sum: i64 = 0;
        bpf_iter_testmod_seq_new(it, 100, 100);
        loop {
            let v = bpf_iter_testmod_seq_next(it);
            if v.is_null() {
                break;
            }
            sum = sum.wrapping_add(load64(v, 0).cast_signed());
        }
        sum = sum.wrapping_mul(bpf_iter_testmod_seq_value(0, it));
        bpf_iter_testmod_seq_destroy(it);
        sum.cast_unsigned()
    }

    holds!(
        testmod_seq_empty,
        testmod_seq_full,
        testmod_seq_truncated,
        testmod_seq_getter_good,
        => [LinuxSafe, XDP]
    );
    breaks!(
        testmod_seq_getter_before_bad,
        testmod_seq_getter_after_bad,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iter_buf_null_fail.c:11` to `:39` and
/// `progs/verifier_ptr_to_buf.c:7`, the nullable buffers of an
/// `iter/bpf_map_elem` program, whose context `struct
/// bpf_iter__bpf_map_elem` holds `meta` 0, `map` 8, `key` 16 and `value`
/// 24: 4 bytes of `ctx->key` loaded before and past its null check; and,
/// past the null check of `ctx->value`, 8 bytes loaded 8 bytes before it.
/// `__failure __msg("invalid mem access")`, `__success` and `__failure
/// __msg("invalid negative rdwr buffer offset")` ("PTR_TO_BUF: reject
/// negative const offset"): the kernel loads the second program and ends
/// the other two.
const _: () = {
    #[inline(never)]
    fn iter_buf_null_deref(ctx: &[u8; 32]) -> u64 {
        let key = load_kptr(ctx.as_ptr(), 16);
        let _v = load32(key, 0);
        0
    }

    #[inline(never)]
    fn iter_buf_null_check_ok(ctx: &[u8; 32]) -> u64 {
        let key = load_kptr(ctx.as_ptr(), 16);
        if key.is_null() {
            return 0;
        }
        let _v = load32(key, 0);
        0
    }

    #[inline(never)]
    fn ptr_to_buf_reject_negative_const_offset(ctx: &[u8; 32]) -> u64 {
        let r0: u64 = 0;
        let mut r2 = load_kptr(ctx.as_ptr(), 24);
        if r2.is_null() {
            return r0;
        }
        r2 = r2.wrapping_offset(-8);
        load64(r2, 0)
    }

    holds!(iter_buf_null_check_ok => [LinuxSafe, XDP]);
    breaks!(
        iter_buf_null_deref,
        ptr_to_buf_reject_negative_const_offset,
        => [LinuxSafe, XDP]
    );
};
