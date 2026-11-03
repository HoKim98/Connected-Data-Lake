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
//! - `progs/bpf_iter_test_kern3.c` and `progs/bpf_iter_test_kern6.c`, with the
//!   verdicts `prog_tests/bpf_iter.c` states on their `__open_and_load`:
//!   `dump_task`, `dump_bpf_hash_map`.
//! - `progs/iters_num.c`, with the verdict `prog_tests/iters.c` states on its
//!   `__open_and_load`: `num_empty_zero`, `num_empty_int_min`,
//!   `num_empty_int_max`, `num_empty_minus_one`, `num_simple_sum`,
//!   `num_neg_sum`, `num_very_neg_sum`, `num_very_big_sum`, `num_neg_pos_sum`,
//!   `num_invalid_range`, `num_max_range`, `num_e2big_range`,
//!   `num_succ_elem_cnt`, `num_overfetched_elem_cnt`, `num_fail_elem_cnt`.
//! - `progs/iters_task.c`, `progs/iters_task_vma.c` and `progs/iters_css.c`,
//!   with the verdicts `prog_tests/iters.c` states on their `__open_and_load`:
//!   `iter_task_for_each_sleep`, `iter_task_vma_for_each`, `iter_css_for_each`.
//! - The `iter/*` objects of `prog_tests/bpf_iter.c`, with the verdicts it
//!   states on their `__open_and_load` or `__load` and on the attach of each
//!   program to a map: `progs/bpf_iter_test_kern1.c` and
//!   `progs/bpf_iter_test_kern2.c` (`dump_task` of
//!   `progs/bpf_iter_test_kern_common.h`), `progs/bpf_iter_test_kern4.c`
//!   (`dump_bpf_map`), `progs/bpf_iter_test_kern5.c` (`dump_bpf_hash_map`,
//!   loaded, and its attach to `hashmap1`), `progs/bpf_iter_bpf_map.c`
//!   (`dump_bpf_map`), `progs/bpf_iter_bpf_link.c` (`dump_bpf_link`),
//!   `progs/bpf_iter_map_elem.c` (`dump_bpf_map_values`, with the verdict
//!   `prog_tests/bpftool_maps_access.c` states on its `iter pin` through
//!   `bpftool`, "iterate on map values"), `progs/bpf_iter_bpf_hash_map.c`
//!   (`dump_bpf_hash_map`, loaded, and its attaches to `hashmap1`, `hashmap2`
//!   and `hashmap3`; `sleepable_dummy_dump`, loaded, and its attach to
//!   `hashmap1`), `progs/bpf_iter_bpf_array_map.c` (`dump_bpf_array_map`),
//!   `progs/bpf_iter_bpf_percpu_array_map.c` (`dump_bpf_percpu_array_map`),
//!   `progs/bpf_iter_bpf_percpu_hash_map.c` (`dump_bpf_percpu_hash_map`),
//!   `progs/bpf_iter_bpf_rhash_map.c` (`dump_bpf_rhash_map`, with the verdict
//!   `prog_tests/rhash.c` states), `progs/bpf_iter_ipv6_route.c`
//!   (`dump_ipv6_route`), `progs/bpf_iter_netlink.c` (`dump_netlink`),
//!   `progs/bpf_iter_tasks.c` (`dump_task`, `dump_task_sleepable`),
//!   `progs/bpf_iter_task_stack.c` (`dump_task_stack`, `get_task_user_stacks`),
//!   `progs/bpf_iter_task_file.c` (`dump_task_file`),
//!   `progs/bpf_iter_task_btf.c` (`dump_task_struct`),
//!   `progs/bpf_iter_task_vmas.c` (`proc_maps`), `progs/bpf_iter_vma_offset.c`
//!   (`get_vma_offset`), `progs/bpf_iter_ksym.c` (`dump_ksym`),
//!   `progs/bpf_iter_bpf_sk_storage_helpers.c` (`delete_bpf_sk_storage_map`,
//!   `fill_socket_owner`, `negate_socket_local_storage`),
//!   `progs/bpf_iter_bpf_sk_storage_map.c` (`rw_bpf_sk_storage_map`,
//!   `oob_write_bpf_sk_storage_map`, loaded, and its attach to `sk_stg_map`),
//!   `progs/bpf_iter_sockmap.c` (`copy`, with the verdict
//!   `prog_tests/sockmap_basic.c` states too), `progs/bpf_iter_tcp4.c`
//!   (`dump_tcp4`), `progs/bpf_iter_tcp6.c` (`dump_tcp6`),
//!   `progs/bpf_iter_udp4.c` (`dump_udp4`), `progs/bpf_iter_udp6.c`
//!   (`dump_udp6`), `progs/bpf_iter_unix.c` (`dump_unix`).
//! - `progs/bpf_iter_setsockopt.c`, with the verdict
//!   `prog_tests/bpf_iter_setsockopt.c` states on its `__open_and_load`:
//!   `change_tcp_cc`.
//! - `progs/bpf_iter_setsockopt_unix.c`, with the verdict
//!   `prog_tests/bpf_iter_setsockopt_unix.c` states on its `__open_and_load`:
//!   `change_sndbuf`.
//! - `progs/cgroup_iter.c`, with the verdict `prog_tests/cgroup_iter.c` states
//!   on its `__open_and_load`: `cgroup_id_printer`.
//! - `progs/cgroup_iter_memcg.c`, with the verdict
//!   `prog_tests/cgroup_iter_memcg.c` states on its `__open_and_load`:
//!   `cgroup_memcg_query`.
//! - `progs/kmem_cache_iter.c`, with the verdict `prog_tests/kmem_cache_iter.c`
//!   states on its `__open_and_load`: `slab_info_collector`,
//!   `check_task_struct`, `open_coded_iter`.
//! - `progs/dmabuf_iter.c`, with the verdict `prog_tests/dmabuf_iter.c` states
//!   on its `__open_and_load`: `dmabuf_collector`, `iter_dmabuf_for_each`.
//! - `progs/iters_css_task.c`, with the verdicts `prog_tests/iters.c` and
//!   `prog_tests/cgroup_iter.c` state on its loads: `iter_css_task_for_each`,
//!   `cgroup_id_printer`.
//! - `progs/sock_iter_batch.c`, with the verdicts
//!   `prog_tests/sock_iter_batch.c` states on its loads: `iter_tcp_soreuse`,
//!   `iter_tcp_destroy`, `iter_udp_soreuse`.
//! - `progs/map_percpu_stats.c`, with the verdict
//!   `map_tests/map_percpu_stats.c` states on `map_percpu_stats__load`:
//!   `dump_bpf_map`.
//!
//! The context of an `iter/*` program reads as its parts: `ctx->meta->seq`
//! as the raw pointer argument `seq`, `ctx->meta->seq_num` as the `u64`
//! argument `seq_num`, and each object pointer of the context, which the
//! kernel types as null or the object (null on the last call of an
//! iteration), as an argument: a task as `Option<&kernel::TaskStruct>`, the key
//! and the value of a map element as an `Option` of the bytes of the key or
//! value size of the map the program attaches to (the per-CPU value as a slice
//! of 8-byte slots, one per possible CPU, whose length `num_cpus` holds, the
//! count the loader writes from `bpf_num_possible_cpus()`), and every other
//! object as a raw pointer checked with `is_null`, whose fields read through
//! the probe loads at their x86-64 BTF offsets. `BPF_SEQ_PRINTF(seq, fmt,
//! args...)` reads as [`seq_printf`] on the format with its terminating zero
//! and the arguments widened to 8 bytes. A program the kernel loads and then
//! ends at `bpf_iter_attach_map`, where the bytes it reaches of the key or
//! value (`max_rdonly_access`, `max_rdwr_access`) pass the key or value size
//! of the map, takes the contrary sense for that attach, one body per map
//! under the name `<program>_<map>`; an attach the kernel ends for the kind
//! of the program alone (a sleepable program on a map without
//! `BPF_ITER_RESCHED`) reads as a body of [`ended`] alone under that name.
//! The load of such a program, which the kernel admits before any attach
//! bounds its buffers, reads its key and value as raw pointers checked with
//! `is_null`.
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
    bpf_iter_num_new(
        it,
        i64::from($start).cast_unsigned(),
        i64::from($end).cast_unsigned(),
    );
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
    bpf_iter_num_new(
        it,
        i64::from($start).cast_unsigned(),
        i64::from($end).cast_unsigned(),
    );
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
    bpf_iter_num_new(it, 0, i64::from($n).cast_unsigned());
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
    bpf_iter_bits_new(it, $ptr, <u64 as From<u32>>::from($nr_words));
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
    bpf_trace_printk(
        fmt.as_ptr(),
        u64::from(u32::try_from(fmt.len()).unwrap_or(0)),
    );
}

/// `progs/verifier_bits_iter.c:20` to `:53`, the state of a `bpf_iter_bits`
/// iterator: an iterator over the 1 word of a local, stepped once and kept
/// at `exit` in an `iter.s/cgroup` program; and a zeroed iterator handed to
/// `bpf_iter_bits_next` and to `bpf_iter_bits_destroy`. `__failure` with
/// `__msg("Unreleased reference")` and `__msg("expected an initialized
/// iter_bits as R1")` (twice): the kernel ends the three loads.
const _: () = {
    #[inline(never)]
    fn no_destroy(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Cgroup,
        >,
    ) -> u64 {
        sleepable();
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
    fn next_uninit(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Cgroup,
        >,
    ) -> u64 {
        let mut it = [0_u64; 2];
        bpf_iter_bits_next(it.as_mut_ptr().cast());
        0
    }

    #[inline(never)]
    fn destroy_uninit(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Cgroup,
        >,
    ) -> u64 {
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
    fn null_pointer(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let mut iter = MaybeUninit::<[u64; 2]>::uninit();
        let mut nr: i32 = 0;
        let err =
            low32(bpf_iter_bits_new(iter.as_mut_ptr().cast(), ptr::null(), 1))
                .cast_signed();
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
    fn bits_copy(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let data: u64 = 0xf7310;
        let mut nr: i32 = 0;
        for_each_bits!(_bit in ptr::from_ref(&data).cast(), 1 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn bits_memalloc(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let data = [0xf0f0_f0f0_f0f0_f0f0_u64; 2];
        let mut nr: i32 = 0;
        for_each_bits!(_bit in data.as_ptr().cast(), 2 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn bit_index(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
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
    fn bits_too_big(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let data = [u64::MAX; 4];
        let mut nr: i32 = 0;
        for_each_bits!(_bit in data.as_ptr().cast(), 512 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn fewer_words(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let data: [u64; 2] = [0x1, 0xff];
        let mut nr: i32 = 0;
        for_each_bits!(_bit in data.as_ptr().cast(), 1 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn zero_words(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let data: [u64; 2] = [0x1, 0xff];
        let mut nr: i32 = 0;
        for_each_bits!(_bit in data.as_ptr().cast(), 0 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn huge_words(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let data: [u64; 8] = [0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1];
        let mut nr: i32 = 0;
        for_each_bits!(_bit in data.as_ptr().cast(), 67108865 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn max_words(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        bits_array: &mut [u64; 511],
    ) -> u64 {
        sleepable();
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
    fn bad_words(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let bad_addr = ptr::with_exposed_provenance::<u8>(offset(
            i64::from(-4095_i32).cast_unsigned(),
        ));
        let mut iter = MaybeUninit::<[u64; 2]>::uninit();
        let err =
            low32(bpf_iter_bits_new(iter.as_mut_ptr().cast(), bad_addr, 1))
                .cast_signed();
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
        let err =
            low32(bpf_iter_bits_new(iter.as_mut_ptr().cast(), bad_addr, 4))
                .cast_signed();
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

    pending!(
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
    fn iter_err_unsafe_c_loop(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        zero: &i32,
        small_arr: &mut [i32; 16],
    ) -> u64 {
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
    fn iter_err_unsafe_asm_loop(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        zero: &i32,
        small_arr: &mut [i32; 16],
    ) -> u64 {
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
    fn iter_num_new_inlined(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        r0: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<u64>::uninit();
        let r6 = frame.as_mut_ptr().cast::<u8>();
        let mut r3 = r0;
        r3 &= 0xffff;
        let r1 = r6;
        bpf_iter_num_new(
            r1,
            0,
            i64::from(low32(r3).cast_signed()).cast_unsigned(),
        );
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
    fn iter_while_loop(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_while_loop_auto_cleanup(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_for_loop(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_bpf_for_each_macro(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        for_each_num!(v in 5, 10 => {
            let _v = load32(v, 0);
            printk(b"ITER_BASIC: E2 VAL: v=%d\0");
        });
        0
    }

    #[inline(never)]
    fn iter_bpf_for_macro(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        bpf_for!(_i in 5, 10 => {
            printk(b"ITER_BASIC: E2 VAL: v=%d\0");
        });
        0
    }

    #[inline(never)]
    fn iter_pragma_unroll_loop(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_manual_unroll_loop(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_multiple_sequential_loops(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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

    pending!(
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
    fn iter_limit_cond_break_loop(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_obfuscate_counter(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        zero: &i32,
    ) -> u64 {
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
    fn iter_search_loop(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_array_fill(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        arr: &mut [i32; 256],
    ) -> u64 {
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

    pending!(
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
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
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
    fn iter_nested_deeply_iters(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_subprog_iters(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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

    pending!(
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
    static HASH_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 1000, 0);

    #[inline(never)]
    fn iter_err_too_permissive1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let hash_map = &raw const HASH_MAP;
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
    fn iter_err_too_permissive2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let hash_map = &raw const HASH_MAP;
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
    fn iter_err_too_permissive3(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let hash_map = &raw const HASH_MAP;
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
    fn iter_tricky_but_fine(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let hash_map = &raw const HASH_MAP;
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
    pending!(iter_tricky_but_fine => [LinuxSafe, XDP]);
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
    fn iter_stack_array_loop(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_pass_iter_ptr_to_subprog(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut arr1 = [0_i32; 16];
        let mut arr2 = [0_i32; 32];
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        let n: i32 = 16;
        bpf_iter_num_new(it, 0, i64::from(n).cast_unsigned());
        fill(it, arr1.as_mut_ptr().cast(), n.cast_unsigned(), 2);
        bpf_iter_num_destroy(it);
        let n: i32 = 32;
        bpf_iter_num_new(it, 0, i64::from(n).cast_unsigned());
        fill(it, arr2.as_mut_ptr().cast(), n.cast_unsigned(), 10);
        bpf_iter_num_destroy(it);
        let n: i32 = 16;
        bpf_iter_num_new(it, 0, i64::from(n).cast_unsigned());
        let _sum1 = sum(it, arr1.as_ptr().cast(), n.cast_unsigned());
        bpf_iter_num_destroy(it);
        let n: i32 = 32;
        bpf_iter_num_new(it, 0, i64::from(n).cast_unsigned());
        let _sum2 = sum(it, arr2.as_ptr().cast(), n.cast_unsigned());
        bpf_iter_num_destroy(it);
        printk(b"sum1=%d, sum2=%d\0");
        0
    }

    pending!(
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
    fn delayed_read_mark(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        r0: u64,
    ) -> u64 {
        let mut frame = [0_u64; 2];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = Some(r10.wrapping_offset(-16));
        store64(r10, -16, 0);
        let mut r6 = r0;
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
                        ptr::with_exposed_provenance(offset(
                            i64::from(0xdeadbeef_u32.cast_signed())
                                .cast_unsigned(),
                        )),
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
    fn delayed_precision_mark(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        r0: u64,
    ) -> u64 {
        let mut frame = [0_u64; 2];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r10 = base.wrapping_add(16);
        let mut r8: u64 = 0;
        store64(r10, -16, r8);
        let mut r7 = i64::from(-16_i32).cast_unsigned();
        let mut r6 = r0;
        bpf_iter_num_new(r10.wrapping_offset(-8), 0, 10);
        loop {
            if bpf_iter_num_next(r10.wrapping_offset(-8)).is_null() {
                break;
            }
            if r6 == 42 {
                r7 = i64::from(-33_i32).cast_unsigned();
                r6 = bpf_get_prandom_u32();
                continue;
            }
            let r0 = base.wrapping_add(offset(16_u64.wrapping_add(r7)));
            r8 = load64(r0, 0);
            r6 = bpf_get_prandom_u32();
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
    fn loop_state_deps1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn loop_state_deps2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn loop_state_deps3(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        r0: u64,
    ) -> u64 {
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
    static AMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 10, 0);

    #[inline(never)]
    fn triple_continue(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn widen_spill(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn checkpoint_states_deletion(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let amap = &raw const AMAP;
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

    pending!(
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
    fn iter_arr_with_actual_elem_count(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        loop_data: &LoopData,
    ) -> u64 {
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
                if bpf_get_current_comm(comm.as_mut_ptr().cast(), 16)
                    .cast_signed()
                    != 0
                {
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
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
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
    fn iter_new_bad_arg(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        global_it: &mut u64,
    ) -> u64 {
        let _r1 = ptr::from_mut(global_it);
        ended();
        0
    }

    #[inline(never)]
    fn iter_next_bad_arg(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        global_it: &mut u64,
    ) -> u64 {
        let _r1 = ptr::from_mut(global_it);
        ended();
        0
    }

    #[inline(never)]
    fn iter_destroy_bad_arg(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        global_it: &mut u64,
    ) -> u64 {
        let _r1 = ptr::from_mut(global_it);
        ended();
        0
    }

    #[inline(never)]
    fn clean_live_states(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut buf = MaybeUninit::<[u8; 1]>::uninit();
        bpf_for!(_i in 0, 10 => {
            bpf_for!(_j in 0, 10 => {
                bpf_for!(_k in 0, 10 => {
                    bpf_for!(_l in 0, 10 => {
                        bpf_for!(_m in 0, 10 => {
                            bpf_for!(_n in 0, 10 => {
                                bpf_for!(_o in 0, 10 => {
                                    if low32(bpf_get_prandom_u32()) != 0 {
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

    pending!(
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
    fn absent_mark_in_the_middle_state(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        r8: u64,
        r0: u64,
    ) -> u64 {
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
    fn absent_mark_in_the_middle_state2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        r8: u64,
        r0: u64,
        r0_2: u64,
    ) -> u64 {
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
    fn absent_mark_in_the_middle_state3(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
        if bpf_get_prandom_u32() > r8 {
            frame_store64(base, 32, r6, 42);
        }
        if bpf_get_prandom_u32() > r8 {
            store64(r9, -16, i64::from(-31_i32).cast_unsigned());
        }
        0
    }

    #[inline(never)]
    fn absent_mark_in_the_middle_state4(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        r0: u64,
    ) -> u64 {
        let mut frame = [0_u64; 2];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let _r8 = r0;
        store64(r10, -8, r0);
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
            store64($r10, $off, r0);
        }
    }

    #[inline(never)]
    fn stack_misc_vs_scalar_in_a_loop(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn loop_counter_precision_2nd_iter(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        r0: u64,
    ) -> u64 {
        let mut frame = [0_u64; 1];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        store64(r10, -8, 0);
        let r1: u32 = if r0 == 42 { 2 } else { 1 };
        bpf_loop(u64::from(r1), loop_cb5, r10.wrapping_offset(-8), 0);
        0
    }

    pending!(stack_misc_vs_scalar_in_a_loop => [LinuxSafe, XDP]);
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
    fn force_clang_to_emit_btf_for_externs(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        repeat!(0 => {});
        0
    }

    #[inline(never)]
    fn consume_first_item_only(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn missing_null_check_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        let r0 = bpf_iter_num_next(iter);
        let _r1 = load32(r0, 0);
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn wrong_sized_read_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn simplest_loop(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn widening_stack_size_bug(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    holds!(force_clang_to_emit_btf_for_externs => [LinuxSafe, XDP]);
    pending!(consume_first_item_only, simplest_loop, widening_stack_size_bug => [LinuxSafe, XDP]);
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
    fn force_clang_to_emit_btf_for_externs(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        repeat!(0 => {});
        0
    }

    #[inline(never)]
    fn create_and_destroy(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn destroy_fp0_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        ended();
        0
    }

    #[inline(never)]
    fn create_and_forget_to_destroy_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        0
    }

    #[inline(never)]
    fn destroy_without_creating_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn compromise_iter_w_direct_write_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        let r0 = low32(bpf_iter_num_new(iter, 0, 1000)).cast_signed();
        store64(iter, 0, i64::from(r0).cast_unsigned());
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn compromise_iter_w_direct_write_and_skip_destroy_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        let r0 = low32(bpf_iter_num_new(iter, 0, 1000)).cast_signed();
        store64(iter, 0, i64::from(r0).cast_unsigned());
        0
    }

    #[inline(never)]
    fn compromise_iter_w_helper_write_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn leak_iter_from_subprog_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        subprog_with_iter();
        0
    }

    #[inline(never)]
    fn valid_stack_reuse(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_destroy(iter);
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn double_create_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn double_destroy_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_destroy(iter);
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn next_without_new_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_next(iter);
        bpf_iter_num_destroy(iter);
        0
    }

    #[inline(never)]
    fn next_after_destroy_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(iter, 0, 1000);
        bpf_iter_num_destroy(iter);
        bpf_iter_num_next(iter);
        0
    }

    #[inline(never)]
    fn read_from_iter_slot_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        r6: u64,
        r7: u64,
    ) -> u64 {
        let mut iter = MaybeUninit::<u64>::uninit();
        let iter = iter.as_mut_ptr().cast::<u8>();
        if r6 > r7 {
            bpf_iter_num_new(iter, 0, 1000);
            store64(iter, 0, r6);
        } else {
            store64(iter, 0, r6);
        }
        store64(iter, 0, r6);
        0
    }

    holds!(force_clang_to_emit_btf_for_externs => [LinuxSafe, XDP]);
    pending!(create_and_destroy, valid_stack_reuse => [LinuxSafe, XDP]);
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
    fn iter_tasks_without_lock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let mut it = MaybeUninit::<[u64; 3]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_task_new(it, ptr::null(), 0);
        while !bpf_iter_task_next(it).is_null() {}
        bpf_iter_task_destroy(it);
        0
    }

    #[inline(never)]
    fn iter_css_without_lock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        cg_id: u64,
    ) -> u64 {
        sleepable();
        let Some(cgrp) = bpf_cgroup_from_id(cg_id) else {
            return 0;
        };
        let root_css = cgrp.as_ptr().cast_mut().cast::<u8>();
        let mut it = MaybeUninit::<[u64; 3]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_css_new(it, root_css, 3);
        while !bpf_iter_css_next(it).is_null() {}
        bpf_iter_css_destroy(it);
        bpf_cgroup_release(cgrp);
        0
    }

    #[inline(never)]
    fn iter_tasks_lock_and_unlock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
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
    fn iter_tasks_rcu_state_pruning(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        r0: u64,
    ) -> u64 {
        sleepable();
        let mut it = MaybeUninit::<[u64; 3]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_rcu_read_lock();
        bpf_iter_task_new(it, ptr::null(), 0);
        if low32(r0) == 0 {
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
    fn iter_css_lock_and_unlock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        cg_id: u64,
    ) -> u64 {
        sleepable();
        let Some(cgrp) = bpf_cgroup_from_id(cg_id) else {
            return 0;
        };
        let root_css = cgrp.as_ptr().cast_mut().cast::<u8>();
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
    fn iter_css_task_for_each(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        cg_id: u64,
    ) -> u64 {
        let Some(cgrp) = bpf_cgroup_from_id(cg_id) else {
            return 0;
        };
        let _css = cgrp.as_ptr();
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
    fn iter_next_trusted(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_next_trusted_or_null(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_next_rcu(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_next_rcu_or_null(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_next_rcu_not_trusted(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_next_ptr_mem_not_trusted(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
    fn iter_ret_rcu_test_protected(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let p = bpf_kfunc_ret_rcu_test();
        load32(p.cast(), 0)
    }

    #[inline(never)]
    fn iter_ret_rcu_test_type(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        bpf_rcu_read_lock();
        let _p = bpf_kfunc_ret_rcu_test();
        ended();
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn iter_ret_rcu_test_protected_nostruct(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let p = bpf_kfunc_ret_rcu_test_nostruct(4);
        load32(p, 0)
    }

    #[inline(never)]
    fn iter_ret_rcu_test_type_nostruct(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        bpf_rcu_read_lock();
        let _p = bpf_kfunc_ret_rcu_test_nostruct(4);
        ended();
        bpf_rcu_read_unlock();
        0
    }

    pending!(iter_next_trusted, iter_next_rcu => [LinuxSafe, XDP]);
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
        bpf_iter_testmod_seq_new(
            it,
            i64::cast_unsigned($value),
            i64::from($cnt).cast_unsigned(),
        );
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
    fn testmod_seq_empty(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res_empty: &mut i64,
    ) -> u64 {
        let mut sum: i64 = 0;
        for_each_seq!(i in 1000, 0 => {
            sum = sum.wrapping_add(load64(i, 0).cast_signed());
        });
        *res_empty = 1_i64.wrapping_add(sum);
        0
    }

    #[inline(never)]
    fn testmod_seq_full(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res_full: &mut i64,
    ) -> u64 {
        let mut sum: i64 = 0;
        for_each_seq!(i in 1000, 1000 => {
            sum = sum.wrapping_add(load64(i, 0).cast_signed());
        });
        *res_full = sum;
        0
    }

    #[inline(never)]
    fn testmod_seq_truncated(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        zero: &i32,
        res_truncated: &mut i64,
    ) -> u64 {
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
    fn testmod_seq_getter_before_bad(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut it = MaybeUninit::<[u64; 2]>::uninit();
        bpf_iter_testmod_seq_value(0, it.as_mut_ptr().cast())
    }

    #[inline(never)]
    fn testmod_seq_getter_after_bad(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
        sum.wrapping_add(bpf_iter_testmod_seq_value(0, it).cast_signed())
            .cast_unsigned()
    }

    #[inline(never)]
    fn testmod_seq_getter_good(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        sum = sum.wrapping_mul(bpf_iter_testmod_seq_value(0, it).cast_signed());
        bpf_iter_testmod_seq_destroy(it);
        sum.cast_unsigned()
    }

    pending!(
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
    fn iter_buf_null_deref(
        ctx: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
    ) -> u64 {
        let key = load_kptr(ptr::from_ref(ctx).cast::<u8>(), 16);
        let _v = load32(key, 0);
        0
    }

    #[inline(never)]
    fn iter_buf_null_check_ok(
        ctx: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
    ) -> u64 {
        let key = load_kptr(ptr::from_ref(ctx).cast::<u8>(), 16);
        if key.is_null() {
            return 0;
        }
        let _v = load32(key, 0);
        0
    }

    #[inline(never)]
    fn ptr_to_buf_reject_negative_const_offset(
        ctx: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
    ) -> u64 {
        let r0: u64 = 0;
        let mut r2 = load_kptr(ptr::from_ref(ctx).cast::<u8>(), 24);
        if r2.is_null() {
            return r0;
        }
        r2 = r2.wrapping_offset(-8);
        load64(r2, 0)
    }

    pending!(iter_buf_null_check_ok => [LinuxSafe, XDP]);
    breaks!(
        iter_buf_null_deref,
        ptr_to_buf_reject_negative_const_offset,
        => [LinuxSafe, XDP]
    );
};

/// `progs/bpf_iter_test_kern3.c:8` and `progs/bpf_iter_test_kern6.c:10`: an
/// `iter/task` program loads `tgid` from `ctx->task`, which the kernel types
/// as a task or null, before any null check, and hands it to
/// `bpf_seq_write`; and an `iter/bpf_map_elem` program checks `ctx->value`
/// (the read-write buffer of the element, or null) against null and adds
/// the `__u32` at `value - 4` to the global `value_sum`. "btf_id_or_null"
/// and "buf_neg_offset" of `prog_tests/bpf_iter.c` state
/// `ASSERT_ERR_PTR(bpf_iter_test_kern3__open_and_load())` and
/// `ASSERT_ERR_PTR(bpf_iter_test_kern6__open_and_load())`: the kernel ends
/// both loads. The load through the task before its null check reads as
/// [`ended`], and the value as the slice of the element, `None` for null.
const _: () = {
    #[inline(never)]
    fn dump_task(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Task,
        >,
    ) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn dump_bpf_hash_map(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
        value_sum: &mut u32,
        value: Option<&[u8]>,
    ) -> u64 {
        let Some(value) = value else {
            return 0;
        };
        let v = low32(load32(value.as_ptr().wrapping_sub(4), 0));
        *value_sum = value_sum.wrapping_add(v);
        0
    }

    breaks!(dump_task, dump_bpf_hash_map => [LinuxSafe, XDP]);
};

/// `progs/iters_num.c:9` to `:121`, the nine `bpf_for` sums of `raw_tp`
/// programs: `num_empty_zero`, `num_empty_int_min`, `num_empty_int_max` and
/// `num_empty_minus_one` sum `i` over the empty ranges `(0, 0)`, `(INT_MIN,
/// INT_MIN)`, `(INT_MAX, INT_MAX)` and `(-1, -1)` into the `__s64` `sum` and
/// store `1 + sum` to `4 + sum` into their `res_` globals; `num_simple_sum`,
/// `num_neg_sum`, `num_very_neg_sum`, `num_very_big_sum` and
/// `num_neg_pos_sum` store the sums over `(0, 10)`, `(-10, 0)`, `(INT_MIN,
/// INT_MIN + 2)`, `(INT_MAX - 2, INT_MAX)` and `(-3, 3)`; each returns 0.
/// `prog_tests/iters.c` states `ASSERT_OK_PTR(skel, "skel_open_and_load")`
/// on `iters_num__open_and_load()`: the kernel loads the nine programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro sum($($name:ident($start:expr, $end:expr) => $add:literal;)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
                res: &mut i64,
            ) -> u64 {
                let mut sum: i64 = 0;
                bpf_for!(i in $start, $end => {
                    sum = sum.wrapping_add(i64::from(i));
                });
                *res = sum.wrapping_add($add);
                0
            }
        )+

        pending!($($name,)+ => [LinuxSafe, XDP]);
    }

    sum!(
        num_empty_zero(0, 0) => 1;
        num_empty_int_min(i32::MIN, i32::MIN) => 2;
        num_empty_int_max(i32::MAX, i32::MAX) => 3;
        num_empty_minus_one(-1, -1) => 4;
        num_simple_sum(0, 10) => 0;
        num_neg_sum(-10, 0) => 0;
        num_very_neg_sum(i32::MIN, i32::MIN + 2) => 0;
        num_very_big_sum(i32::MAX - 2, i32::MAX) => 0;
        num_neg_pos_sum(-3, 3) => 0;
    );
};

/// `progs/iters_num.c:93` to `:169`, the six `bpf_iter_num` programs of
/// `raw_tp`: `num_invalid_range`, `num_max_range` and `num_e2big_range`
/// store the answer of `bpf_iter_num_new(&it, 1, 0)`, `10 +` the answer for
/// `(0, BPF_MAX_LOOPS)` (`8 * 1024 * 1024`) and the answer for `(-1,
/// BPF_MAX_LOOPS)` into their `res_` globals and destroy the iterator;
/// `num_succ_elem_cnt` counts the non-null answers of `bpf_iter_num_next`
/// over `(0, 10)` until the first null one, and `num_overfetched_elem_cnt`
/// and `num_fail_elem_cnt` count the non-null answers of ten calls over `(0,
/// 5)` and over the invalid `(100, 10)`, storing the count (`20 +` it for the
/// last) and destroying the iterator; each returns 0. `prog_tests/iters.c`
/// states `ASSERT_OK_PTR(skel, "skel_open_and_load")` on
/// `iters_num__open_and_load()`: the kernel loads the six programs.
const _: () = {
    #[inline(never)]
    fn num_invalid_range(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res_invalid_range: &mut i64,
    ) -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        *res_invalid_range =
            i64::from(low32(bpf_iter_num_new(it, 1, 0)).cast_signed());
        bpf_iter_num_destroy(it);
        0
    }

    #[inline(never)]
    fn num_max_range(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res_max_range: &mut i64,
    ) -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        *res_max_range = 10
            + i64::from(
                low32(bpf_iter_num_new(
                    it,
                    0,
                    i64::from(8 * 1024 * 1024).cast_unsigned(),
                ))
                .cast_signed(),
            );
        bpf_iter_num_destroy(it);
        0
    }

    #[inline(never)]
    fn num_e2big_range(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res_e2big_range: &mut i64,
    ) -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        *res_e2big_range = i64::from(
            low32(bpf_iter_num_new(
                it,
                (-1_i64).cast_unsigned(),
                i64::from(8 * 1024 * 1024).cast_unsigned(),
            ))
            .cast_signed(),
        );
        bpf_iter_num_destroy(it);
        0
    }

    #[inline(never)]
    fn num_succ_elem_cnt(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res_succ_elem_cnt: &mut i64,
    ) -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        let mut cnt: i32 = 0;
        bpf_iter_num_new(it, 0, 10);
        while !bpf_iter_num_next(it).is_null() {
            cnt += 1;
        }
        bpf_iter_num_destroy(it);
        *res_succ_elem_cnt = i64::from(cnt);
        0
    }

    #[inline(never)]
    fn num_overfetched_elem_cnt(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res_overfetched_elem_cnt: &mut i64,
    ) -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        let mut cnt: i32 = 0;
        bpf_iter_num_new(it, 0, 5);
        for _i in 0..10 {
            if !bpf_iter_num_next(it).is_null() {
                cnt += 1;
            }
        }
        bpf_iter_num_destroy(it);
        *res_overfetched_elem_cnt = i64::from(cnt);
        0
    }

    #[inline(never)]
    fn num_fail_elem_cnt(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res_fail_elem_cnt: &mut i64,
    ) -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        let mut cnt: i32 = 0;
        bpf_iter_num_new(it, 100, 10);
        for _i in 0..10 {
            if !bpf_iter_num_next(it).is_null() {
                cnt += 1;
            }
        }
        bpf_iter_num_destroy(it);
        *res_fail_elem_cnt = 20 + i64::from(cnt);
        0
    }

    pending!(
        num_invalid_range,
        num_max_range,
        num_e2big_range,
        num_succ_elem_cnt,
        num_overfetched_elem_cnt,
        num_fail_elem_cnt,
        => [LinuxSafe, XDP]
    );
};

/// `progs/iters_task.c:15`, `iter_task_for_each_sleep`: the `fentry.s`
/// program of `sys_getpgid` returns 0 where the `pid` of
/// `bpf_get_current_task_btf()` differs from the global `target_pid`,
/// zeroes `procs_cnt`, `threads_cnt` and `proc_threads_cnt`, and inside
/// `bpf_rcu_read_lock` runs five `bpf_for_each(task, pos, task, flags)`
/// loops: with the flags `~0U` and with `BPF_TASK_ITER_PROC_THREADS` (2) on
/// a null task, each adding 1 to `invalid_cnt`, then counting into
/// `procs_cnt` the tasks of `BPF_TASK_ITER_ALL_PROCS` (0) whose `pid`
/// equals `target_pid`, into `proc_threads_cnt` the threads of the current
/// task, and into `threads_cnt` the tasks of `BPF_TASK_ITER_ALL_THREADS` (1)
/// whose `tgid` equals it; it returns 0. `prog_tests/iters.c` states
/// `ASSERT_OK_PTR(skel, "open_and_load")` on `iters_task__open_and_load()`:
/// the kernel loads the program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro for_each_task($pos:ident in $task:expr, $flags:expr => $body:block) {{
        let mut it = MaybeUninit::<[u64; 3]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_task_new(it, $task, <u64 as From<u32>>::from($flags));
        loop {
            let $pos = bpf_iter_task_next(it);
            if $pos.is_null() {
                break;
            }
            // SAFETY: the kernel answers a trusted task inside the RCU read
            // region.
            let $pos = unsafe { &*$pos.cast::<kernel::TaskStruct>() };
            $body
        }
        bpf_iter_task_destroy(it);
    }}

    #[inline(never)]
    fn iter_task_for_each_sleep(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        target_pid: &i32,
        procs_cnt: &mut i32,
        threads_cnt: &mut i32,
        proc_threads_cnt: &mut i32,
        invalid_cnt: &mut i32,
    ) -> u64 {
        sleepable();
        let cur_task = bpf_get_current_task_btf();
        if cur_task.pid != *target_pid {
            return 0;
        }
        *proc_threads_cnt = 0;
        *threads_cnt = 0;
        *procs_cnt = 0;
        bpf_rcu_read_lock();
        for_each_task!(_pos in ptr::null(), !0 => {
            *invalid_cnt += 1;
        });
        for_each_task!(_pos in ptr::null(), 2 => {
            *invalid_cnt += 1;
        });
        for_each_task!(pos in ptr::null(), 0 => {
            if pos.pid == *target_pid {
                *procs_cnt += 1;
            }
        });
        for_each_task!(_pos in cur_task, 2 => {
            *proc_threads_cnt += 1;
        });
        for_each_task!(pos in ptr::null(), 1 => {
            if pos.tgid == *target_pid {
                *threads_cnt += 1;
            }
        });
        bpf_rcu_read_unlock();
        0
    }

    pending!(iter_task_for_each_sleep => [LinuxSafe, XDP]);
};

/// `progs/iters_task_vma.c:14`, `iter_task_vma_for_each`: the `raw_tp`
/// program returns 0 where the `pid` of `bpf_get_current_task_btf()`
/// differs from the global `target_pid` or the global `vmas_seen` stands
/// nonzero, then walks `bpf_for_each(task_vma, vma, task, 0)`, leaving the
/// loop once `seen` reaches 1000 (`bpf_cmp_unlikely(seen, >=, 1000)`) and
/// otherwise storing `vma->vm_start` (0) and `vma->vm_end` (8) into
/// `vm_ranges[seen]` of the global array of 1000 16-byte entries, and stores
/// `seen` into `vmas_seen`, returning 0. `prog_tests/iters.c` states
/// `ASSERT_OK_PTR(skel, "skel_open_and_load")` on
/// `iters_task_vma__open_and_load()`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn iter_task_vma_for_each(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        target_pid: &i32,
        vmas_seen: &mut u32,
        vm_ranges: &mut [[u64; 2]; 1000],
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        let mut seen: u32 = 0;
        if task.pid != *target_pid {
            return 0;
        }
        if *vmas_seen != 0 {
            return 0;
        }
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_task_vma_new(it, task, 0);
        loop {
            let vma = bpf_iter_task_vma_next(it);
            if vma.is_null() {
                break;
            }
            if seen >= 1000 {
                break;
            }
            vm_ranges[offset(u64::from(seen))][0] = load64(
                field_of(
                    vma.cast::<kernel::VmAreaStruct>(),
                    field!(VmAreaStruct, vm_start),
                ),
                0,
            );
            vm_ranges[offset(u64::from(seen))][1] = load64(
                field_of(
                    vma.cast::<kernel::VmAreaStruct>(),
                    field!(VmAreaStruct, vm_end),
                ),
                0,
            );
            seen = seen.wrapping_add(1);
        }
        bpf_iter_task_vma_destroy(it);
        *vmas_seen = seen;
        0
    }

    pending!(iter_task_vma_for_each => [LinuxSafe, XDP]);
};

/// `progs/iters_css.c:17`, `iter_css_for_each`: the `fentry.s` program of
/// `sys_getpgid` returns 0 where the `pid` of `bpf_get_current_task_btf()`
/// differs from the global `target_pid`, acquires the cgroups of the
/// globals `root_cg_id` and `leaf_cg_id` through `bpf_cgroup_from_id`
/// (returning 0 at a null answer, releasing the first), takes their `self`
/// states (0 of `struct cgroup`), zeroes the counters, and inside
/// `bpf_rcu_read_lock` walks `bpf_for_each(css, pos, root_css, order)` for
/// `BPF_CGROUP_ITER_DESCENDANTS_POST` (3), counting into `post_order_cnt`
/// and storing `pos->cgroup->kn->id` (`cgroup` 0 of the state, `kn` 296 of
/// `struct cgroup`, `id` 96 of `struct kernfs_node`) into `last_cg_id`;
/// `BPF_CGROUP_ITER_DESCENDANTS_PRE` (2), counting into `pre_order_cnt` and
/// storing the first id into `first_cg_id`; `BPF_CGROUP_ITER_CHILDREN` (5),
/// counting into `children_cnt`; and `BPF_CGROUP_ITER_ANCESTORS_UP` (4) from
/// the leaf and from the root, adding to and taking from `tree_high`; it
/// then releases both cgroups and returns 0. `prog_tests/iters.c` states
/// `ASSERT_OK_PTR(skel, "open_and_load")` on `iters_css__open_and_load()`:
/// the kernel loads the program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro for_each_css($pos:ident in $start:expr, $flags:expr => $body:block) {{
        let mut it = MaybeUninit::<[u64; 3]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_css_new(it, $start, <u64 as From<u32>>::from($flags));
        loop {
            let $pos = bpf_iter_css_next(it);
            if $pos.is_null() {
                break;
            }
            $body
        }
        bpf_iter_css_destroy(it);
    }}

    #[inline(always)]
    fn cgroup_id(pos: *mut u8) -> u64 {
        let pos = pos.cast::<kernel::CgroupSubsysState>();
        let cur_cgrp: *const kernel::Cgroup = kernel_pointer(load64(
            field_of(pos, field!(CgroupSubsysState, cgroup)),
            0,
        ));
        let kn: *const kernel::KernfsNode =
            kernel_pointer(load64(field_of(cur_cgrp, field!(Cgroup, kn)), 0));
        load64(field_of(kn, field!(KernfsNode, id)), 0)
    }

    #[inline(never)]
    fn iter_css_for_each(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        target_pid: &i32,
        root_cg_id: &u64,
        leaf_cg_id: &u64,
        first_cg_id: &mut u64,
        last_cg_id: &mut u64,
        pre_order_cnt: &mut i32,
        post_order_cnt: &mut i32,
        children_cnt: &mut i32,
        tree_high: &mut i32,
    ) -> u64 {
        sleepable();
        let cur_task = bpf_get_current_task_btf();
        if cur_task.pid != *target_pid {
            return 0;
        }
        let Some(root_cgrp) = bpf_cgroup_from_id(*root_cg_id) else {
            return 0;
        };
        let Some(leaf_cgrp) = bpf_cgroup_from_id(*leaf_cg_id) else {
            bpf_cgroup_release(root_cgrp);
            return 0;
        };
        let root_css = root_cgrp.as_ptr().cast_mut().cast::<u8>();
        let leaf_css = leaf_cgrp.as_ptr().cast_mut().cast::<u8>();
        *tree_high = 0;
        *children_cnt = 0;
        *post_order_cnt = 0;
        *pre_order_cnt = 0;
        *last_cg_id = 0;
        *first_cg_id = 0;
        bpf_rcu_read_lock();
        for_each_css!(pos in root_css, 3 => {
            *post_order_cnt += 1;
            *last_cg_id = cgroup_id(pos);
        });
        for_each_css!(pos in root_css, 2 => {
            *pre_order_cnt += 1;
            if *first_cg_id == 0 {
                *first_cg_id = cgroup_id(pos);
            }
        });
        for_each_css!(_pos in root_css, 5 => {
            *children_cnt += 1;
        });
        for_each_css!(_pos in leaf_css, 4 => {
            *tree_high += 1;
        });
        for_each_css!(_pos in root_css, 4 => {
            *tree_high -= 1;
        });
        bpf_rcu_read_unlock();
        bpf_cgroup_release(root_cgrp);
        bpf_cgroup_release(leaf_cgrp);
        0
    }

    pending!(iter_css_for_each => [LinuxSafe, XDP]);
};

/// `*(u32 *)&object->field` through a BTF pointer of the kernel, `off` the
/// [`field`] offset: the probe load of 4 bytes the JIT turns it into, zero
/// where the address faults.
#[inline(always)]
fn probe32<T>(object: *const T, off: usize) -> u64 {
    let mut word = 0_u32;
    bpf_probe_read_kernel((&raw mut word).cast(), 4, field_of(object, off));
    u64::from(word)
}

/// `*(u64 *)&object->field` through a BTF pointer of the kernel, `off` the
/// [`field`] offset: the probe load of 8 bytes the JIT turns it into, zero
/// where the address faults.
#[inline(always)]
fn probe64<T>(object: *const T, off: usize) -> u64 {
    let mut word = 0_u64;
    bpf_probe_read_kernel((&raw mut word).cast(), 8, field_of(object, off));
    word
}

/// `*(u8 *)&object->field` through a BTF pointer of the kernel, `off` the
/// [`field`] offset: the probe load of 1 byte the JIT turns it into, zero
/// where the address faults.
#[inline(always)]
fn probe8<T>(object: *const T, off: usize) -> u64 {
    let mut byte = 0_u8;
    bpf_probe_read_kernel(&raw mut byte, 1, field_of(object, off));
    u64::from(byte)
}

/// A pointer field the program loads through a BTF pointer of the kernel:
/// the 8 bytes of the field at the [`field`] offset `off`, read as the
/// pointer they hold.
#[inline(always)]
fn probe_ptr<T, U>(object: *const T, off: usize) -> *const U {
    kernel_pointer(probe64(object, off))
}

/// A 4-byte `int` widened into an 8-byte slot of `___param`, sign-extended.
#[inline(always)]
fn sext32(value: u64) -> u64 {
    i64::from(low32(value).cast_signed()).cast_unsigned()
}

/// `BPF_SEQ_PRINTF(seq, fmt, args...)`: the format, a `.rodata` string with
/// its terminating zero, and the arguments, each widened into an 8-byte slot
/// of the frame array `___param`, handed to [`bpf_seq_printf`].
#[inline(always)]
fn seq_printf<const N: usize>(seq: *const u8, fmt: &[u8], param: [u64; N]) {
    bpf_seq_printf(
        seq,
        fmt.as_ptr(),
        u64::from(u32::try_from(fmt.len()).unwrap_or(0)),
        param.as_ptr().cast(),
        u64::from(u32::try_from(N * 8).unwrap_or(0)),
    );
}

/// `progs/bpf_iter_test_kern_common.h:9` to `:22` as
/// `progs/bpf_iter_test_kern1.c` and `progs/bpf_iter_test_kern2.c` compile
/// it (`START_CHAR` `'a'` and `'A'`), `dump_task`: an `iter/task` program
/// that writes the byte `START_CHAR + count` with `bpf_seq_write` and
/// increments the `.bss` global `count` while it stands below 4.
/// `prog_tests/bpf_iter.c` states `ASSERT_OK_PTR(skel,
/// "bpf_iter_test_kern1__open_and_load")` and `ASSERT_OK_PTR(skel2,
/// "bpf_iter_test_kern2__open_and_load")`: the kernel loads both programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro common($($start_char:literal;)+) {
        $(
            const _: () = {
                #[inline(never)]
                fn dump_task(
                    context: &BpfRawTracepointArgs<
                        2,
                        BPF_PROG_TYPE_TRACING,
                        BPF_TRACE_ITER,
                        iter::Task,
                    >,
                    count: &mut i32,
                ) -> u64 {
                    let context = ptr::from_ref(context).cast::<u8>();
                    let meta =
                        trusted_argument::<kernel::BpfIterMeta>(context, 0);
                    let seq = kernel_pointer::<u8>(meta.seq);
                    if *count < 4 {
                        let c = low8(
                            i64::from(i32::from($start_char).wrapping_add(*count))
                                .cast_unsigned(),
                        );
                        bpf_seq_write(seq, &raw const c, 1);
                        *count = count.wrapping_add(1);
                    }
                    0
                }

                holds!(dump_task => [LinuxSafe, XDP]);
            };
        )+
    }

    common! {
        b'a';
        b'A';
    }
};

/// `progs/bpf_iter_test_kern4.c:15` to `:52`, `dump_bpf_map`: an
/// `iter/bpf_map` program that returns 0 for the null `ctx->map` and for a
/// map whose `id` (84 of `struct bpf_map`) differs from the `.bss` globals
/// `map1_id` and `map2_id`; it stores `seq_num` into `map1_seqnum` and
/// counts `map1_accessed` for `map1_id`, stores it into `map2_seqnum1` (and
/// sets `ret = 1` where the `.rodata` `ret1` holds nonzero) or
/// `map2_seqnum2` and counts `map2_accessed` for `map2_id`, then writes the
/// 8 bytes of `seq_num` `print_len` times and returns `ret`.
/// `prog_tests/bpf_iter.c` loads it three times through `test_overflow`,
/// each `ASSERT_OK(bpf_iter_test_kern4__load(skel))`, with the `.rodata`
/// the subtests freeze for the 32768 bytes of `iter_size` on the 4096-byte
/// pages of x86-64: `overflow` (`print_len` 4095, `ret1` 0),
/// `overflow-e2big` (4097, 0) and `prog-ret-1` (1, 1). The kernel loads
/// the three.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro overflow($($name:ident($print_len:literal, $ret1:literal);)+) {
        $(
            #[inline(never)]
            #[allow(clippy::too_many_arguments)]
            fn $name(
                context: &BpfRawTracepointArgs<
                    2,
                    BPF_PROG_TYPE_TRACING,
                    BPF_TRACE_ITER,
                    iter::BpfMap,
                >,
                map1_id: &u32,
                map2_id: &u32,
                map1_accessed: &mut u32,
                map2_accessed: &mut u32,
                map1_seqnum: &mut u64,
                map2_seqnum1: &mut u64,
                map2_seqnum2: &mut u64,
            ) -> u64 {
                const PRINT_LEN: u32 = $print_len;
                const RET1: u32 = $ret1;
                let context = ptr::from_ref(context).cast::<u8>();
                let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
                let seq = kernel_pointer::<u8>(meta.seq);
                let seq_num = meta.seq_num;
                let map: *const kernel::BpfMap =
                    nullable_argument::<kernel::BpfMap>(context, 1)
                        .map_or(ptr::null(), Trusted::as_ptr);
                let mut ret: i32 = 0;
                if map.is_null() {
                    return 0;
                }
                let id = low32(probe32(map, field!(BpfMap, id)));
                if id != *map1_id && id != *map2_id {
                    return 0;
                }
                if low32(probe32(map, field!(BpfMap, id))) == *map1_id {
                    *map1_seqnum = seq_num;
                    *map1_accessed = map1_accessed.wrapping_add(1);
                }
                if low32(probe32(map, field!(BpfMap, id))) == *map2_id {
                    if *map2_accessed == 0 {
                        *map2_seqnum1 = seq_num;
                        if RET1 != 0 {
                            ret = 1;
                        }
                    } else {
                        *map2_seqnum2 = seq_num;
                    }
                    *map2_accessed = map2_accessed.wrapping_add(1);
                }
                let mut i: i32 = 0;
                while i < PRINT_LEN.cast_signed() {
                    bpf_seq_write(seq, (&raw const seq_num).cast(), 8);
                    i += 1;
                }
                i64::from(ret).cast_unsigned()
            }
        )+

        pending!($($name,)+ => [LinuxSafe, XDP]);
    }

    overflow! {
        overflow(4095, 0);
        overflow_e2big(4097, 0);
        prog_ret_1(1, 1);
    }
};

/// `progs/bpf_iter_test_kern5.c:24` to `:35`, `dump_bpf_hash_map`: an
/// `iter/bpf_map_elem` program that adds the `__u32` at `key + 12`, past
/// the 12 bytes of `struct key_t`, to the `.bss` global `key_sum` where
/// `ctx->key` stands non-null. "rdonly-buf-out-of-bound" of
/// `prog_tests/bpf_iter.c` states `ASSERT_OK_PTR(skel,
/// "bpf_iter_test_kern5__open_and_load")` and `ASSERT_ERR_PTR(link,
/// "attach_iter")` on its attach to `hashmap1` (12-byte keys): the kernel
/// loads the program and ends the attach, whose `max_rdonly_access` of 16
/// passes the key size 12.
const _: () = {
    #[inline(never)]
    fn dump_bpf_hash_map(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
        key_sum: &mut u32,
    ) -> u64 {
        let key = kernel_pointer::<u8>(load64(
            ptr::from_ref(context).cast::<u8>(),
            16,
        ));
        if key.is_null() {
            return 0;
        }
        *key_sum = key_sum.wrapping_add(low32(load32(key, 12)));
        0
    }

    #[inline(never)]
    fn dump_bpf_hash_map_hashmap1(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
        key_sum: &mut u32,
    ) -> u64 {
        let Some(key) =
            buffer_argument::<12>(ptr::from_ref(context).cast::<u8>(), 2)
        else {
            return 0;
        };
        *key_sum = key_sum.wrapping_add(low32(load32(key.as_ptr(), 12)));
        0
    }

    holds!(dump_bpf_hash_map => [LinuxSafe, XDP]);
    breaks!(dump_bpf_hash_map_hashmap1 => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_bpf_map.c:8` to `:27`, `dump_bpf_map`: an `iter/bpf_map`
/// program that prints the end line for the null `ctx->map`, the header
/// where `seq_num` stands 0, and `map->id` (84), `map->refcnt.counter`
/// (184) and `map->usercnt.counter` (192) of `struct bpf_map` with `0LLU`.
/// The subtest `bpf_map` of `prog_tests/bpf_iter.c` states
/// `ASSERT_OK_PTR(skel, "bpf_iter_bpf_map__open_and_load")`: the kernel
/// loads the program.
const _: () = {
    #[inline(never)]
    fn dump_bpf_map(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMap,
        >,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let map: *const kernel::BpfMap =
            nullable_argument::<kernel::BpfMap>(context, 1)
                .map_or(ptr::null(), Trusted::as_ptr);
        if map.is_null() {
            seq_printf(seq, b"      %%%%%% END %%%%%%\n\0", []);
            return 0;
        }
        if seq_num == 0 {
            seq_printf(seq, b"      id   refcnt  usercnt  locked_vm\n\0", []);
        }
        seq_printf(
            seq,
            b"%8u %8ld %8ld %10lu\n\0",
            [
                probe32(map, field!(BpfMap, id)),
                probe64(map, field!(BpfMap, refcnt)),
                probe64(map, field!(BpfMap, usercnt)),
                0,
            ],
        );
        0
    }

    holds!(dump_bpf_map => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_bpf_link.c:8` to `:21`, `dump_bpf_link`: an
/// `iter/bpf_link` program that writes the 4 bytes of `link->id` (8 of
/// `struct bpf_link`) for a non-null `ctx->link`. The subtest `link-iter`
/// of `prog_tests/bpf_iter.c` states `ASSERT_OK_PTR(skel,
/// "bpf_iter_bpf_link__open_and_load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn dump_bpf_link(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfLink,
        >,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let link: *const kernel::BpfLink =
            nullable_argument::<kernel::BpfLink>(context, 1)
                .map_or(ptr::null(), Trusted::as_ptr);
        if link.is_null() {
            return 0;
        }
        let link_id = low32(probe32(link, field!(BpfLink, id))).cast_signed();
        bpf_seq_write(seq, (&raw const link_id).cast(), 4);
        0
    }

    pending!(dump_bpf_link => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_map_elem.c:11` to `:22`, `dump_bpf_map_values`: an
/// `iter/bpf_map_elem` program that copies 4 bytes of a non-null
/// `ctx->value` into a frame `__u32` with `bpf_probe_read_kernel` and adds
/// it to the `.bss` global `value_sum`. `prog_tests/bpftool_maps_access.c`
/// states `ASSERT_OK(ret, "iterate on map values")` on `bpftool iter pin
/// bpf_iter_map_elem.bpf.o`: the kernel loads the program and attaches it.
const _: () = {
    #[inline(never)]
    fn dump_bpf_map_values(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
        value_sum: &mut u32,
    ) -> u64 {
        let value = kernel_pointer::<u8>(load64(
            ptr::from_ref(context).cast::<u8>(),
            24,
        ));
        let mut val: u32 = 0;
        if value.is_null() {
            return 0;
        }
        bpf_probe_read_kernel((&raw mut val).cast(), 4, value);
        *value_sum = value_sum.wrapping_add(val);
        0
    }

    holds!(dump_bpf_map_values => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_bpf_hash_map.c:42` to `:123`: `dump_bpf_hash_map`, an
/// `iter/bpf_map_elem` program that, with the `.bss` global `in_test_mode`
/// set, copies the 12 bytes of `struct key_t` (`a` 0, `b` 4, `c` 8) of a
/// non-null key into a frame `tmp_key`, updates `hashmap1` with it and the
/// frame `tmp_val` 0, deletes it, and adds `a`, `b`, `c` and the 8-byte
/// value to `key_sum_a`, `key_sum_b`, `key_sum_c` and `val_sum`, and
/// otherwise prints the map dump lines with `map->id` (92); and
/// `sleepable_dummy_dump`, an `iter.s/bpf_map_elem` program that prints the
/// first line where `seq_num` stands 0. The subtest `bpf_hash_map` of
/// `prog_tests/bpf_iter.c` states `ASSERT_OK(err,
/// "bpf_iter_bpf_hash_map__load")`, `ASSERT_ERR_PTR(link, "attach_iter")` on
/// the attaches of `dump_bpf_hash_map` to `hashmap2` (8-byte keys) and
/// `hashmap3` (4-byte values), `ASSERT_ERR_PTR(link,
/// "attach_sleepable_prog_to_iter")` on the attach of `sleepable_dummy_dump`
/// to `hashmap1`, and `ASSERT_OK_PTR(link, "attach_iter")` on the attach of
/// `dump_bpf_hash_map` to `hashmap1` (12-byte keys, 8-byte values): the
/// kernel loads both programs, attaches `dump_bpf_hash_map` to `hashmap1`
/// and ends the other three attaches. Each program takes the 4 slots of
/// `struct bpf_iter__bpf_map_elem` (`meta`, `map`, `key`, `value`) as its
/// context; the attach fixes the size of the key and value buffers, so each
/// body of an attach reads `key` and `value` as the `Option` of a reference
/// to the `key_size` and `value_size` bytes of the map it names (the
/// `max_rdonly_access` and `max_rdwr_access` the attach checks).
const _: () = {
    static HASHMAP1: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 12, 8, 3, 0);

    #[rustc_macro_transparency = "semiopaque"]
    macro hash_map($($name:ident($key_size:literal, $value_size:literal);)+) {
        $(
            #[inline(never)]
            #[allow(clippy::too_many_arguments)]
            fn $name(
                context: &BpfRawTracepointArgs<
                    4,
                    BPF_PROG_TYPE_TRACING,
                    BPF_TRACE_ITER,
                    iter::BpfMapElem,
                >,
                in_test_mode: &bool,
                key_sum_a: &mut u32,
                key_sum_b: &mut u32,
                key_sum_c: &mut u32,
                val_sum: &mut u64,
            ) -> u64 {
                let hashmap1 = &raw const HASHMAP1;
                let context = ptr::from_ref(context).cast::<u8>();
                let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
                let seq = kernel_pointer::<u8>(meta.seq);
                let seq_num = low32(meta.seq_num);
                let map: *const kernel::BpfMap =
                    trusted_argument::<kernel::BpfMap>(context, 1).as_ptr();
                // SAFETY: a non-null `ctx->key` points to the `key_size` bytes
                // of the element of the map the attach names, read-only.
                let key = unsafe {
                    load_kptr(context, 16).cast::<[u8; $key_size]>().as_ref()
                };
                // SAFETY: a non-null `ctx->value` points to the `value_size`
                // bytes of the element of the map the attach names.
                let val = unsafe {
                    load_kptr(context, 24).cast::<[u8; $value_size]>().as_mut()
                };
                let tmp_val: u64 = 0;
                if *in_test_mode {
                    let (Some(key), Some(val)) = (key, val) else {
                        return 0;
                    };
                    let mut tmp_key = [0_u8; 12];
                    store64(tmp_key.as_mut_ptr(), 0, load64(key.as_ptr(), 0));
                    store32(tmp_key.as_mut_ptr(), 8, load32(key.as_ptr(), 8));
                    if bpf_map_update_elem(
                        hashmap1,
                        tmp_key.as_ptr(),
                        (&raw const tmp_val).cast(),
                        0,
                    ).cast_signed() != 0
                    {
                        return 0;
                    }
                    if bpf_map_delete_elem(hashmap1, tmp_key.as_ptr()).cast_signed() != 0 {
                        return 0;
                    }
                    *key_sum_a = key_sum_a.wrapping_add(low32(load32(key.as_ptr(), 0)));
                    *key_sum_b = key_sum_b.wrapping_add(low32(load32(key.as_ptr(), 4)));
                    *key_sum_c = key_sum_c.wrapping_add(low32(load32(key.as_ptr(), 8)));
                    *val_sum = val_sum.wrapping_add(load64(val.as_ptr(), 0));
                    return 0;
                }
                if seq_num == 0 {
                    seq_printf(seq, b"map dump starts\n\0", []);
                }
                let (Some(key), Some(val)) = (key, val) else {
                    seq_printf(seq, b"map dump ends\n\0", []);
                    return 0;
                };
                seq_printf(
                    seq,
                    b"%d: (%x %d %x) (%llx)\n\0",
                    [
                        sext32(probe32(map, field!(BpfMap, id))),
                        sext32(load32(key.as_ptr(), 0)),
                        sext32(load32(key.as_ptr(), 4)),
                        sext32(load32(key.as_ptr(), 8)),
                        load64(val.as_ptr(), 0),
                    ],
                );
                0
            }
        )+
    }

    hash_map! {
        dump_bpf_hash_map(12, 8);
        dump_bpf_hash_map_hashmap2(8, 8);
        dump_bpf_hash_map_hashmap3(12, 4);
    }

    #[inline(never)]
    fn sleepable_dummy_dump(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
    ) -> u64 {
        sleepable();
        let meta = trusted_argument::<kernel::BpfIterMeta>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        if seq_num == 0 {
            seq_printf(seq, b"map dump starts\n\0", []);
        }
        0
    }

    #[inline(never)]
    fn sleepable_dummy_dump_hashmap1(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
    ) -> u64 {
        sleepable();
        ended()
    }

    holds!(dump_bpf_hash_map => [LinuxSafe, XDP]);
    pending!(sleepable_dummy_dump => [LinuxSafe, XDP]);
    breaks!(
        dump_bpf_hash_map_hashmap2,
        dump_bpf_hash_map_hashmap3,
        sleepable_dummy_dump_hashmap1,
        => [LinuxSafe, XDP]
    );
};

/// `progs/bpf_iter_bpf_array_map.c:26` to `:53`, `dump_bpf_array_map`: an
/// `iter/bpf_map_elem` program over `arraymap1` (`__u32` keys, `__u64`
/// values) that writes the 4 bytes of the key and the 8 bytes of the value
/// of a non-null element, adds them to the `.bss` globals `key_sum` and
/// `val_sum`, updates `hashmap1` (`__u64` keys, `__u32` values) at the value
/// with the value, stores the key into the value `bpf_map_lookup_elem`
/// answers there where it stands non-null, and stores the key into the
/// element value. The program takes the 4 slots of `struct
/// bpf_iter__bpf_map_elem` as its context and reads `key` and `value` as
/// the `Option` of a reference to the 4-byte key and the 8-byte value of
/// `arraymap1`, the map the attach names. The subtests `bpf_array_map` and
/// `bpf_array_map_iter_fd`
/// of `prog_tests/bpf_iter.c` state `ASSERT_OK_PTR(skel,
/// "bpf_iter_bpf_array_map__open_and_load")` and attach it to `arraymap1`:
/// the kernel loads and attaches the program.
const _: () = {
    static HASHMAP1: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 4, 10, 0);

    #[inline(never)]
    fn dump_bpf_array_map(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
        key_sum: &mut u32,
        val_sum: &mut u64,
    ) -> u64 {
        let hashmap1 = &raw const HASHMAP1;
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        // SAFETY: a non-null `ctx->key` points to the 4-byte key of the
        // element of `arraymap1`, the map the attach names, read-only.
        let key = unsafe { load_kptr(context, 16).cast::<[u8; 4]>().as_ref() };
        // SAFETY: a non-null `ctx->value` points to the 8-byte value of the
        // element of `arraymap1`.
        let val = unsafe { load_kptr(context, 24).cast::<[u8; 8]>().as_mut() };
        let (Some(key), Some(val)) = (key, val) else {
            return 0;
        };
        bpf_seq_write(seq, key.as_ptr(), 4);
        bpf_seq_write(seq, val.as_ptr(), 8);
        *key_sum = key_sum.wrapping_add(low32(load32(key.as_ptr(), 0)));
        *val_sum = val_sum.wrapping_add(load64(val.as_ptr(), 0));
        bpf_map_update_elem(hashmap1, val.as_ptr(), val.as_ptr(), 0);
        let hmap_val = bpf_map_lookup_elem(hashmap1, val.as_ptr());
        if !hmap_val.is_null() {
            store32(hmap_val, 0, load32(key.as_ptr(), 0));
        }
        store64(val.as_mut_ptr(), 0, load32(key.as_ptr(), 0));
        0
    }

    pending!(dump_bpf_array_map => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_bpf_percpu_array_map.c:21` to `:40` and
/// `progs/bpf_iter_bpf_percpu_hash_map.c:29` to `:50`,
/// `dump_bpf_percpu_array_map` and `dump_bpf_percpu_hash_map`:
/// `iter/bpf_map_elem` programs over a per-CPU array of `__u32` keys and a
/// per-CPU hash of 12-byte `struct key_t` keys, both of `__u32` values, that
/// add the key (or its `a`, `b` and `c`) to the `.bss` sums and the first 4
/// bytes of each of the `num_cpus` 8-byte slots of the value to `val_sum`,
/// `num_cpus` the `.rodata` count the loader writes (`__u32` and `__s32`),
/// an argument of the body. Each program takes the 4 slots of `struct
/// bpf_iter__bpf_map_elem` as its context, reads `key` as the `Option` of a
/// reference to the key of the map the attach names and `value` as the
/// `Option` of the `num_cpus` 8-byte slots of its per-CPU value; the `.bss`
/// sums of the hash program read as the fields of one `#[repr(C)]` struct.
/// The subtests `bpf_percpu_array_map` and `bpf_percpu_hash_map` of
/// `prog_tests/bpf_iter.c` state `ASSERT_OK_PTR` on their `__load` and attach
/// them to `arraymap1` and `hashmap1`: the kernel loads and attaches both
/// programs.
const _: () = {
    #[repr(C)]
    struct Bss {
        key_sum_a: u32,
        key_sum_b: u32,
        key_sum_c: u32,
        val_sum: u32,
    }

    /// The `key` and the per-CPU `value` of a `struct bpf_iter__bpf_map_elem`
    /// context: the `Option` of a reference to the `N`-byte key of the map
    /// the attach names, and of the `num_cpus` 8-byte slots of its per-CPU
    /// value.
    #[inline(always)]
    fn percpu_element<'a, const N: usize>(
        context: *const BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
        num_cpus: usize,
    ) -> (Option<&'a [u8; N]>, Option<&'a [[u8; 8]]>) {
        let context = context.cast::<u8>();
        // SAFETY: a non-null `ctx->key` points to the `N` bytes of the key of
        // the element, read-only.
        let key = unsafe { load_kptr(context, 16).cast::<[u8; N]>().as_ref() };
        let value = load_kptr(context, 24).cast::<[u8; 8]>();
        if value.is_null() {
            return (key, None);
        }
        // SAFETY: a non-null `ctx->value` points to one 8-byte slot of the
        // value per possible CPU, `num_cpus` the count the loader writes.
        (
            key,
            Some(unsafe { core::slice::from_raw_parts(value, num_cpus) }),
        )
    }

    #[inline(never)]
    fn dump_bpf_percpu_array_map(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
        num_cpus: u32,
        key_sum: &mut u32,
        val_sum: &mut u32,
    ) -> u64 {
        let (key, pptr) = percpu_element::<4>(
            ptr::from_ref(context),
            offset(u64::from(num_cpus)),
        );
        let (Some(key), Some(pptr)) = (key, pptr) else {
            return 0;
        };
        let num_cpus = pptr.len();
        *key_sum = key_sum.wrapping_add(low32(load32(key.as_ptr(), 0)));
        let mut i = 0;
        while i < num_cpus {
            *val_sum = val_sum.wrapping_add(low32(load32(pptr[i].as_ptr(), 0)));
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn dump_bpf_percpu_hash_map(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
        num_cpus: i32,
        bss: &mut Bss,
    ) -> u64 {
        let (key, pptr) = percpu_element::<12>(
            ptr::from_ref(context),
            offset(u64::from(num_cpus.max(0).cast_unsigned())),
        );
        let (Some(key), Some(pptr)) = (key, pptr) else {
            return 0;
        };
        let num_cpus = pptr.len();
        bss.key_sum_a =
            bss.key_sum_a.wrapping_add(low32(load32(key.as_ptr(), 0)));
        bss.key_sum_b =
            bss.key_sum_b.wrapping_add(low32(load32(key.as_ptr(), 4)));
        bss.key_sum_c =
            bss.key_sum_c.wrapping_add(low32(load32(key.as_ptr(), 8)));
        let mut i = 0;
        while i < num_cpus {
            bss.val_sum =
                bss.val_sum.wrapping_add(low32(load32(pptr[i].as_ptr(), 0)));
            i += 1;
        }
        0
    }

    pending!(
        dump_bpf_percpu_array_map,
        dump_bpf_percpu_hash_map,
        => [LinuxSafe, XDP]
    );
};

/// `progs/bpf_iter_bpf_rhash_map.c:21` to `:34`, `dump_bpf_rhash_map`: an
/// `iter/bpf_map_elem` program over `rhashmap` (`__u32` keys, `__u64`
/// values) that adds the key and the value of a non-null element to the
/// `.bss` globals `key_sum` and `val_sum` and counts `elem_count`.
/// `prog_tests/rhash.c` states `ASSERT_OK(err,
/// "bpf_iter_bpf_rhash_map__load")` and attaches it to `rhashmap`: the
/// kernel loads and attaches the program.
const _: () = {
    #[inline(never)]
    fn dump_bpf_rhash_map(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
        key_sum: &mut u32,
        val_sum: &mut u64,
        elem_count: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let key = buffer_argument::<4>(context, 2);
        let val = buffer_argument_mut::<8>(context, 3);
        let (Some(key), Some(val)) = (key, val) else {
            return 0;
        };
        *key_sum = key_sum.wrapping_add(low32(load32(key.as_ptr(), 0)));
        *val_sum = val_sum.wrapping_add(load64(val.as_ptr(), 0));
        *elem_count = elem_count.wrapping_add(1);
        0
    }

    pending!(dump_bpf_rhash_map => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_ipv6_route.c:11` to `:56`, `dump_ipv6_route`: an
/// `iter/ipv6_route` program over a non-null `ctx->rt` (`struct fib6_info`:
/// `fib6_ref` 44, `fib6_dst` 80 with `plen` at 96, `fib6_flags` 100,
/// `fib6_src` 104 with `plen` at 120, `fib6_metric` 144, `nh` 192,
/// `fib6_nh` 200) that takes `fib6_nh` from `&rt->fib6_nh[0]`, or from
/// `&nh->nh_info->fib6_nh` (`nh_info` 128 of `struct nexthop`, `fib6_nh` 32
/// of `struct nh_info`) where `rt->nh` stands non-null, and prints the
/// destination, the source where the `__kconfig` `CONFIG_IPV6_SUBTREES`
/// holds, the gateway where `fib_nh_gw_family` (14) stands nonzero (adding
/// `RTF_GATEWAY`, 2, to the flags), and the metric, the reference count, the
/// flags and `dev->name` (288 of `struct net_device`) where `fib_nh_dev` (0)
/// stands non-null. The subtest `ipv6_route` of `prog_tests/bpf_iter.c`
/// states `ASSERT_OK_PTR(skel, "bpf_iter_ipv6_route__open_and_load")`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn dump_ipv6_route(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Ipv6Route,
        >,
        config_ipv6_subtrees: bool,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let rt = nullable_argument::<kernel::Fib6Info>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr);
        if rt.is_null() {
            return 0;
        }
        let mut fib6_nh: *const kernel::Fib6Nh =
            field_of(rt, field!(Fib6Info, fib6_nh)).cast();
        let mut flags = low32(probe32(rt, field!(Fib6Info, fib6_flags)));
        let nh: *const kernel::Nexthop = probe_ptr(rt, field!(Fib6Info, nh));
        if !probe_ptr::<_, u8>(rt, field!(Fib6Info, nh)).is_null() {
            fib6_nh = field_of(
                probe_ptr::<_, kernel::NhInfo>(nh, field!(Nexthop, nh_info)),
                field!(NhInfo, fib6_nh),
            )
            .cast();
        }
        seq_printf(
            seq,
            b"%pi6 %02x \0",
            [
                address(field_of(rt, field!(Fib6Info, fib6_dst.addr))),
                sext32(probe32(rt, field!(Fib6Info, fib6_dst.plen))),
            ],
        );
        if config_ipv6_subtrees {
            seq_printf(
                seq,
                b"%pi6 %02x \0",
                [
                    address(field_of(rt, field!(Fib6Info, fib6_src.addr))),
                    sext32(probe32(rt, field!(Fib6Info, fib6_src.plen))),
                ],
            );
        } else {
            seq_printf(seq, b"00000000000000000000000000000000 00 \0", []);
        }
        if probe8(fib6_nh, field!(Fib6Nh, nh_common.nhc_gw_family)) != 0 {
            flags |= 2;
            seq_printf(
                seq,
                b"%pi6 \0",
                [address(field_of(fib6_nh, field!(Fib6Nh, nh_common.nhc_gw)))],
            );
        } else {
            seq_printf(seq, b"00000000000000000000000000000000 \0", []);
        }
        let dev: *const kernel::NetDevice =
            probe_ptr(fib6_nh, field!(Fib6Nh, nh_common.nhc_dev));
        if !dev.is_null() {
            seq_printf(
                seq,
                b"%08x %08x %08x %08x %8s\n\0",
                [
                    probe32(rt, field!(Fib6Info, fib6_metric)),
                    sext32(probe32(rt, field!(Fib6Info, fib6_ref))),
                    0,
                    u64::from(flags),
                    address(field_of(dev, field!(NetDevice, name))),
                ],
            );
        } else {
            seq_printf(
                seq,
                b"%08x %08x %08x %08x\n\0",
                [
                    probe32(rt, field!(Fib6Info, fib6_metric)),
                    sext32(probe32(rt, field!(Fib6Info, fib6_ref))),
                    0,
                    u64::from(flags),
                ],
            );
        }
        0
    }

    pending!(dump_ipv6_route => [LinuxSafe, XDP]);
};

/// `*(u16 *)&object->field` through a BTF pointer of the kernel, `off` the
/// [`field`] offset: the probe load of 2 bytes the JIT turns it into, zero
/// where the address faults.
#[inline(always)]
fn probe16<T>(object: *const T, off: usize) -> u64 {
    let mut half = 0_u16;
    bpf_probe_read_kernel((&raw mut half).cast(), 2, field_of(object, off));
    u64::from(half)
}

/// `progs/bpf_iter_netlink.c:9` to `:63`, `dump_netlink`: an
/// `iter/netlink` program over a non-null `ctx->sk` (`struct netlink_sock`:
/// `sk` 0, `portid` 792, `groups` 816, `cb_running` 865) that prints the
/// header where `seq_num` stands 0, the socket and `sk_protocol` (532 of
/// `struct sock`), the first word of `groups` read with
/// `bpf_probe_read_kernel` where `groups` stands non-null, `portid`,
/// `sk_rmem_alloc` (192), `sk_wmem_alloc` (372) minus 1, `cb_running` and
/// `sk_refcnt` (128), and `sk_drops` (136) with the inode number `i_ino`
/// (64 of `struct inode`) read through the `__noinline` `SOCK_INODE` of
/// `sk_socket` (288), the `vfs_inode` at 128 of `struct socket_alloc`. The
/// subtest `netlink` of `prog_tests/bpf_iter.c` states `ASSERT_OK_PTR(skel,
/// "bpf_iter_netlink__open_and_load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    #[allow(non_snake_case)]
    fn SOCK_INODE(socket: *const kernel::Socket) -> *const kernel::Inode {
        socket
            .cast::<u8>()
            .wrapping_sub(field!(SocketAlloc, socket))
            .wrapping_add(field!(SocketAlloc, vfs_inode))
            .cast()
    }

    #[inline(never)]
    fn dump_netlink(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Netlink,
        >,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let nlk = nullable_argument::<kernel::NetlinkSock>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr);
        let mut group: u64 = 0;
        let mut ino: u64 = 0;
        if nlk.is_null() {
            return 0;
        }
        if seq_num == 0 {
            seq_printf(
                seq,
                b"sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n\0",
                [],
            );
        }
        let s: *const kernel::Sock =
            field_of(nlk, field!(NetlinkSock, sk)).cast();
        seq_printf(
            seq,
            b"%pK %-3d \0",
            [address(s), probe16(s, field!(Sock, sk_protocol))],
        );
        if probe_ptr::<_, u8>(nlk, field!(NetlinkSock, groups)).is_null() {
            group = 0;
        } else {
            bpf_probe_read_kernel(
                (&raw mut group).cast(),
                8,
                probe_ptr::<_, u8>(nlk, field!(NetlinkSock, groups)),
            );
        }
        seq_printf(
            seq,
            b"%-10u %08x %-8d %-8d %-5d %-8d \0",
            [
                probe32(nlk, field!(NetlinkSock, portid)),
                u64::from(low32(group)),
                sext32(probe32(s, field!(Sock, sk_backlog.rmem_alloc))),
                sext32(u64::from(
                    low32(probe32(s, field!(Sock, sk_wmem_alloc)))
                        .wrapping_sub(1),
                )),
                probe8(nlk, field!(NetlinkSock, cb_running)),
                sext32(probe32(s, field!(Sock, __sk_common.skc_refcnt))),
            ],
        );
        let sk: *const kernel::Socket = probe_ptr(s, field!(Sock, sk_socket));
        if sk.is_null() {
            ino = 0;
        } else {
            let inode = SOCK_INODE(sk);
            bpf_probe_read_kernel(
                (&raw mut ino).cast(),
                8,
                field_of(inode, field!(Inode, i_ino)),
            );
        }
        seq_printf(
            seq,
            b"%-8u %-8lu\n\0",
            [sext32(probe32(s, field!(Sock, sk_drops))), ino],
        );
        0
    }

    pending!(dump_netlink => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_tasks.c:20` to `:198`: `dump_task`, an `iter/task`
/// program that prints the `.data` string `info` for the null task, counts
/// `num_unknown_tid` or `num_known_tid` by `task->pid` against the `.bss`
/// `tid`, and prints `tgid` and `pid`; and `dump_task_sleepable`, an
/// `iter.s/task` program that reads 4 bytes at null and at `PT_REGS_IP` of
/// `bpf_task_pt_regs(task)` (`ip` 128 of `struct pt_regs`) with
/// `bpf_copy_from_user_task`, reads null and the `.bss` `user_ptr` and
/// `user_ptr_long` with `bpf_copy_from_user_task_str` into the frame arrays
/// `task_str1` (10 bytes of `'a'`), `task_str2`, `task_str3` and
/// `task_str4` (20 bytes of `'a'`) and the static `.bss` arrays `big_str1`
/// (5000 bytes), `big_str2` (5005) and `big_str3` (4996), checks each answer
/// with `bpf_strncmp` and the bytes at the edges, walks the 4999 bytes of
/// `big_str1` for the alternating `'b'` and `'a'`, printing `info` (a static
/// `.rodata` string) and returning 0 at the first mismatch, counts the four
/// `.bss` counters and prints `tgid`, `pid` and `user_data`. The subtests
/// `task_tid`, `task_pid`, `task_pidfd` and `task_sleepable` of
/// `prog_tests/bpf_iter.c` state `ASSERT_OK_PTR(skel,
/// "bpf_iter_tasks__open_and_load")`: the kernel loads both programs.
const _: () = {
    const INFO: &[u8; 16] = b"    === END ===\0";

    #[inline(never)]
    fn dump_task(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Task,
        >,
        info: &[u8; 16],
        tid: &u32,
        num_unknown_tid: &mut i32,
        num_known_tid: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let task = nullable_argument::<kernel::TaskStruct>(context, 1)
            .map(Trusted::get);
        let Some(task) = task else {
            seq_printf(seq, b"%s\n\0", [address(info.as_ptr())]);
            return 0;
        };
        if task.pid != tid.cast_signed() {
            *num_unknown_tid = num_unknown_tid.wrapping_add(1);
        } else {
            *num_known_tid = num_known_tid.wrapping_add(1);
        }
        if seq_num == 0 {
            seq_printf(seq, b"    tgid      gid\n\0", []);
        }
        seq_printf(
            seq,
            b"%8d %8d\n\0",
            [
                i64::from(task.tgid).cast_unsigned(),
                i64::from(task.pid).cast_unsigned(),
            ],
        );
        0
    }

    #[inline(always)]
    fn end(seq: *const u8) -> u64 {
        seq_printf(seq, b"%s\n\0", [address(INFO.as_ptr())]);
        0
    }

    #[inline(never)]
    fn dump_task_sleepable(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Task,
        >,
        user_ptr: &u64,
        user_ptr_long: &u64,
        pid: &u32,
        big_str1: &mut [u8; 5000],
        big_str2: &mut [u8; 5005],
        big_str3: &mut [u8; 4996],
        num_expected_failure_copy_from_user_task: &mut i32,
        num_expected_failure_copy_from_user_task_str: &mut i32,
        num_success_copy_from_user_task: &mut i32,
        num_success_copy_from_user_task_str: &mut i32,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let task = nullable_argument::<kernel::TaskStruct>(context, 1)
            .map(Trusted::get);
        let mut task_str1 = *b"aaaaaaaaaa";
        let mut task_str2 = MaybeUninit::<[u8; 10]>::uninit();
        let mut task_str3 = MaybeUninit::<[u8; 10]>::uninit();
        let mut task_str4 = *b"aaaaaaaaaaaaaaaaaaaa";
        let mut user_data: u32 = 0;
        let user_ptr: *const u8 =
            ptr::with_exposed_provenance(offset(*user_ptr));
        let user_ptr_long: *const u8 =
            ptr::with_exposed_provenance(offset(*user_ptr_long));
        let Some(task) = task else {
            return end(seq);
        };
        let mut ptr: *const u8 = ptr::null();
        let ret = bpf_copy_from_user_task(
            (&raw mut user_data).cast(),
            4,
            ptr,
            task,
            0,
        )
        .cast_signed();
        if ret != 0 {
            *num_expected_failure_copy_from_user_task =
                num_expected_failure_copy_from_user_task.wrapping_add(1);
        } else {
            return end(seq);
        }
        let regs = bpf_task_pt_regs(task);
        if regs.is_null() {
            return end(seq);
        }
        ptr = probe_ptr(regs.cast::<kernel::PtRegs>(), field!(PtRegs, ip));
        let ret = bpf_copy_from_user_task(
            (&raw mut user_data).cast(),
            4,
            ptr,
            task,
            0,
        )
        .cast_signed();
        if ret != 0 {
            return end(seq);
        }
        *num_success_copy_from_user_task =
            num_success_copy_from_user_task.wrapping_add(1);
        ptr = ptr::null();
        let ret = low32(bpf_copy_from_user_task_str(
            task_str1.as_mut_ptr(),
            10,
            ptr,
            task,
            0,
        ))
        .cast_signed();
        if ret >= 0 || task_str1[9] != b'a' || task_str1[0] != 0 {
            return end(seq);
        }
        let ret = low32(bpf_copy_from_user_task_str(
            task_str1.as_mut_ptr(),
            10,
            ptr,
            task,
            1,
        ))
        .cast_signed();
        if ret >= 0 || task_str1[9] != 0 || task_str1[0] != 0 {
            return end(seq);
        }
        *num_expected_failure_copy_from_user_task_str =
            num_expected_failure_copy_from_user_task_str.wrapping_add(1);
        let ret = low32(bpf_copy_from_user_task_str(
            task_str2.as_mut_ptr().cast(),
            10,
            user_ptr,
            task,
            0,
        ))
        .cast_signed();
        if bpf_strncmp(task_str2.as_ptr().cast(), 10, b"test_data\0\0".as_ptr())
            .cast_signed()
            != 0
            || ret != 10
            || task.tgid != pid.cast_signed()
        {
            return end(seq);
        }
        let ret = low32(bpf_copy_from_user_task_str(
            task_str3.as_mut_ptr().cast(),
            2,
            user_ptr,
            task,
            0,
        ))
        .cast_signed();
        if bpf_strncmp(task_str3.as_ptr().cast(), 2, b"t\0\0".as_ptr())
            .cast_signed()
            != 0
            || ret != 2
        {
            return end(seq);
        }
        let ret = low32(bpf_copy_from_user_task_str(
            task_str4.as_mut_ptr(),
            20,
            user_ptr,
            task,
            0,
        ))
        .cast_signed();
        if bpf_strncmp(task_str4.as_ptr(), 10, b"test_data\0\0".as_ptr())
            .cast_signed()
            != 0
            || ret != 10
            || task_str4[19] != b'a'
        {
            return end(seq);
        }
        let ret = low32(bpf_copy_from_user_task_str(
            task_str4.as_mut_ptr(),
            20,
            user_ptr,
            task,
            1,
        ))
        .cast_signed();
        if bpf_strncmp(task_str4.as_ptr(), 10, b"test_data\0\0".as_ptr())
            .cast_signed()
            != 0
            || ret != 10
            || task_str4[19] != 0
        {
            return end(seq);
        }
        let ret = low32(bpf_copy_from_user_task_str(
            big_str1.as_mut_ptr(),
            5000,
            user_ptr,
            task,
            0,
        ))
        .cast_signed();
        if bpf_strncmp(big_str1.as_ptr(), 10, b"test_data\0\0".as_ptr())
            .cast_signed()
            != 0
            || ret != 10
        {
            return end(seq);
        }
        let ret = low32(bpf_copy_from_user_task_str(
            big_str1.as_mut_ptr(),
            5000,
            user_ptr_long,
            task,
            1,
        ))
        .cast_signed();
        if bpf_strncmp(big_str1.as_ptr(), 4, b"baba\0".as_ptr()).cast_signed()
            != 0
            || ret != 5000
            || bpf_strncmp(big_str1[4996..].as_ptr(), 4, b"bab\0\0".as_ptr())
                .cast_signed()
                != 0
        {
            return end(seq);
        }
        let mut i = 0;
        while i < 4999 {
            if i % 2 == 0 {
                if big_str1[i] != b'b' {
                    return end(seq);
                }
            } else if big_str1[i] != b'a' {
                return end(seq);
            }
            i += 1;
        }
        let ret = low32(bpf_copy_from_user_task_str(
            big_str2.as_mut_ptr(),
            5005,
            user_ptr_long,
            task,
            1,
        ))
        .cast_signed();
        if bpf_strncmp(big_str2.as_ptr(), 4, b"baba\0".as_ptr()).cast_signed()
            != 0
            || ret != 5000
            || bpf_strncmp(big_str2[4996..].as_ptr(), 5, b"bab\0\0\0".as_ptr())
                .cast_signed()
                != 0
        {
            return end(seq);
        }
        let ret = low32(bpf_copy_from_user_task_str(
            big_str3.as_mut_ptr(),
            4996,
            user_ptr_long,
            task,
            0,
        ))
        .cast_signed();
        if bpf_strncmp(big_str3.as_ptr(), 4, b"baba\0".as_ptr()).cast_signed()
            != 0
            || ret != 4996
            || bpf_strncmp(big_str3[4992..].as_ptr(), 4, b"bab\0\0".as_ptr())
                .cast_signed()
                != 0
        {
            return end(seq);
        }
        *num_success_copy_from_user_task_str =
            num_success_copy_from_user_task_str.wrapping_add(1);
        if seq_num == 0 {
            seq_printf(seq, b"    tgid      gid     data\n\0", []);
        }
        seq_printf(
            seq,
            b"%8d %8d %8d\n\0",
            [
                i64::from(task.tgid).cast_unsigned(),
                i64::from(task.pid).cast_unsigned(),
                u64::from(user_data),
            ],
        );
        0
    }

    holds!(dump_task => [LinuxSafe, XDP]);
    pending!(dump_task_sleepable => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_task_stack.c:12` to `:68`: `dump_task_stack`, an
/// `iter/task` program that fills the `.bss` array `entries` (64 `unsigned
/// long`) with `bpf_get_task_stack(task, entries, 512, 0)`, returns 0 for a
/// negative answer, and prints `pid`, the entry count and each entry the
/// answer covers; and `get_task_user_stacks`, which takes the user stack
/// (`BPF_F_USER_STACK`, `1 << 8`), returns 0 for an answer at or below 0,
/// counts `num_user_stacks` and writes the `buf_sz = res` bytes of
/// `entries` with `bpf_seq_write`. The subtest `task_stack` of
/// `prog_tests/bpf_iter.c` states `ASSERT_OK_PTR(skel,
/// "bpf_iter_task_stack__open_and_load")`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn dump_task_stack(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Task,
        >,
        entries: &mut [u64; 64],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let task = nullable_argument::<kernel::TaskStruct>(context, 1)
            .map(Trusted::get);
        let Some(task) = task else {
            return 0;
        };
        let retlen = bpf_get_task_stack(
            ptr::from_ref(task).cast(),
            entries.as_mut_ptr().cast(),
            u64::from(64_u32 * 8),
            0,
        )
        .cast_signed();
        if retlen < 0 {
            return 0;
        }
        seq_printf(
            seq,
            b"pid: %8u num_entries: %8u\n\0",
            [
                i64::from(task.pid).cast_unsigned(),
                retlen.cast_unsigned() / 8,
            ],
        );
        let mut i: i64 = 0;
        while i < 64 {
            if retlen.cast_unsigned() > i.cast_unsigned().wrapping_mul(8) {
                seq_printf(
                    seq,
                    b"[<0>] %pB\n\0",
                    [entries[offset(i.cast_unsigned())]],
                );
            }
            i += 1;
        }
        seq_printf(seq, b"\n\0", []);
        0
    }

    #[inline(never)]
    fn get_task_user_stacks(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Task,
        >,
        entries: &mut [u64; 64],
        num_user_stacks: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let task = nullable_argument::<kernel::TaskStruct>(context, 1)
            .map(Trusted::get);
        let mut buf_sz: u64 = 0;
        let Some(task) = task else {
            return 0;
        };
        let res = bpf_get_task_stack(
            ptr::from_ref(task).cast(),
            entries.as_mut_ptr().cast(),
            u64::from(64_u32 * 8),
            1 << 8,
        )
        .cast_signed();
        if res <= 0 {
            return 0;
        }
        *num_user_stacks = num_user_stacks.wrapping_add(1);
        buf_sz = buf_sz.wrapping_add(res.cast_unsigned());
        bpf_seq_write(seq, entries.as_ptr().cast(), u64::from(low32(buf_sz)));
        0
    }

    pending!(dump_task_stack, get_task_user_stacks => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_task_file.c:13` to `:40`, `dump_task_file`: an
/// `iter/task_file` program over a non-null task and file that resets the
/// `.bss` `count` and prints the header where `seq_num` stands 0, counts
/// `count` for a thread of the `.bss` `tgid`, counts `unique_tgid_count` at
/// each new `tgid` it keeps in `last_tgid`, and prints `tgid`, `pid`, `fd`
/// and `file->f_op` (8 of `struct file`). The subtest `task_file` of
/// `prog_tests/bpf_iter.c` states `ASSERT_OK_PTR(skel,
/// "bpf_iter_task_file__open_and_load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn dump_task_file(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::TaskFile,
        >,
        count: &mut i32,
        tgid: &i32,
        last_tgid: &mut i32,
        unique_tgid_count: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let task = nullable_argument::<kernel::TaskStruct>(context, 1)
            .map(Trusted::get);
        let fd = low32(load32(context, 16));
        let file: *const kernel::File =
            nullable_argument::<kernel::File>(context, 3)
                .map_or(ptr::null(), Trusted::as_ptr);
        let Some(task) = task else {
            return 0;
        };
        if file.is_null() {
            return 0;
        }
        if seq_num == 0 {
            *count = 0;
            seq_printf(seq, b"    tgid      gid       fd      file\n\0", []);
        }
        if *tgid == task.tgid && task.tgid != task.pid {
            *count = count.wrapping_add(1);
        }
        if *last_tgid != task.tgid {
            *last_tgid = task.tgid;
            *unique_tgid_count = unique_tgid_count.wrapping_add(1);
        }
        seq_printf(
            seq,
            b"%8d %8d %8d %lx\n\0",
            [
                i64::from(task.tgid).cast_unsigned(),
                i64::from(task.pid).cast_unsigned(),
                u64::from(fd),
                probe64(file, field!(File, f_op)),
            ],
        );
        0
    }

    pending!(dump_task_file => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_task_btf.c:15` to `:49`, `dump_task_struct`: an
/// `iter/task` program that fills the static `.bss` `struct btf_ptr ptr`
/// (`ptr` 0, `type_id` 8, `flags` 12) with the task and
/// `bpf_core_type_id_kernel(struct task_struct)`, the type id the loader
/// writes, prints the header where `seq_num` stands 0, and counts the
/// answer of `bpf_seq_printf_btf(seq, &ptr, 16, 0)` into `tasks` (0) or
/// `seq_err` (any answer but `-ERANGE`, -34), returning 1 for `-E2BIG` (-7).
/// The subtest `task_btf` of `prog_tests/bpf_iter.c` states
/// `ASSERT_OK_PTR(skel, "bpf_iter_task_btf__open_and_load")`: the kernel
/// loads the program.
const _: () = {
    #[inline(never)]
    fn dump_task_struct(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Task,
        >,
        task_struct_id: u32,
        ptr: &mut [u8; 16],
        tasks: &mut i64,
        seq_err: &mut i64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let task = nullable_argument::<kernel::TaskStruct>(context, 1)
            .map(Trusted::get);
        let task = task.map_or(0, |task| address(ptr::from_ref(task)));
        store32(ptr.as_mut_ptr(), 8, u64::from(task_struct_id));
        store64(ptr.as_mut_ptr(), 0, task);
        if seq_num == 0 {
            seq_printf(seq, b"Raw BTF task\n\0", []);
        }
        let ret = bpf_seq_printf_btf(seq, ptr.as_ptr(), 16, 0).cast_signed();
        match ret {
            0 => *tasks = tasks.wrapping_add(1),
            -34 => {}
            -7 => return 1,
            _ => *seq_err = ret,
        }
        0
    }

    pending!(dump_task_struct => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_task_vmas.c:26` to `:62`, `proc_maps`: an
/// `iter/task_vma` program over a non-null task and vma (`struct
/// vm_area_struct`: `vm_start` 0, `vm_end` 8, `vm_flags` 32, `vm_pgoff` 80,
/// `vm_file` 88) that, for the `tgid` of the `.bss` `pid`, prints the range
/// and the frame string `perm_str` it fills from `VM_READ`, `VM_WRITE`,
/// `VM_EXEC` and `VM_MAYSHARE`, and for a non-null file `dev` (`f_inode` 32
/// of `struct file`, `i_sb` 40 of `struct inode`, `s_dev` 16 of `struct
/// super_block`), `bpf_d_path(&file->f_path, d_path_buf, 1024)` (`f_path`
/// 64) into the `.bss` buffer, the offset, `MAJOR(dev)`, `MINOR(dev)`,
/// `i_ino` (64) and the path; it sets `one_task_error` for another task
/// where `one_task` holds. The subtests `task_vma` and
/// `task_vma_dead_task` of `prog_tests/bpf_iter.c` state `ASSERT_OK(err,
/// "bpf_iter_task_vmas__load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn proc_maps(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::TaskVma,
        >,
        d_path_buf: &mut [u8; 1024],
        pid: &u32,
        one_task: &u32,
        one_task_error: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let task = nullable_argument::<kernel::TaskStruct>(context, 1)
            .map(Trusted::get);
        let vma: *const kernel::VmAreaStruct =
            nullable_argument::<kernel::VmAreaStruct>(context, 2)
                .map_or(ptr::null(), Trusted::as_ptr);
        let mut perm_str = *b"----\0";
        let Some(task) = task else {
            return 0;
        };
        if vma.is_null() {
            return 0;
        }
        let file: *const kernel::File =
            probe_ptr(vma, field!(VmAreaStruct, vm_file));
        if task.tgid != pid.cast_signed() {
            if *one_task != 0 {
                *one_task_error = 1;
            }
            return 0;
        }
        perm_str[0] = if probe64(vma, field!(VmAreaStruct, vm_flags)) & 0x1 != 0
        {
            b'r'
        } else {
            b'-'
        };
        perm_str[1] = if probe64(vma, field!(VmAreaStruct, vm_flags)) & 0x2 != 0
        {
            b'w'
        } else {
            b'-'
        };
        perm_str[2] = if probe64(vma, field!(VmAreaStruct, vm_flags)) & 0x4 != 0
        {
            b'x'
        } else {
            b'-'
        };
        perm_str[3] =
            if probe64(vma, field!(VmAreaStruct, vm_flags)) & 0x80 != 0 {
                b's'
            } else {
                b'p'
            };
        seq_printf(
            seq,
            b"%08llx-%08llx %s \0",
            [
                probe64(vma, field!(VmAreaStruct, vm_start)),
                probe64(vma, field!(VmAreaStruct, vm_end)),
                address(perm_str.as_ptr()),
            ],
        );
        if !file.is_null() {
            let inode: *const kernel::Inode =
                probe_ptr(file, field!(File, f_inode));
            let sb: *const kernel::SuperBlock =
                probe_ptr(inode, field!(Inode, i_sb));
            let dev = low32(probe32(sb, field!(SuperBlock, s_dev)));
            bpf_d_path(
                field_of(file, field!(File, f_path)),
                d_path_buf.as_mut_ptr(),
                1024,
            );
            seq_printf(
                seq,
                b"%08llx \0",
                [probe64(vma, field!(VmAreaStruct, vm_pgoff)) << 12],
            );
            seq_printf(
                seq,
                b"%02x:%02x %llu\0",
                [
                    u64::from(dev >> 20),
                    u64::from(dev & ((1 << 20) - 1)),
                    probe64(
                        probe_ptr::<_, kernel::Inode>(
                            file,
                            field!(File, f_inode),
                        ),
                        field!(Inode, i_ino),
                    ),
                ],
            );
            seq_printf(seq, b"\t%s\n\0", [address(d_path_buf.as_ptr())]);
        } else {
            seq_printf(seq, b"%08llx 00:00 0\n\0", [0]);
        }
        0
    }

    pending!(proc_maps => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_vma_offset.c:15` to `:37`, `get_vma_offset`: an
/// `iter/task_vma` program over a non-null task and vma that counts
/// `unique_tgid_cnt` at each new `tgid` it keeps in the `.bss`
/// `last_tgid`, and for the `tgid` of `pid` stores `address - vm_start +
/// (vm_pgoff << page_shift)` into `offset` and prints `OK` where the vma
/// covers `address`. The subtest `vma_offset` of `prog_tests/bpf_iter.c`
/// states `ASSERT_OK_PTR(skel, "bpf_iter_vma_offset__open_and_load")`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn get_vma_offset(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::TaskVma,
        >,
        unique_tgid_cnt: &mut u32,
        address: &u64,
        offset: &mut u64,
        last_tgid: &mut u32,
        pid: &u32,
        page_shift: &u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let task = nullable_argument::<kernel::TaskStruct>(context, 1)
            .map(Trusted::get);
        let vma: *const kernel::VmAreaStruct =
            nullable_argument::<kernel::VmAreaStruct>(context, 2)
                .map_or(ptr::null(), Trusted::as_ptr);
        let Some(task) = task else {
            return 0;
        };
        if vma.is_null() {
            return 0;
        }
        if *last_tgid != task.tgid.cast_unsigned() {
            *unique_tgid_cnt = unique_tgid_cnt.wrapping_add(1);
        }
        *last_tgid = task.tgid.cast_unsigned();
        if task.tgid.cast_unsigned() != *pid {
            return 0;
        }
        if probe64(vma, field!(VmAreaStruct, vm_start)) <= *address
            && probe64(vma, field!(VmAreaStruct, vm_end)) > *address
        {
            *offset = address
                .wrapping_sub(probe64(vma, field!(VmAreaStruct, vm_start)))
                .wrapping_add(
                    probe64(vma, field!(VmAreaStruct, vm_pgoff))
                        .wrapping_shl(*page_shift),
                );
            seq_printf(seq, b"OK\n\0", []);
        }
        0
    }

    pending!(get_vma_offset => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_ksym.c:10` to `:71`, `dump_ksym`: an `iter/ksym`
/// program over a non-null `struct kallsym_iter` (`pos` 0, `pos_mod_end` 8,
/// `pos_ftrace_mod_end` 16, `pos_bpf_end` 24, `value` 32, `type` 44, `name`
/// 45, `module_name` 557, `exported` 616, `show_value` 620) that prints the
/// header and returns where the low 32 bits of `seq_num` stand 0, prints
/// the size of the previous symbol from the `.bss` `last_sym_value`, keeps
/// the value where `show_value` holds, prints it with the type (raised by
/// the `static inline` `to_upper` or lowered by `to_lower` for a module
/// symbol, by `exported`), the name and the module name, and prints the
/// kind of the symbol from the four positions. The subtest `ksym` of
/// `prog_tests/bpf_iter.c` states `ASSERT_OK_PTR(skel,
/// "bpf_iter_ksym__open_and_load")`: the kernel loads the program.
const _: () = {
    #[inline(always)]
    fn to_lower(mut c: i8) -> i8 {
        if c >= b'A'.cast_signed() && c <= b'Z'.cast_signed() {
            c = c.wrapping_add((b'a' - b'A').cast_signed());
        }
        c
    }

    #[inline(always)]
    fn to_upper(mut c: i8) -> i8 {
        if c >= b'a'.cast_signed() && c <= b'z'.cast_signed() {
            c = c.wrapping_sub((b'a' - b'A').cast_signed());
        }
        c
    }

    #[inline(never)]
    fn dump_ksym(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Ksym,
        >,
        last_sym_value: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let iter = nullable_argument::<kernel::KallsymIter>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr);
        if iter.is_null() {
            return 0;
        }
        let seq_num = low32(seq_num);
        if seq_num == 0 {
            seq_printf(
                seq,
                b"ADDR TYPE NAME MODULE_NAME KIND MAX_SIZE\n\0",
                [],
            );
            return 0;
        }
        if *last_sym_value != 0 {
            seq_printf(
                seq,
                b"0x%x\n\0",
                [probe64(iter, field!(KallsymIter, value))
                    .wrapping_sub(*last_sym_value)],
            );
        } else {
            seq_printf(seq, b"\n\0", []);
        }
        let value = if probe32(iter, field!(KallsymIter, show_value)) != 0 {
            probe64(iter, field!(KallsymIter, value))
        } else {
            0
        };
        *last_sym_value = value;
        let mut r#type =
            low8(probe8(iter, field!(KallsymIter, r#type))).cast_signed();
        if probe8(iter, field!(KallsymIter, module_name)) != 0 {
            r#type = if probe32(iter, field!(KallsymIter, exported)) != 0 {
                to_upper(r#type)
            } else {
                to_lower(r#type)
            };
            seq_printf(
                seq,
                b"0x%llx %c %s [ %s ] \0",
                [
                    value,
                    i64::from(r#type).cast_unsigned(),
                    address(field_of(iter, field!(KallsymIter, name))),
                    address(field_of(iter, field!(KallsymIter, module_name))),
                ],
            );
        } else {
            seq_printf(
                seq,
                b"0x%llx %c %s \0",
                [
                    value,
                    i64::from(r#type).cast_unsigned(),
                    address(field_of(iter, field!(KallsymIter, name))),
                ],
            );
        }
        let pos = probe64(iter, field!(KallsymIter, pos)).cast_signed();
        let pos_mod_end =
            probe64(iter, field!(KallsymIter, pos_mod_end)).cast_signed();
        let pos_ftrace_mod_end =
            probe64(iter, field!(KallsymIter, pos_ftrace_mod_end))
                .cast_signed();
        let pos_bpf_end =
            probe64(iter, field!(KallsymIter, pos_bpf_end)).cast_signed();
        if pos_mod_end == 0 || pos_mod_end > pos {
            seq_printf(seq, b"MOD \0", []);
        } else if pos_ftrace_mod_end == 0 || pos_ftrace_mod_end > pos {
            seq_printf(seq, b"FTRACE_MOD \0", []);
        } else if pos_bpf_end == 0 || pos_bpf_end > pos {
            seq_printf(seq, b"BPF \0", []);
        } else {
            seq_printf(seq, b"KPROBE \0", []);
        }
        0
    }

    pending!(dump_ksym => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_bpf_sk_storage_helpers.c:16` to `:65` over `sk_stg_map`
/// (an `int` socket storage): `delete_bpf_sk_storage_map`, an
/// `iter/bpf_sk_storage_map` program that deletes the storage of a non-null
/// `ctx->sk`; `fill_socket_owner`, an `iter/task_file` program that stores
/// the `tgid` of the task into the storage `bpf_sk_storage_get` answers for
/// `sock->sk` (24 of `struct socket`) of `bpf_sock_from_file(file)`; and
/// `negate_socket_local_storage`, an `iter/tcp` program that negates the
/// storage of `ctx->sk_common`. The subtests `bpf_sk_storage_delete` and
/// `bpf_sk_storage_get` of `prog_tests/bpf_iter.c` state
/// `ASSERT_OK_PTR(skel, "bpf_iter_bpf_sk_storage_helpers__open_and_load")`:
/// the kernel loads the three programs.
const _: () = {
    static SK_STG_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 4, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn delete_bpf_sk_storage_map(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfSkStorageMap,
        >,
    ) -> u64 {
        let sk_stg_map = &raw const SK_STG_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        if let Some(sk) = nullable_argument::<kernel::Sock>(ctx, 2) {
            bpf_sk_storage_delete(sk_stg_map, sk.as_ptr().cast());
        }
        0
    }

    #[inline(never)]
    fn fill_socket_owner(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::TaskFile,
        >,
    ) -> u64 {
        let sk_stg_map = &raw const SK_STG_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let Some(task) = nullable_argument::<kernel::TaskStruct>(ctx, 1) else {
            return 0;
        };
        let Some(file) = nullable_argument::<kernel::File>(ctx, 3) else {
            return 0;
        };
        let sock = bpf_sock_from_file(file.as_ptr().cast());
        if sock.is_null() {
            return 0;
        }
        let sock_tgid = bpf_sk_storage_get(
            sk_stg_map,
            probe_ptr(sock.cast::<kernel::Socket>(), field!(Socket, sk)),
            ptr::null_mut(),
            0,
        );
        if sock_tgid.is_null() {
            return 0;
        }
        store32(sock_tgid, 0, u64::from(task.tgid.cast_unsigned()));
        0
    }

    #[inline(never)]
    fn negate_socket_local_storage(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Tcp,
        >,
    ) -> u64 {
        let sk_stg_map = &raw const SK_STG_MAP;
        let sk_common = nullable_argument::<kernel::SockCommon>(
            ptr::from_ref(context).cast::<u8>(),
            1,
        )
        .map_or(ptr::null(), Trusted::as_ptr)
        .cast::<u8>();
        if sk_common.is_null() {
            return 0;
        }
        let sock_tgid = bpf_sk_storage_get(
            sk_stg_map,
            sk_common.cast(),
            ptr::null_mut(),
            0,
        );
        if sock_tgid.is_null() {
            return 0;
        }
        let negated = low32(load32(sock_tgid, 0)).cast_signed().wrapping_neg();
        store32(sock_tgid, 0, u64::from(negated.cast_unsigned()));
        0
    }

    pending!(
        delete_bpf_sk_storage_map,
        fill_socket_owner,
        negate_socket_local_storage,
        => [LinuxSafe, XDP]
    );
};

/// `progs/bpf_iter_bpf_sk_storage_map.c:21` to `:52` over `sk_stg_map` (an
/// `int` socket storage): `rw_bpf_sk_storage_map`, an
/// `iter/bpf_sk_storage_map` program that counts `ipv6_sk_count` for a
/// socket of `sk_family` (16) `AF_INET6` (10), adds the 4-byte value to
/// `val_sum` and adds `to_add_val` to it; and
/// `oob_write_bpf_sk_storage_map`, which stores `0xdeadbeef` at `val + 1`,
/// past the 4 bytes of the value. The subtests `bpf_sk_storage_map` and
/// `bpf_sk_storage_map_iter_fd` of `prog_tests/bpf_iter.c` state
/// `ASSERT_OK_PTR(skel, "bpf_iter_bpf_sk_storage_map__open_and_load")`,
/// `ASSERT_EQ(err, -EACCES, "attach_oob_write_iter")` on the attach of
/// `oob_write_bpf_sk_storage_map` to `sk_stg_map` and `ASSERT_OK_PTR(link,
/// "attach_iter")` on the attach of `rw_bpf_sk_storage_map`: the kernel loads
/// both programs, attaches `rw_bpf_sk_storage_map` and ends the attach of
/// `oob_write_bpf_sk_storage_map`, whose `max_rdwr_access` of 8 passes the
/// value size 4.
const _: () = {
    #[inline(never)]
    fn rw_bpf_sk_storage_map(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfSkStorageMap,
        >,
        val_sum: &mut u32,
        ipv6_sk_count: &mut u32,
        to_add_val: &u32,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let Some(sk) = nullable_argument::<kernel::Sock>(ctx, 2) else {
            return 0;
        };
        let Some(val) = buffer_argument_mut::<4>(ctx, 3) else {
            return 0;
        };
        if sk.__sk_common.skc_family == 10 {
            *ipv6_sk_count = ipv6_sk_count.wrapping_add(1);
        }
        *val_sum = val_sum.wrapping_add(low32(load32(val.as_ptr(), 0)));
        let added = low32(load32(val.as_ptr(), 0)).wrapping_add(*to_add_val);
        store32(val.as_mut_ptr(), 0, u64::from(added));
        0
    }

    #[inline(never)]
    fn oob_write_bpf_sk_storage_map(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfSkStorageMap,
        >,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = nullable_argument::<kernel::Sock>(ctx, 2);
        let val = kernel_pointer::<u8>(load64(ctx, 24)).cast_mut();
        if sk.is_none() || val.is_null() {
            return 0;
        }
        store32(val, 4, 0xdead_beef);
        0
    }

    #[inline(never)]
    fn oob_write_bpf_sk_storage_map_sk_stg_map(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfSkStorageMap,
        >,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        if nullable_argument::<kernel::Sock>(ctx, 2).is_none() {
            return 0;
        }
        let Some(val) = buffer_argument_mut::<4>(ctx, 3) else {
            return 0;
        };
        store32(val.as_mut_ptr(), 4, 0xdead_beef);
        0
    }

    pending!(
        rw_bpf_sk_storage_map,
        oob_write_bpf_sk_storage_map,
        => [LinuxSafe, XDP]
    );
    breaks!(oob_write_bpf_sk_storage_map_sk_stg_map => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_setsockopt.c:8` to `:56`, `change_tcp_cc`: an `iter/tcp`
/// program that takes `tp = bpf_skc_to_tcp_sock(ctx->sk_common)` through
/// the `bpf_tcp_sk` macro, returns 0 for a null `tp`, for a family other
/// than `AF_INET6`, a state other than `TCP_LISTEN` (10) and
/// `TCP_ESTABLISHED` (1), or a socket whose `sk_num` (14) and
/// `bpf_ntohs(sk_dport)` (12) miss the `.bss` ports, reads `TCP_CONGESTION`
/// (13) of `SOL_TCP` (6) into the 16-byte frame `cur_cc`, returns 0 unless
/// it matches the `.rodata` `cubic_cc` (`"bpf_cubic"`), returns 1 for one in
/// four `bpf_get_prandom_u32` answers where `random_retry` holds, and sets
/// `TCP_CONGESTION` to the 16-byte `.data` `dctcp_cc`.
/// `prog_tests/bpf_iter_setsockopt.c` states `ASSERT_OK_PTR(iter_skel,
/// "bpf_iter_setsockopt__open_and_load")`: the kernel loads the program.
const _: () = {
    const CUBIC_CC: &[u8; 10] = b"bpf_cubic\0";

    #[inline(never)]
    fn change_tcp_cc(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Tcp,
        >,
        reuse_listen_hport: &u16,
        listen_hport: &u16,
        dctcp_cc: &mut [u8; 16],
        random_retry: &bool,
        prandom: u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk_common: *const u8 =
            nullable_argument::<kernel::SockCommon>(context, 1)
                .map_or(ptr::null(), Trusted::as_ptr)
                .cast();
        let mut cur_cc = MaybeUninit::<[u8; 16]>::uninit();
        let mut tp: *const u8 = ptr::null();
        if !sk_common.is_null() {
            tp = bpf_skc_to_tcp_sock(sk_common.cast());
        }
        let sk: *const kernel::Sock = tp.cast();
        if tp.is_null() {
            return 0;
        }
        let sk_num = low16(probe16(sk, field!(Sock, __sk_common.skc_num)));
        if probe16(sk, field!(Sock, __sk_common.skc_family)) != 10
            || (probe8(sk, field!(Sock, __sk_common.skc_state)) != 10
                && probe8(sk, field!(Sock, __sk_common.skc_state)) != 1)
            || (sk_num != *reuse_listen_hport
                && sk_num != *listen_hport
                && low16(probe16(sk, field!(Sock, __sk_common.skc_dport)))
                    .swap_bytes()
                    != *listen_hport)
        {
            return 0;
        }
        if bpf_getsockopt(tp, 6, 13, cur_cc.as_mut_ptr().cast(), 16)
            .cast_signed()
            != 0
        {
            return 0;
        }
        if bpf_strncmp(cur_cc.as_ptr().cast(), 16, CUBIC_CC.as_ptr())
            .cast_signed()
            != 0
        {
            return 0;
        }
        if *random_retry && prandom % 4 == 1 {
            return 1;
        }
        bpf_setsockopt(tp, 6, 13, dctcp_cc.as_ptr(), 16);
        0
    }

    holds!(change_tcp_cc => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_setsockopt_unix.c:16` to `:58`, `change_sndbuf`: an
/// `iter/unix` program over a non-null `unix_sk` whose `addr` (784 of
/// `struct unix_sock`) stands non-null and whose `sun_path` (10 of `struct
/// unix_address`: `name` 8, `sun_path` 2 of `struct sockaddr_un`) starts
/// with zero and matches the 6 bytes of the `.bss` `sun_path` in the
/// `static inline` `cmpname`; it sets `SO_SNDBUF` (7) of `SOL_SOCKET` (1) to
/// each of the five `.data` `sndbuf_setsockopt` values and reads it back
/// into `sndbuf_getsockopt`, stopping at the first error.
/// `prog_tests/bpf_iter_setsockopt_unix.c` states `ASSERT_OK_PTR(skel,
/// "open_and_load")`: the kernel loads the program.
const _: () = {
    #[inline(always)]
    fn cmpname(unix_sk: *const kernel::UnixSock, sun_path: &[u8; 6]) -> i32 {
        let mut i: usize = 0;
        while i < 6 {
            let addr: *const kernel::UnixAddress =
                probe_ptr(unix_sk, field!(UnixSock, addr));
            if low8(probe8(
                addr,
                field!(UnixAddress, name) + field!(SockaddrUn, sun_path) + i,
            )) != sun_path[i]
            {
                return -1;
            }
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn change_sndbuf(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Unix,
        >,
        sun_path: &[u8; 6],
        sndbuf_setsockopt: &[i32; 5],
        sndbuf_getsockopt: &mut [i32; 5],
    ) -> u64 {
        let unix_sk = nullable_argument::<kernel::UnixSock>(
            ptr::from_ref(context).cast::<u8>(),
            1,
        )
        .map_or(ptr::null(), Trusted::as_ptr);
        if unix_sk.is_null()
            || probe_ptr::<_, u8>(unix_sk, field!(UnixSock, addr)).is_null()
        {
            return 0;
        }
        if probe8(
            probe_ptr::<_, kernel::UnixAddress>(
                unix_sk,
                field!(UnixSock, addr),
            ),
            field!(UnixAddress, name) + field!(SockaddrUn, sun_path),
        ) != 0
        {
            return 0;
        }
        if cmpname(unix_sk, sun_path) != 0 {
            return 0;
        }
        let mut i = 0;
        while i < 5 {
            let err = bpf_setsockopt(
                unix_sk.cast(),
                1,
                7,
                (&raw const sndbuf_setsockopt[i]).cast(),
                4,
            )
            .cast_signed();
            if err != 0 {
                break;
            }
            let err = bpf_getsockopt(
                unix_sk.cast(),
                1,
                7,
                (&raw mut sndbuf_getsockopt[i]).cast(),
                4,
            )
            .cast_signed();
            if err != 0 {
                break;
            }
            i += 1;
        }
        0
    }

    holds!(change_sndbuf => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_sockmap.c:35` to `:59`, `copy`: an `iter/sockmap`
/// program over the `__u32` keys of `sockmap` and `sockhash` that counts
/// `elems` for a non-null key, copies it into the frame `tmp`, and for a
/// non-null socket counts `socks` and returns whether `bpf_map_update_elem`
/// of the socket into `dst` fails; otherwise it returns whether the delete
/// of `tmp` from `dst` fails with an error other than `-ENOENT` (-2).
/// `prog_tests/sockmap_basic.c` and the subtest `bpf_sockmap_map_iter_fd`
/// of `prog_tests/bpf_iter.c` state `ASSERT_OK_PTR(skel,
/// "bpf_iter_sockmap__open_and_load")` and attach it to `sockmap` and
/// `sockhash`: the kernel loads and attaches the program.
const _: () = {
    static DST: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKHASH, 4, 8, 64, 0);

    #[inline(never)]
    fn copy(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Sockmap,
        >,
        elems: &mut u32,
        socks: &mut u32,
    ) -> u64 {
        let dst = &raw const DST;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let Some(key) = buffer_argument::<4>(ctx, 2) else {
            return 0;
        };
        *elems = elems.wrapping_add(1);
        let tmp = low32(load32(key.as_ptr(), 0));
        if let Some(sk) = nullable_argument::<kernel::Sock>(ctx, 3) {
            *socks = socks.wrapping_add(1);
            return u64::from(
                bpf_map_update_elem(
                    dst,
                    (&raw const tmp).cast(),
                    sk.as_ptr().cast(),
                    0,
                )
                .cast_signed()
                    != 0,
            );
        }
        let ret =
            bpf_map_delete_elem(dst, (&raw const tmp).cast()).cast_signed();
        u64::from(ret != 0 && ret != -2)
    }

    holds!(copy => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_tcp4.c:10` to `:233`, `dump_tcp4`: an `iter/tcp` program
/// that prints the header where the low 32 bits of `seq_num` stand 0 and,
/// for a non-null `ctx->sk_common` of `skc_family` (16) `AF_INET` (2),
/// prints the `/proc/net/tcp` line of the full socket
/// `bpf_skc_to_tcp_sock` answers (the static `dump_tcp_sock`), of the
/// timewait socket of `bpf_skc_to_tcp_timewait_sock` (`dump_tw_sock`) or of
/// the request socket of `bpf_skc_to_tcp_request_sock` (`dump_req_sock`),
/// the first that answers non-null. The fields stand at their offsets in
/// the x86-64 kernel BTF: `skc_daddr` 0, `skc_rcv_saddr` 4, `skc_dport` 12,
/// `skc_num` 14, `skc_state` 18 and `skc_refcnt` 128 of `struct
/// sock_common`; `sk_socket` 288, `tcp_retransmit_timer` 432 and
/// `sk_ack_backlog` 600 of `struct sock`; `inet_sport` 814 of `struct
/// inet_sock`; `icsk_accept_queue` 1032 (`fastopenq` 32, `max_qlen` 24),
/// `icsk_keepalive_timer` 1160, `icsk_rto` 1200, `icsk_retransmits` 1265,
/// `icsk_pending` 1266, `icsk_probes_out` 1269 and `icsk_ack` 1272
/// (`quick` 1, `pingpong` 2, the 8 bits of `ato` at 4) of `struct
/// inet_connection_sock`; `snd_cwnd` 1460, `copied_seq` 1480,
/// `snd_ssthresh` 1508, `write_seq` 1668, `rcv_nxt` 1768 and `snd_una` 1776
/// of `struct tcp_sock`; `pprev` 8 and `expires` 16 of `struct timer_list`;
/// `tw_substate` 140, `tw_sport` 142 and `tw_timer` 160 of `struct
/// inet_timewait_sock`; `num_timeout` (7 bits above bit 1 of byte 147) and
/// `rsk_timer` 152 of `struct request_sock`; `i_ino` 64 of the `vfs_inode`
/// at 128 of `struct socket_alloc`. `CONFIG_HZ` is the `__kconfig` value
/// the loader writes. The subtest `tcp4` of `prog_tests/bpf_iter.c` states
/// `ASSERT_OK_PTR(skel, "bpf_iter_tcp4__open_and_load")`: the kernel loads
/// the program.
const _: () = {
    #[inline(always)]
    fn hlist_unhashed_lockless(h: *const kernel::HlistNode) -> i32 {
        i32::from(probe64(h, field!(HlistNode, pprev)) == 0)
    }

    #[inline(always)]
    fn timer_pending(timer: *const kernel::TimerList) -> i32 {
        i32::from(
            hlist_unhashed_lockless(
                field_of(timer, field!(TimerList, entry)).cast(),
            ) == 0,
        )
    }

    #[inline(always)]
    fn jiffies_to_clock_t(x: u64, config_hz: u32) -> i64 {
        let tick_nsec = div64(
            1_000_000_000 + u64::from(config_hz / 2),
            u64::from(config_hz),
        );
        let user_hz_nsec: u64 = 1_000_000_000 / 100;
        if mod64(tick_nsec, user_hz_nsec) == 0 {
            if config_hz < 100 {
                return x
                    .wrapping_mul(u64::from(div32(100, config_hz)))
                    .cast_signed();
            }
            return div64(x, u64::from(config_hz / 100)).cast_signed();
        }
        div64(x.wrapping_mul(tick_nsec), user_hz_nsec).cast_signed()
    }

    #[inline(always)]
    fn jiffies_delta_to_clock_t(delta: i64, config_hz: u32) -> i64 {
        if delta <= 0 {
            return 0;
        }
        jiffies_to_clock_t(delta.cast_unsigned(), config_hz)
    }

    #[inline(always)]
    fn sock_i_ino(sk: *const kernel::Sock) -> i64 {
        let sk_socket: *const kernel::Socket =
            probe_ptr(sk, field!(Sock, sk_socket));
        let mut ino: u64 = 0;
        if sk_socket.is_null() {
            return 0;
        }
        let inode: *const kernel::Inode = sk_socket
            .cast::<u8>()
            .wrapping_sub(field!(SocketAlloc, socket))
            .wrapping_add(field!(SocketAlloc, vfs_inode))
            .cast();
        bpf_probe_read_kernel(
            (&raw mut ino).cast(),
            8,
            field_of(inode, field!(Inode, i_ino)),
        );
        ino.cast_signed()
    }

    #[inline(always)]
    fn inet_csk_in_pingpong_mode(
        icsk: *const kernel::InetConnectionSock,
    ) -> bool {
        probe8(icsk, field!(InetConnectionSock, icsk_ack.pingpong)) >= 3
    }

    #[inline(always)]
    fn tcp_in_initial_slowstart(tcp: *const kernel::TcpSock) -> bool {
        probe32(tcp, field!(TcpSock, snd_ssthresh)) >= 0x7fff_ffff
    }

    #[inline(always)]
    fn dump_tcp_sock(
        seq: *const u8,
        tp: *const kernel::TcpSock,
        uid: u32,
        seq_num: u32,
        config_hz: u32,
    ) -> i32 {
        let icsk: *const kernel::InetConnectionSock =
            field_of(tp, field!(TcpSock, inet_conn)).cast();
        let inet: *const kernel::InetSock =
            field_of(icsk, field!(InetConnectionSock, icsk_inet)).cast();
        let sp: *const kernel::Sock =
            field_of(inet, field!(InetSock, sk)).cast();
        let fastopenq: *const kernel::FastopenQueue = field_of(
            icsk,
            field!(InetConnectionSock, icsk_accept_queue.fastopenq),
        )
        .cast();
        let dest = probe32(inet, field!(InetSock, sk.__sk_common.skc_daddr));
        let src = probe32(inet, field!(InetSock, sk.__sk_common.skc_rcv_saddr));
        let destp =
            low16(probe16(inet, field!(InetSock, sk.__sk_common.skc_dport)))
                .swap_bytes();
        let srcp =
            low16(probe16(inet, field!(InetSock, inet_sport))).swap_bytes();
        let pending = probe8(icsk, field!(InetConnectionSock, icsk_pending));
        let (timer_active, timer_expires): (i32, u64) = if pending == 1
            || pending == 6
            || pending == 5
        {
            (1, probe64(sp, field!(Sock, tcp_retransmit_timer.expires)))
        } else if pending == 3 {
            (4, probe64(sp, field!(Sock, tcp_retransmit_timer.expires)))
        } else if timer_pending(
            field_of(icsk, field!(InetConnectionSock, icsk_keepalive_timer))
                .cast(),
        ) != 0
        {
            (
                2,
                probe64(
                    icsk,
                    field!(InetConnectionSock, icsk_keepalive_timer.expires),
                ),
            )
        } else {
            (0, bpf_jiffies64())
        };
        let state =
            i32::from(low8(probe8(sp, field!(Sock, __sk_common.skc_state))));
        let rx_queue = if state == 10 {
            low32(probe32(sp, field!(Sock, sk_ack_backlog))).cast_signed()
        } else {
            let rx_queue = low32(probe32(tp, field!(TcpSock, rcv_nxt)))
                .wrapping_sub(low32(probe32(tp, field!(TcpSock, copied_seq))))
                .cast_signed();
            if rx_queue < 0 { 0 } else { rx_queue }
        };
        seq_printf(
            seq,
            b"%4d: %08X:%04X %08X:%04X \0",
            [
                u64::from(seq_num),
                src,
                u64::from(srcp),
                dest,
                u64::from(destp),
            ],
        );
        seq_printf(
            seq,
            b"%02X %08X:%08X %02X:%08lX %08X %5u %8d %lu %d \0",
            [
                i64::from(state).cast_unsigned(),
                u64::from(
                    low32(probe32(tp, field!(TcpSock, write_seq)))
                        .wrapping_sub(low32(probe32(
                            tp,
                            field!(TcpSock, snd_una),
                        ))),
                ),
                i64::from(rx_queue).cast_unsigned(),
                i64::from(timer_active).cast_unsigned(),
                jiffies_delta_to_clock_t(
                    timer_expires.wrapping_sub(bpf_jiffies64()).cast_signed(),
                    config_hz,
                )
                .cast_unsigned(),
                probe8(icsk, field!(InetConnectionSock, icsk_retransmits)),
                u64::from(uid),
                probe8(icsk, field!(InetConnectionSock, icsk_probes_out)),
                sock_i_ino(sp).cast_unsigned(),
                sext32(probe32(sp, field!(Sock, __sk_common.skc_refcnt))),
            ],
        );
        let max_or_ssthresh = if state == 10 {
            low32(probe32(fastopenq, field!(FastopenQueue, max_qlen)))
        } else if tcp_in_initial_slowstart(tp) {
            u32::MAX
        } else {
            low32(probe32(tp, field!(TcpSock, snd_ssthresh)))
        };
        seq_printf(
            seq,
            b"%pK %lu %lu %u %u %d\n\0",
            [
                address(tp),
                jiffies_to_clock_t(
                    probe32(icsk, field!(InetConnectionSock, icsk_rto)),
                    config_hz,
                )
                .cast_unsigned(),
                jiffies_to_clock_t(
                    probe32(icsk, field!(InetConnectionSock, icsk_ack.ato))
                        & 0xff,
                    config_hz,
                )
                .cast_unsigned(),
                (probe8(icsk, field!(InetConnectionSock, icsk_ack.quick)) << 1)
                    | u64::from(inet_csk_in_pingpong_mode(icsk)),
                probe32(tp, field!(TcpSock, snd_cwnd)),
                u64::from(max_or_ssthresh),
            ],
        );
        0
    }

    #[inline(always)]
    fn dump_tw_sock(
        seq: *const u8,
        ttw: *const kernel::TcpTimewaitSock,
        _uid: u32,
        seq_num: u32,
        config_hz: u32,
    ) -> i32 {
        let tw: *const kernel::InetTimewaitSock =
            field_of(ttw, field!(TcpTimewaitSock, tw_sk)).cast();
        let delta = probe64(tw, field!(InetTimewaitSock, tw_timer.expires))
            .wrapping_sub(bpf_jiffies64())
            .cast_signed();
        let dest = probe32(tw, field!(InetTimewaitSock, __tw_common.skc_daddr));
        let src =
            probe32(tw, field!(InetTimewaitSock, __tw_common.skc_rcv_saddr));
        let destp =
            low16(probe16(tw, field!(InetTimewaitSock, __tw_common.skc_dport)))
                .swap_bytes();
        let srcp =
            low16(probe16(tw, field!(InetTimewaitSock, tw_sport))).swap_bytes();
        seq_printf(
            seq,
            b"%4d: %08X:%04X %08X:%04X \0",
            [
                u64::from(seq_num),
                src,
                u64::from(srcp),
                dest,
                u64::from(destp),
            ],
        );
        seq_printf(
            seq,
            b"%02X %08X:%08X %02X:%08lX %08X %5d %8d %d %d %pK\n\0",
            [
                probe8(tw, field!(InetTimewaitSock, tw_substate)),
                0,
                0,
                3,
                jiffies_delta_to_clock_t(delta, config_hz).cast_unsigned(),
                0,
                0,
                0,
                0,
                sext32(probe32(
                    tw,
                    field!(InetTimewaitSock, __tw_common.skc_refcnt),
                )),
                address(tw),
            ],
        );
        0
    }

    #[inline(always)]
    fn dump_req_sock(
        seq: *const u8,
        treq: *const kernel::TcpRequestSock,
        uid: u32,
        seq_num: u32,
        config_hz: u32,
    ) -> i32 {
        let irsk: *const kernel::InetRequestSock =
            field_of(treq, field!(TcpRequestSock, req)).cast();
        let req: *const kernel::RequestSock =
            field_of(irsk, field!(InetRequestSock, req)).cast();
        let mut ttd = probe64(req, field!(RequestSock, rsk_timer.expires))
            .wrapping_sub(bpf_jiffies64())
            .cast_signed();
        if ttd < 0 {
            ttd = 0;
        }
        seq_printf(
            seq,
            b"%4d: %08X:%04X %08X:%04X \0",
            [
                u64::from(seq_num),
                probe32(
                    irsk,
                    field!(InetRequestSock, req.__req_common.skc_rcv_saddr),
                ),
                probe16(
                    irsk,
                    field!(InetRequestSock, req.__req_common.skc_num),
                ),
                probe32(
                    irsk,
                    field!(InetRequestSock, req.__req_common.skc_daddr),
                ),
                u64::from(
                    low16(probe16(
                        irsk,
                        field!(InetRequestSock, req.__req_common.skc_dport),
                    ))
                    .swap_bytes(),
                ),
            ],
        );
        seq_printf(
            seq,
            b"%02X %08X:%08X %02X:%08lX %08X %5d %8d %d %d %pK\n\0",
            [
                3,
                0,
                0,
                1,
                jiffies_to_clock_t(ttd.cast_unsigned(), config_hz)
                    .cast_unsigned(),
                (probe8(req, field!(RequestSock, num_timeout)) >> 1) & 0x7f,
                u64::from(uid),
                0,
                0,
                0,
                address(req),
            ],
        );
        0
    }

    #[inline(never)]
    fn dump_tcp4(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Tcp,
        >,
        config_hz: u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let sk_common = nullable_argument::<kernel::SockCommon>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr);
        let uid = low32(load32(context, 16));
        if sk_common.is_null() {
            return 0;
        }
        let seq_num = low32(seq_num);
        if seq_num == 0 {
            seq_printf(
                seq,
                b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\0",
                [],
            );
        }
        if probe16(sk_common, field!(SockCommon, skc_family)) != 2 {
            return 0;
        }
        let tp = bpf_skc_to_tcp_sock(sk_common.cast());
        if !tp.is_null() {
            return i64::from(dump_tcp_sock(
                seq,
                tp.cast(),
                uid,
                seq_num,
                config_hz,
            ))
            .cast_unsigned();
        }
        let tw = bpf_skc_to_tcp_timewait_sock(sk_common.cast());
        if !tw.is_null() {
            return i64::from(dump_tw_sock(
                seq,
                tw.cast(),
                uid,
                seq_num,
                config_hz,
            ))
            .cast_unsigned();
        }
        let req = bpf_skc_to_tcp_request_sock(sk_common.cast());
        if !req.is_null() {
            return i64::from(dump_req_sock(
                seq,
                req.cast(),
                uid,
                seq_num,
                config_hz,
            ))
            .cast_unsigned();
        }
        0
    }

    holds!(dump_tcp4 => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_tcp6.c:10` to `:249`, `dump_tcp6`: an `iter/tcp` program
/// that prints the header where the low 32 bits of `seq_num` stand 0 and,
/// for a non-null `ctx->sk_common` of `skc_family` (16) `AF_INET6` (10),
/// prints the `/proc/net/tcp6` line of the full socket
/// `bpf_skc_to_tcp6_sock` answers (the static `dump_tcp6_sock`, over `tcp`
/// at 0 of `struct tcp6_sock`), of the timewait socket of
/// `bpf_skc_to_tcp_timewait_sock` (`dump_tw_sock`) or of the request socket
/// of `bpf_skc_to_tcp_request_sock` (`dump_req_sock`), the first that
/// answers non-null, each address printed as its four `s6_addr32` words.
/// The fields stand at the offsets `dump_tcp4` names, with `skc_dport` 12,
/// `skc_num` 14, `skc_state` 18, `skc_v6_daddr` 56, `skc_v6_rcv_saddr` 72
/// and `skc_refcnt` 128 of `struct sock_common`; `sk_socket` 288,
/// `tcp_retransmit_timer` 432 and `sk_ack_backlog` 600 of `struct sock`;
/// `inet_sport` 814 of `struct inet_sock`; `icsk_accept_queue` 1032
/// (`fastopenq` 32, `max_qlen` 24), `icsk_keepalive_timer` 1160, `icsk_rto`
/// 1200, `icsk_retransmits` 1265, `icsk_pending` 1266, `icsk_probes_out` 1269
/// and `icsk_ack` 1272 (`quick` 1, `pingpong` 2, the 8 bits of `ato` at 4) of
/// `struct inet_connection_sock`; `snd_cwnd` 1460, `copied_seq` 1480,
/// `snd_ssthresh` 1508, `write_seq` 1668, `rcv_nxt` 1768 and `snd_una` 1776
/// of `struct tcp_sock`; `pprev` 8 and `expires` 16 of `struct timer_list`;
/// `tw_substate` 140, `tw_sport` 142 and `tw_timer` 160 of `struct
/// inet_timewait_sock`; `num_timeout` (7 bits above bit 1 of byte 147) and
/// `rsk_timer` 152 of `struct request_sock`; `i_ino` 64 of the `vfs_inode`
/// at 128 of `struct socket_alloc`. `CONFIG_HZ` is the `__kconfig` value
/// the loader writes. The subtest `tcp6` of `prog_tests/bpf_iter.c` states
/// `ASSERT_OK_PTR(skel, "bpf_iter_tcp6__open_and_load")`: the kernel loads
/// the program.
const _: () = {
    #[inline(always)]
    fn hlist_unhashed_lockless(h: *const kernel::HlistNode) -> i32 {
        i32::from(probe64(h, field!(HlistNode, pprev)) == 0)
    }

    #[inline(always)]
    fn timer_pending(timer: *const kernel::TimerList) -> i32 {
        i32::from(
            hlist_unhashed_lockless(
                field_of(timer, field!(TimerList, entry)).cast(),
            ) == 0,
        )
    }

    #[inline(always)]
    fn jiffies_to_clock_t(x: u64, config_hz: u32) -> i64 {
        let tick_nsec = div64(
            1_000_000_000 + u64::from(config_hz / 2),
            u64::from(config_hz),
        );
        let user_hz_nsec: u64 = 1_000_000_000 / 100;
        if mod64(tick_nsec, user_hz_nsec) == 0 {
            if config_hz < 100 {
                return x
                    .wrapping_mul(u64::from(div32(100, config_hz)))
                    .cast_signed();
            }
            return div64(x, u64::from(config_hz / 100)).cast_signed();
        }
        div64(x.wrapping_mul(tick_nsec), user_hz_nsec).cast_signed()
    }

    #[inline(always)]
    fn jiffies_delta_to_clock_t(delta: i64, config_hz: u32) -> i64 {
        if delta <= 0 {
            return 0;
        }
        jiffies_to_clock_t(delta.cast_unsigned(), config_hz)
    }

    #[inline(always)]
    fn sock_i_ino(sk: *const kernel::Sock) -> i64 {
        let sk_socket: *const kernel::Socket =
            probe_ptr(sk, field!(Sock, sk_socket));
        let mut ino: u64 = 0;
        if sk_socket.is_null() {
            return 0;
        }
        let inode: *const kernel::Inode = sk_socket
            .cast::<u8>()
            .wrapping_sub(field!(SocketAlloc, socket))
            .wrapping_add(field!(SocketAlloc, vfs_inode))
            .cast();
        bpf_probe_read_kernel(
            (&raw mut ino).cast(),
            8,
            field_of(inode, field!(Inode, i_ino)),
        );
        ino.cast_signed()
    }

    #[inline(always)]
    fn inet_csk_in_pingpong_mode(
        icsk: *const kernel::InetConnectionSock,
    ) -> bool {
        probe8(icsk, field!(InetConnectionSock, icsk_ack.pingpong)) >= 3
    }

    #[inline(always)]
    fn tcp_in_initial_slowstart(tcp: *const kernel::TcpSock) -> bool {
        probe32(tcp, field!(TcpSock, snd_ssthresh)) >= 0x7fff_ffff
    }

    #[inline(always)]
    fn dump_tcp6_sock(
        seq: *const u8,
        tp: *const kernel::Tcp6Sock,
        uid: u32,
        seq_num: u32,
        config_hz: u32,
    ) -> i32 {
        let icsk: *const kernel::InetConnectionSock =
            field_of(tp, field!(Tcp6Sock, tcp.inet_conn)).cast();
        let inet: *const kernel::InetSock =
            field_of(icsk, field!(InetConnectionSock, icsk_inet)).cast();
        let sp: *const kernel::Sock =
            field_of(inet, field!(InetSock, sk)).cast();
        let fastopenq: *const kernel::FastopenQueue = field_of(
            icsk,
            field!(InetConnectionSock, icsk_accept_queue.fastopenq),
        )
        .cast();
        let dest: *const kernel::In6Addr =
            field_of(sp, field!(Sock, __sk_common.skc_v6_daddr)).cast();
        let src: *const kernel::In6Addr =
            field_of(sp, field!(Sock, __sk_common.skc_v6_rcv_saddr)).cast();
        let destp =
            low16(probe16(inet, field!(InetSock, sk.__sk_common.skc_dport)))
                .swap_bytes();
        let srcp =
            low16(probe16(inet, field!(InetSock, inet_sport))).swap_bytes();
        let pending = probe8(icsk, field!(InetConnectionSock, icsk_pending));
        let (timer_active, timer_expires): (i32, u64) = if pending == 1
            || pending == 6
            || pending == 5
        {
            (1, probe64(sp, field!(Sock, tcp_retransmit_timer.expires)))
        } else if pending == 3 {
            (4, probe64(sp, field!(Sock, tcp_retransmit_timer.expires)))
        } else if timer_pending(
            field_of(icsk, field!(InetConnectionSock, icsk_keepalive_timer))
                .cast(),
        ) != 0
        {
            (
                2,
                probe64(
                    icsk,
                    field!(InetConnectionSock, icsk_keepalive_timer.expires),
                ),
            )
        } else {
            (0, bpf_jiffies64())
        };
        let state =
            i32::from(low8(probe8(sp, field!(Sock, __sk_common.skc_state))));
        let rx_queue = if state == 10 {
            low32(probe32(sp, field!(Sock, sk_ack_backlog))).cast_signed()
        } else {
            let rx_queue = low32(probe32(tp, field!(Tcp6Sock, tcp.rcv_nxt)))
                .wrapping_sub(low32(probe32(
                    tp,
                    field!(Tcp6Sock, tcp.copied_seq),
                )))
                .cast_signed();
            if rx_queue < 0 { 0 } else { rx_queue }
        };
        seq_printf(
            seq,
            b"%4d: %08X%08X%08X%08X:%04X %08X%08X%08X%08X:%04X \0",
            [
                u64::from(seq_num),
                probe32(src, field!(In6Addr, in6_u.u6_addr32)),
                probe32(src, field!(In6Addr, in6_u.u6_addr32) + 4),
                probe32(src, field!(In6Addr, in6_u.u6_addr32) + 8),
                probe32(src, field!(In6Addr, in6_u.u6_addr32) + 12),
                u64::from(srcp),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32)),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32) + 4),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32) + 8),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32) + 12),
                u64::from(destp),
            ],
        );
        seq_printf(
            seq,
            b"%02X %08X:%08X %02X:%08lX %08X %5u %8d %lu %d \0",
            [
                i64::from(state).cast_unsigned(),
                u64::from(
                    low32(probe32(tp, field!(Tcp6Sock, tcp.write_seq)))
                        .wrapping_sub(low32(probe32(
                            tp,
                            field!(Tcp6Sock, tcp.snd_una),
                        ))),
                ),
                i64::from(rx_queue).cast_unsigned(),
                i64::from(timer_active).cast_unsigned(),
                jiffies_delta_to_clock_t(
                    timer_expires.wrapping_sub(bpf_jiffies64()).cast_signed(),
                    config_hz,
                )
                .cast_unsigned(),
                probe8(icsk, field!(InetConnectionSock, icsk_retransmits)),
                u64::from(uid),
                probe8(icsk, field!(InetConnectionSock, icsk_probes_out)),
                sock_i_ino(sp).cast_unsigned(),
                sext32(probe32(sp, field!(Sock, __sk_common.skc_refcnt))),
            ],
        );
        let max_or_ssthresh = if state == 10 {
            low32(probe32(fastopenq, field!(FastopenQueue, max_qlen)))
        } else if tcp_in_initial_slowstart(
            field_of(tp, field!(Tcp6Sock, tcp)).cast(),
        ) {
            u32::MAX
        } else {
            low32(probe32(tp, field!(Tcp6Sock, tcp.snd_ssthresh)))
        };
        seq_printf(
            seq,
            b"%pK %lu %lu %u %u %d\n\0",
            [
                address(tp),
                jiffies_to_clock_t(
                    probe32(icsk, field!(InetConnectionSock, icsk_rto)),
                    config_hz,
                )
                .cast_unsigned(),
                jiffies_to_clock_t(
                    probe32(icsk, field!(InetConnectionSock, icsk_ack.ato))
                        & 0xff,
                    config_hz,
                )
                .cast_unsigned(),
                (probe8(icsk, field!(InetConnectionSock, icsk_ack.quick)) << 1)
                    | u64::from(inet_csk_in_pingpong_mode(icsk)),
                probe32(tp, field!(Tcp6Sock, tcp.snd_cwnd)),
                u64::from(max_or_ssthresh),
            ],
        );
        0
    }

    #[inline(always)]
    fn dump_tw_sock(
        seq: *const u8,
        ttw: *const kernel::TcpTimewaitSock,
        _uid: u32,
        seq_num: u32,
        config_hz: u32,
    ) -> i32 {
        let tw: *const kernel::InetTimewaitSock =
            field_of(ttw, field!(TcpTimewaitSock, tw_sk)).cast();
        let delta = probe64(tw, field!(InetTimewaitSock, tw_timer.expires))
            .wrapping_sub(bpf_jiffies64())
            .cast_signed();
        let dest: *const kernel::In6Addr =
            field_of(tw, field!(InetTimewaitSock, __tw_common.skc_v6_daddr))
                .cast();
        let src: *const kernel::In6Addr = field_of(
            tw,
            field!(InetTimewaitSock, __tw_common.skc_v6_rcv_saddr),
        )
        .cast();
        let destp =
            low16(probe16(tw, field!(InetTimewaitSock, __tw_common.skc_dport)))
                .swap_bytes();
        let srcp =
            low16(probe16(tw, field!(InetTimewaitSock, tw_sport))).swap_bytes();
        seq_printf(
            seq,
            b"%4d: %08X%08X%08X%08X:%04X %08X%08X%08X%08X:%04X \0",
            [
                u64::from(seq_num),
                probe32(src, field!(In6Addr, in6_u.u6_addr32)),
                probe32(src, field!(In6Addr, in6_u.u6_addr32) + 4),
                probe32(src, field!(In6Addr, in6_u.u6_addr32) + 8),
                probe32(src, field!(In6Addr, in6_u.u6_addr32) + 12),
                u64::from(srcp),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32)),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32) + 4),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32) + 8),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32) + 12),
                u64::from(destp),
            ],
        );
        seq_printf(
            seq,
            b"%02X %08X:%08X %02X:%08lX %08X %5d %8d %d %d %pK\n\0",
            [
                probe8(tw, field!(InetTimewaitSock, tw_substate)),
                0,
                0,
                3,
                jiffies_delta_to_clock_t(delta, config_hz).cast_unsigned(),
                0,
                0,
                0,
                0,
                sext32(probe32(
                    tw,
                    field!(InetTimewaitSock, __tw_common.skc_refcnt),
                )),
                address(tw),
            ],
        );
        0
    }

    #[inline(always)]
    fn dump_req_sock(
        seq: *const u8,
        treq: *const kernel::TcpRequestSock,
        uid: u32,
        seq_num: u32,
        config_hz: u32,
    ) -> i32 {
        let irsk: *const kernel::InetRequestSock =
            field_of(treq, field!(TcpRequestSock, req)).cast();
        let req: *const kernel::RequestSock =
            field_of(irsk, field!(InetRequestSock, req)).cast();
        let mut ttd = probe64(req, field!(RequestSock, rsk_timer.expires))
            .wrapping_sub(bpf_jiffies64())
            .cast_signed();
        if ttd < 0 {
            ttd = 0;
        }
        let src: *const kernel::In6Addr = field_of(
            irsk,
            field!(InetRequestSock, req.__req_common.skc_v6_rcv_saddr),
        )
        .cast();
        let dest: *const kernel::In6Addr = field_of(
            irsk,
            field!(InetRequestSock, req.__req_common.skc_v6_daddr),
        )
        .cast();
        seq_printf(
            seq,
            b"%4d: %08X%08X%08X%08X:%04X %08X%08X%08X%08X:%04X \0",
            [
                u64::from(seq_num),
                probe32(src, field!(In6Addr, in6_u.u6_addr32)),
                probe32(src, field!(In6Addr, in6_u.u6_addr32) + 4),
                probe32(src, field!(In6Addr, in6_u.u6_addr32) + 8),
                probe32(src, field!(In6Addr, in6_u.u6_addr32) + 12),
                probe16(
                    irsk,
                    field!(InetRequestSock, req.__req_common.skc_num),
                ),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32)),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32) + 4),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32) + 8),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32) + 12),
                u64::from(
                    low16(probe16(
                        irsk,
                        field!(InetRequestSock, req.__req_common.skc_dport),
                    ))
                    .swap_bytes(),
                ),
            ],
        );
        seq_printf(
            seq,
            b"%02X %08X:%08X %02X:%08lX %08X %5d %8d %d %d %pK\n\0",
            [
                3,
                0,
                0,
                1,
                jiffies_to_clock_t(ttd.cast_unsigned(), config_hz)
                    .cast_unsigned(),
                (probe8(req, field!(RequestSock, num_timeout)) >> 1) & 0x7f,
                u64::from(uid),
                0,
                0,
                0,
                address(req),
            ],
        );
        0
    }

    #[inline(never)]
    fn dump_tcp6(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Tcp,
        >,
        config_hz: u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let sk_common = nullable_argument::<kernel::SockCommon>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr);
        let uid = low32(load32(context, 16));
        if sk_common.is_null() {
            return 0;
        }
        let seq_num = low32(seq_num);
        if seq_num == 0 {
            seq_printf(
                seq,
                b"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\0",
                [],
            );
        }
        if probe16(sk_common, field!(SockCommon, skc_family)) != 10 {
            return 0;
        }
        let tp = bpf_skc_to_tcp6_sock(sk_common.cast());
        if !tp.is_null() {
            return i64::from(dump_tcp6_sock(
                seq,
                tp.cast(),
                uid,
                seq_num,
                config_hz,
            ))
            .cast_unsigned();
        }
        let tw = bpf_skc_to_tcp_timewait_sock(sk_common.cast());
        if !tw.is_null() {
            return i64::from(dump_tw_sock(
                seq,
                tw.cast(),
                uid,
                seq_num,
                config_hz,
            ))
            .cast_unsigned();
        }
        let req = bpf_skc_to_tcp_request_sock(sk_common.cast());
        if !req.is_null() {
            return i64::from(dump_req_sock(
                seq,
                req.cast(),
                uid,
                seq_num,
                config_hz,
            ))
            .cast_unsigned();
        }
        0
    }

    holds!(dump_tcp6 => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_udp4.c:10` to `:71` and `progs/bpf_iter_udp6.c:10` to
/// `:78`, `dump_udp4` and `dump_udp6`: `iter/udp` programs that print the
/// header where the low 32 bits of `seq_num` stand 0 and, for a non-null
/// `ctx->udp_sk` (`inet` 0, `forward_deficit` 1176, `drop_counters` 1216
/// with `drops0` 0 and `drops1` 64 of `struct udp_sock`), skip the sockets
/// of `sk_family` (16) `AF_INET6` (10) or those `bpf_skc_to_udp6_sock`
/// answers null for, and print `ctx->bucket`, the addresses (`skc_daddr`
/// 0 and `skc_rcv_saddr` 4, or the four words of `skc_v6_daddr` 56 and
/// `skc_v6_rcv_saddr` 72), the ports (`inet_sport` 838, `skc_dport` 12),
/// `sk_state` (18), `sk_wmem_alloc` (388) minus 1, `sk_rmem_alloc` (192)
/// minus `forward_deficit`, `ctx->uid`, the inode of the static
/// `sock_i_ino`, `sk_refcnt` (128), the socket and the sum of the two drop
/// counters. The subtests `udp4` and `udp6` of `prog_tests/bpf_iter.c`
/// state `ASSERT_OK_PTR(skel, "bpf_iter_udp4__open_and_load")` and
/// `ASSERT_OK_PTR(skel, "bpf_iter_udp6__open_and_load")`: the kernel loads
/// both programs.
const _: () = {
    #[inline(always)]
    fn sock_i_ino(sk: *const kernel::Sock) -> i64 {
        let sk_socket: *const kernel::Socket =
            probe_ptr(sk, field!(Sock, sk_socket));
        let mut ino: u64 = 0;
        if sk_socket.is_null() {
            return 0;
        }
        let inode: *const kernel::Inode = sk_socket
            .cast::<u8>()
            .wrapping_sub(field!(SocketAlloc, socket))
            .wrapping_add(field!(SocketAlloc, vfs_inode))
            .cast();
        bpf_probe_read_kernel(
            (&raw mut ino).cast(),
            8,
            field_of(inode, field!(Inode, i_ino)),
        );
        ino.cast_signed()
    }

    #[inline(always)]
    fn tail(seq: *const u8, udp_sk: *const kernel::UdpSock, uid: u32) {
        let inet: *const kernel::InetSock =
            field_of(udp_sk, field!(UdpSock, inet)).cast();
        let rqueue =
            low32(probe32(inet, field!(InetSock, sk.sk_backlog.rmem_alloc)))
                .cast_signed()
                .wrapping_sub(
                    low32(probe32(udp_sk, field!(UdpSock, forward_deficit)))
                        .cast_signed(),
                );
        seq_printf(
            seq,
            b"%02X %08X:%08X %02X:%08lX %08X %5u %8d %lu %d %pK %u\n\0",
            [
                probe8(inet, field!(InetSock, sk.__sk_common.skc_state)),
                sext32(u64::from(
                    low32(probe32(inet, field!(InetSock, sk.sk_wmem_alloc)))
                        .wrapping_sub(1),
                )),
                i64::from(rqueue).cast_unsigned(),
                0,
                0,
                0,
                u64::from(uid),
                0,
                sock_i_ino(field_of(inet, field!(InetSock, sk)).cast())
                    .cast_unsigned(),
                sext32(probe32(
                    inet,
                    field!(InetSock, sk.__sk_common.skc_refcnt),
                )),
                address(udp_sk),
                sext32(u64::from(
                    low32(probe32(
                        udp_sk,
                        field!(UdpSock, drop_counters.drops0),
                    ))
                    .wrapping_add(low32(probe32(
                        udp_sk,
                        field!(UdpSock, drop_counters.drops1),
                    ))),
                )),
            ],
        );
    }

    #[inline(never)]
    fn dump_udp4(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Udp,
        >,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let udp_sk = nullable_argument::<kernel::UdpSock>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr);
        let uid = low32(load32(context, 16));
        let bucket = low32(load32(context, 24)).cast_signed();
        if udp_sk.is_null() {
            return 0;
        }
        let seq_num = low32(seq_num);
        if seq_num == 0 {
            seq_printf(
                seq,
                b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\0",
                [],
            );
        }
        let inet: *const kernel::InetSock =
            field_of(udp_sk, field!(UdpSock, inet)).cast();
        if probe16(inet, field!(InetSock, sk.__sk_common.skc_family)) == 10 {
            return 0;
        }
        let dest = probe32(inet, field!(InetSock, sk.__sk_common.skc_daddr));
        let src = probe32(inet, field!(InetSock, sk.__sk_common.skc_rcv_saddr));
        let srcp =
            low16(probe16(inet, field!(InetSock, inet_sport))).swap_bytes();
        let destp =
            low16(probe16(inet, field!(InetSock, sk.__sk_common.skc_dport)))
                .swap_bytes();
        seq_printf(
            seq,
            b"%5d: %08X:%04X %08X:%04X \0",
            [
                i64::from(bucket).cast_unsigned(),
                src,
                u64::from(srcp),
                dest,
                u64::from(destp),
            ],
        );
        tail(seq, udp_sk, uid);
        0
    }

    #[inline(never)]
    fn dump_udp6(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Udp,
        >,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let udp_sk = nullable_argument::<kernel::UdpSock>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr);
        let uid = low32(load32(context, 16));
        let bucket = low32(load32(context, 24)).cast_signed();
        if udp_sk.is_null() {
            return 0;
        }
        let seq_num = low32(seq_num);
        if seq_num == 0 {
            seq_printf(
                seq,
                b"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\0",
                [],
            );
        }
        let udp6_sk = bpf_skc_to_udp6_sock(udp_sk.cast());
        if udp6_sk.is_null() {
            return 0;
        }
        let inet: *const kernel::InetSock =
            field_of(udp_sk, field!(UdpSock, inet)).cast();
        let srcp =
            low16(probe16(inet, field!(InetSock, inet_sport))).swap_bytes();
        let destp =
            low16(probe16(inet, field!(InetSock, sk.__sk_common.skc_dport)))
                .swap_bytes();
        let dest: *const kernel::In6Addr =
            field_of(inet, field!(InetSock, sk.__sk_common.skc_v6_daddr))
                .cast();
        let src: *const kernel::In6Addr =
            field_of(inet, field!(InetSock, sk.__sk_common.skc_v6_rcv_saddr))
                .cast();
        seq_printf(
            seq,
            b"%5d: %08X%08X%08X%08X:%04X %08X%08X%08X%08X:%04X \0",
            [
                i64::from(bucket).cast_unsigned(),
                probe32(src, field!(In6Addr, in6_u.u6_addr32)),
                probe32(src, field!(In6Addr, in6_u.u6_addr32) + 4),
                probe32(src, field!(In6Addr, in6_u.u6_addr32) + 8),
                probe32(src, field!(In6Addr, in6_u.u6_addr32) + 12),
                u64::from(srcp),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32)),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32) + 4),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32) + 8),
                probe32(dest, field!(In6Addr, in6_u.u6_addr32) + 12),
                u64::from(destp),
            ],
        );
        tail(seq, udp_sk, uid);
        0
    }

    holds!(dump_udp4, dump_udp6 => [LinuxSafe, XDP]);
};

/// `progs/bpf_iter_unix.c:17` to `:90`, `dump_unix`: an `iter/unix`
/// program over a non-null `ctx->unix_sk` that prints the header where the
/// low 32 bits of `seq_num` stand 0, the socket with `sk_refcnt` (128),
/// `__SO_ACCEPTCON` (`1 << 16`) for `TCP_LISTEN` (10), `sk_type` (550), the
/// socket state (`SS_CONNECTED` 3 and `SS_UNCONNECTED` 1 with an
/// `sk_socket` (288), `SS_CONNECTING` 2 and `SS_DISCONNECTING` 4 for a null
/// one, by `TCP_ESTABLISHED` 1) and the inode of the static `sock_i_ino`, then
/// for a non-null `addr` (808) the `sun_path` (10 of `struct unix_address`)
/// as a string, or for an abstract name each of its bytes from 1 to `len`
/// (4) minus 2 below the 110 bytes of `struct sockaddr_un`, a zero printed
/// as `'@'`; it ends the line and updates the key 0 of `sockmap` with the
/// socket. The subtest `unix` of `prog_tests/bpf_iter.c` states
/// `ASSERT_OK_PTR(skel, "bpf_iter_unix__open_and_load")`: the kernel loads
/// the program.
const _: () = {
    static SOCKMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 8, 1, 0);

    #[inline(always)]
    fn sock_i_ino(sk: *const kernel::Sock) -> i64 {
        let sk_socket: *const kernel::Socket =
            probe_ptr(sk, field!(Sock, sk_socket));
        let mut ino: u64 = 0;
        if sk_socket.is_null() {
            return 0;
        }
        let inode: *const kernel::Inode = sk_socket
            .cast::<u8>()
            .wrapping_sub(field!(SocketAlloc, socket))
            .wrapping_add(field!(SocketAlloc, vfs_inode))
            .cast();
        bpf_probe_read_kernel(
            (&raw mut ino).cast(),
            8,
            field_of(inode, field!(Inode, i_ino)),
        );
        ino.cast_signed()
    }

    #[inline(never)]
    fn dump_unix(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Unix,
        >,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let unix_sk = nullable_argument::<kernel::UnixSock>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr);
        let sockmap = &raw const SOCKMAP;
        let sk: *const kernel::Sock = unix_sk.cast();
        if unix_sk.is_null() {
            return 0;
        }
        let seq_num = low32(seq_num);
        if seq_num == 0 {
            seq_printf(
                seq,
                b"Num               RefCount Protocol Flags    Type St    Inode Path\n\0",
                [],
            );
        }
        let state = probe8(sk, field!(Sock, __sk_common.skc_state));
        let st: u64 =
            if !probe_ptr::<_, u8>(sk, field!(Sock, sk_socket)).is_null() {
                if state == 1 { 3 } else { 1 }
            } else if state == 1 {
                2
            } else {
                4
            };
        seq_printf(
            seq,
            b"%pK: %08X %08X %08X %04X %02X %8lu\0",
            [
                address(unix_sk),
                sext32(probe32(sk, field!(Sock, __sk_common.skc_refcnt))),
                0,
                if state == 10 { 1 << 16 } else { 0 },
                probe16(sk, field!(Sock, sk_type)),
                st,
                sock_i_ino(sk).cast_unsigned(),
            ],
        );
        if !probe_ptr::<_, u8>(unix_sk, field!(UnixSock, addr)).is_null() {
            if probe8(
                probe_ptr::<_, kernel::UnixAddress>(
                    unix_sk,
                    field!(UnixSock, addr),
                ),
                field!(UnixAddress, name) + field!(SockaddrUn, sun_path),
            ) != 0
            {
                seq_printf(
                    seq,
                    b" %s\0",
                    [address(field_of(
                        probe_ptr::<_, kernel::UnixAddress>(
                            unix_sk,
                            field!(UnixSock, addr),
                        ),
                        field!(UnixAddress, name)
                            + field!(SockaddrUn, sun_path),
                    ))],
                );
            } else {
                let len = i64::from(
                    low32(probe32(
                        probe_ptr::<_, kernel::UnixAddress>(
                            unix_sk,
                            field!(UnixSock, addr),
                        ),
                        field!(UnixAddress, len),
                    ))
                    .cast_signed(),
                )
                .cast_unsigned()
                .wrapping_sub(2);
                seq_printf(seq, b" @\0", []);
                let mut i: u64 = 1;
                while i < len {
                    if i >= 110 {
                        break;
                    }
                    let c = probe8(
                        probe_ptr::<_, kernel::UnixAddress>(
                            unix_sk,
                            field!(UnixSock, addr),
                        ),
                        field!(UnixAddress, name)
                            + field!(SockaddrUn, sun_path)
                            + offset(i),
                    );
                    seq_printf(
                        seq,
                        b"%c\0",
                        [if c != 0 { c } else { u64::from(b'@') }],
                    );
                    i += 1;
                }
            }
        }
        seq_printf(seq, b"\n\0", []);
        let key: i32 = 0;
        bpf_map_update_elem(sockmap, (&raw const key).cast(), sk.cast(), 0);
        0
    }

    holds!(dump_unix => [LinuxSafe, XDP]);
};

/// `progs/cgroup_iter.c:11` to `:38`, `cgroup_id_printer`: an
/// `iter/cgroup` program that prints the epilogue for the null cgroup, the
/// prologue where `seq_num` stands 0, and the id `cgrp->kn->id` (`kn` 296
/// of `struct cgroup`, `id` 96 of `struct kernfs_node`) of the `static
/// inline` `cgroup_id`, returning 1 where it equals the `.bss`
/// `terminal_cgroup` or where `terminate_early` holds.
/// `prog_tests/cgroup_iter.c` states `ASSERT_OK_PTR(skel,
/// "cgroup_iter__open_and_load")`: the kernel loads the program.
const _: () = {
    #[inline(always)]
    fn cgroup_id(cgrp: *const kernel::Cgroup) -> u64 {
        probe64(
            probe_ptr::<_, kernel::KernfsNode>(cgrp, field!(Cgroup, kn)),
            field!(KernfsNode, id),
        )
    }

    #[inline(never)]
    fn cgroup_id_printer(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Cgroup,
        >,
        terminate_early: &i32,
        terminal_cgroup: &u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let cgrp = nullable_argument::<kernel::Cgroup>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr)
            .cast::<u8>();
        if cgrp.is_null() {
            seq_printf(seq, b"epilogue\n\0", []);
            return 0;
        }
        if seq_num == 0 {
            seq_printf(seq, b"prologue\n\0", []);
        }
        seq_printf(seq, b"%8llu\n\0", [cgroup_id(cgrp.cast())]);
        if *terminal_cgroup == cgroup_id(cgrp.cast()) {
            return 1;
        }
        u64::from(*terminate_early != 0)
    }

    holds!(cgroup_id_printer => [LinuxSafe, XDP]);
};

/// `progs/cgroup_iter_memcg.c:12` to `:45`, `cgroup_memcg_query`: an
/// `iter.s/cgroup` program that returns 1 for the null cgroup and for a
/// null `bpf_get_mem_cgroup(&cgrp->self)` (`self` 0 of `struct cgroup`),
/// flushes the statistics and stores five counters into the `.data.query`
/// global `memcg_query` (`struct memcg_query`: `nr_anon_mapped` 0,
/// `nr_shmem` 8, `nr_file_pages` 16, `nr_file_mapped` 24, `pgfault` 32),
/// the `bpf_core_enum_value` constants the loader resolves from the kernel
/// BTF (`NR_ANON_MAPPED` 17, `NR_SHMEM` 22, `NR_FILE_PAGES` 19,
/// `NR_FILE_MAPPED` 18, `PGFAULT` 23), then releases the memory cgroup.
/// `prog_tests/cgroup_iter_memcg.c` states `ASSERT_OK_PTR(skel,
/// "cgroup_iter_memcg__open_and_load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn cgroup_memcg_query(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Cgroup,
        >,
        memcg_query: &mut [u64; 5],
    ) -> u64 {
        sleepable();
        let Some(cgrp) = nullable_argument::<kernel::Cgroup>(
            ptr::from_ref(context).cast::<u8>(),
            1,
        ) else {
            return 1;
        };
        let Some(memcg) = bpf_get_mem_cgroup(&cgrp.get().self_) else {
            return 1;
        };
        bpf_mem_cgroup_flush_stats(&memcg);
        memcg_query[0] = bpf_mem_cgroup_page_state(&memcg, 17);
        memcg_query[1] = bpf_mem_cgroup_page_state(&memcg, 22);
        memcg_query[2] = bpf_mem_cgroup_page_state(&memcg, 19);
        memcg_query[3] = bpf_mem_cgroup_page_state(&memcg, 18);
        memcg_query[4] = bpf_mem_cgroup_vm_events(&memcg, 23);
        bpf_put_mem_cgroup(memcg);
        0
    }

    holds!(cgroup_memcg_query => [LinuxSafe, XDP]);
};

/// `progs/kmem_cache_iter.c:38` to `:108` over `slab_hash` (8-byte keys,
/// 32-byte values) and `slab_result` (1024 values of `struct
/// kmem_cache_result`: `name` 0, `obj_size` 32): `slab_info_collector`, an
/// `iter/kmem_cache` program that prints `s->name` (88 of `struct
/// kmem_cache`) and `s->size` (24) of a non-null cache, looks up the entry
/// of the `.bss` `kmem_cache_seen`, counts it, copies the name with
/// `bpf_probe_read_kernel_str` and the size into the entry, and inserts the
/// cache into `slab_hash` where the name starts with `"task_struct"`;
/// `check_task_struct`, a `raw_tp/bpf_test_finish` program that sets
/// `task_struct_found` to -1, 1 or -2 by `bpf_get_kmem_cache` of
/// `bpf_get_current_task()` and its lookup in `slab_hash`; and
/// `open_coded_iter`, a `syscall` program that walks the caches with
/// `bpf_for_each(kmem_cache, s)` and counts `open_coded_seen` while the
/// entry it names in `slab_result` holds the size of `s`.
/// `prog_tests/kmem_cache_iter.c` states `ASSERT_OK_PTR(skel,
/// "kmem_cache_iter__open_and_load")`: the kernel loads the three programs.
const _: () = {
    static SLAB_HASH: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 32, 1, 0);
    static SLAB_RESULT: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 40, 1024, 0);

    #[inline(never)]
    fn slab_info_collector(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::KmemCache,
        >,
        r: Option<&mut [u8; 40]>,
        kmem_cache_seen: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let s = nullable_argument::<kernel::KmemCache>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr);
        let slab_hash = &raw const SLAB_HASH;
        if !s.is_null() {
            seq_printf(
                seq,
                b"%s: %u\n\0",
                [
                    probe64(s, field!(KmemCache, name)),
                    probe32(s, field!(KmemCache, size)),
                ],
            );
            let _idx = *kmem_cache_seen;
            let Some(r) = r else {
                return 0;
            };
            *kmem_cache_seen = kmem_cache_seen.wrapping_add(1);
            bpf_probe_read_kernel_str(
                r.as_mut_ptr(),
                32,
                probe_ptr(s, field!(KmemCache, name)),
            );
            store64(
                r.as_mut_ptr(),
                32,
                i64::from(low32(probe32(s, field!(KmemCache, size))))
                    .cast_unsigned(),
            );
            if bpf_strncmp(r.as_ptr(), 11, b"task_struct\0".as_ptr())
                .cast_signed()
                == 0
            {
                let key = address(s);
                bpf_map_update_elem(
                    slab_hash,
                    (&raw const key).cast(),
                    r.as_ptr(),
                    1,
                );
            }
        }
        0
    }

    #[inline(never)]
    fn check_task_struct(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        task_struct_found: &mut i32,
    ) -> u64 {
        let slab_hash = &raw const SLAB_HASH;
        let curr = bpf_get_current_task();
        let s = bpf_get_kmem_cache(curr);
        if s.is_null() {
            *task_struct_found = -1;
            return 0;
        }
        let key = address(s);
        let name = bpf_map_lookup_elem(slab_hash, (&raw const key).cast());
        if !name.is_null()
            && bpf_strncmp(name, 11, b"task_struct\0".as_ptr()).cast_signed()
                == 0
        {
            *task_struct_found = 1;
        } else {
            *task_struct_found = -2;
        }
        0
    }

    #[inline(never)]
    fn open_coded_iter(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        open_coded_seen: &mut i32,
    ) -> u64 {
        sleepable();
        let slab_result = &raw const SLAB_RESULT;
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_kmem_cache_new(it);
        loop {
            let s: *const kernel::KmemCache =
                bpf_iter_kmem_cache_next(it).cast();
            if s.is_null() {
                break;
            }
            let r = bpf_map_lookup_elem(
                slab_result,
                (&raw const *open_coded_seen).cast(),
            );
            if r.is_null() {
                break;
            }
            if load64(r, 32)
                != i64::from(low32(probe32(s, field!(KmemCache, size))))
                    .cast_unsigned()
            {
                break;
            }
            *open_coded_seen = open_coded_seen.wrapping_add(1);
        }
        bpf_iter_kmem_cache_destroy(it);
        0
    }

    holds!(slab_info_collector, check_task_struct, open_coded_iter => [LinuxSafe, XDP]);
};

/// `progs/dmabuf_iter.c:23` to `:101` over `testbuf_hash` (32-byte keys,
/// `bool` values): `dmabuf_collector`, an `iter/dmabuf` program that reads
/// `dmabuf->file->f_inode->i_ino` (`file` 8 of `struct dma_buf`, `f_inode`
/// 32, `i_ino` 64), `size` (0), `name` (72) and `exp_name` (64) with
/// `bpf_core_read`, returning 1 where a read fails, copies a non-null name
/// into the zeroed 32-byte frame `name` with `bpf_probe_read_kernel_str`,
/// turns its newlines into spaces through the static `sanitize_string`,
/// and prints the four values; and `iter_dmabuf_for_each`, a `syscall`
/// program that walks the buffers with `bpf_for_each(dmabuf, d)`, copies
/// each non-null name into a frame `name`, zeroes its bytes from `len` to 32
/// with `bpf_for`, and updates `testbuf_hash` with `true` where the lookup
/// finds the name. `prog_tests/dmabuf_iter.c` states `ASSERT_OK_PTR(skel,
/// "dmabuf_iter__open_and_load")`: the kernel loads both programs.
const _: () = {
    static TESTBUF_HASH: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 32, 1, 5, 0);

    #[inline(always)]
    fn sanitize_string(src: &mut [u8; 32], size: usize) {
        let mut c = 0;
        while c < size && src[c] != 0 {
            if src[c] == b'\n' {
                src[c] = b' ';
            }
            c += 1;
        }
    }

    #[inline(always)]
    fn core_read64(src: *const u8) -> (i64, u64) {
        let mut value: u64 = 0;
        let err = bpf_probe_read_kernel((&raw mut value).cast(), 8, src)
            .cast_signed();
        (err, value)
    }

    #[inline(never)]
    fn dmabuf_collector(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Dmabuf,
        >,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let dmabuf = nullable_argument::<kernel::DmaBuf>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr);
        let mut name = [0_u8; 32];
        if dmabuf.is_null() {
            return 0;
        }
        let (_, file) = core_read64(field_of(dmabuf, field!(DmaBuf, file)));
        let file: *const kernel::File =
            ptr::with_exposed_provenance(offset(file));
        let (_, f_inode) = core_read64(field_of(file, field!(File, f_inode)));
        let f_inode: *const kernel::Inode =
            ptr::with_exposed_provenance(offset(f_inode));
        let (err, inode) = core_read64(field_of(f_inode, field!(Inode, i_ino)));
        if err != 0 {
            return 1;
        }
        let (err, size) = core_read64(field_of(dmabuf, field!(DmaBuf, size)));
        if err != 0 {
            return 1;
        }
        let (err, pname) = core_read64(field_of(dmabuf, field!(DmaBuf, name)));
        if err != 0 {
            return 1;
        }
        let (err, exporter) =
            core_read64(field_of(dmabuf, field!(DmaBuf, exp_name)));
        if err != 0 {
            return 1;
        }
        if pname != 0 {
            if bpf_probe_read_kernel_str(
                name.as_mut_ptr(),
                32,
                ptr::with_exposed_provenance(offset(pname)),
            )
            .cast_signed()
                < 0
            {
                return 1;
            }
            sanitize_string(&mut name, 32);
        }
        seq_printf(
            seq,
            b"%lu\n%llu\n%s\n%s\n\0",
            [inode, size, address(name.as_ptr()), exporter],
        );
        0
    }

    #[inline(never)]
    fn iter_dmabuf_for_each(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let testbuf_hash = &raw const TESTBUF_HASH;
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_dmabuf_new(it);
        loop {
            let d = bpf_iter_dmabuf_next(it);
            if d.is_null() {
                break;
            }
            let mut name = MaybeUninit::<[u8; 32]>::uninit();
            let (err, pname) = core_read64(field_of(
                d.cast::<kernel::DmaBuf>(),
                field!(DmaBuf, name),
            ));
            if err != 0 {
                bpf_iter_dmabuf_destroy(it);
                return 1;
            }
            if pname == 0 {
                continue;
            }
            let len = bpf_probe_read_kernel_str(
                name.as_mut_ptr().cast(),
                32,
                ptr::with_exposed_provenance(offset(pname)),
            )
            .cast_signed();
            if len < 0 {
                bpf_iter_dmabuf_destroy(it);
                return 1;
            }
            let name = name.as_mut_ptr().cast::<u8>();
            let start = low32(len.cast_unsigned()).cast_signed();
            bpf_for!(i in start, 32 => {
                store8(name, isize::try_from(i).unwrap_or(isize::MAX), 0);
            });
            let found = bpf_map_lookup_elem(testbuf_hash, name);
            if !found.is_null() {
                let t = true;
                bpf_map_update_elem(
                    testbuf_hash,
                    name,
                    (&raw const t).cast(),
                    2,
                );
            }
        }
        bpf_iter_dmabuf_destroy(it);
        0
    }

    holds!(dmabuf_collector, iter_dmabuf_for_each => [LinuxSafe, XDP]);
};

/// `progs/iters_css_task.c:21` to `:83`: `iter_css_task_for_each`, an
/// `lsm/file_mprotect` program that returns its `ret` argument, the `int`
/// return slot at 24 past the 3 arguments of `file_mprotect(struct
/// vm_area_struct *vma, unsigned long reqprot, unsigned long prot)` in its
/// context, for another task and, for the task of the `.bss`
/// `target_pid`, takes `bpf_cgroup_from_id(cg_id)`, returns `-EPERM` (-1)
/// for null, counts into `css_task_cnt` the processes of `&cgrp->self` that
/// `bpf_for_each(css_task, task, css, CSS_TASK_ITER_PROCS)` (1) walks whose
/// `pid` equals `target_pid`, releases the cgroup and returns `-EPERM`; and
/// `cgroup_id_printer`, an `iter/cgroup` program (`?iter/cgroup`) that
/// prints the epilogue, the prologue and the id of the cgroup the way
/// `progs/cgroup_iter.c` does and counts the processes of its `self` the
/// same way. `prog_tests/iters.c` states `ASSERT_OK_PTR(skel,
/// "open_and_load")` on `iters_css_task__open_and_load()`, and
/// `prog_tests/cgroup_iter.c` states `ASSERT_OK(err, "skel_load")` on
/// `iters_css_task__load` with `cgroup_id_printer` set to load: the kernel
/// loads both programs. The third program, `iter_css_task_for_each_sleep`
/// (`?fentry.s`), stays outside every load of the selftests.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro for_each_css_task($pos:ident in $css:expr, $flags:expr => $body:block) {{
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_css_task_new(it, $css, <u64 as From<u32>>::from($flags));
        loop {
            let $pos = bpf_iter_css_task_next(it);
            if $pos.is_null() {
                break;
            }
            // SAFETY: the kernel answers a trusted task.
            let $pos = unsafe { &*$pos.cast::<kernel::TaskStruct>() };
            $body
        }
        bpf_iter_css_task_destroy(it);
    }}

    #[inline(always)]
    fn cgroup_id(cgrp: *const kernel::Cgroup) -> u64 {
        probe64(
            probe_ptr::<_, kernel::KernfsNode>(cgrp, field!(Cgroup, kn)),
            field!(KernfsNode, id),
        )
    }

    #[inline(never)]
    fn iter_css_task_for_each(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileMprotect,
        >,
        target_pid: &i32,
        css_task_cnt: &mut i32,
        cg_id: &u64,
    ) -> u64 {
        let ret = load32(ptr::from_ref(context).cast::<u8>(), 24);
        let cur_task = bpf_get_current_task_btf();
        if cur_task.pid != *target_pid {
            return bounded32(ret, -4095, 0);
        }
        let Some(cgrp) = bpf_cgroup_from_id(*cg_id) else {
            return bounded(u64::MAX, -4095, 0);
        };
        let css = cgrp.as_ptr().cast_mut().cast::<u8>();
        *css_task_cnt = 0;
        for_each_css_task!(task in css, 1 => {
            if task.pid == *target_pid {
                *css_task_cnt = css_task_cnt.wrapping_add(1);
            }
        });
        bpf_cgroup_release(cgrp);
        bounded(u64::MAX, -4095, 0)
    }

    #[inline(never)]
    fn cgroup_id_printer(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Cgroup,
        >,
        target_pid: &i32,
        css_task_cnt: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let seq_num = meta.seq_num;
        let cgrp = nullable_argument::<kernel::Cgroup>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr)
            .cast::<u8>();
        if cgrp.is_null() {
            seq_printf(seq, b"epilogue\n\0", []);
            return 0;
        }
        if seq_num == 0 {
            seq_printf(seq, b"prologue\n\0", []);
        }
        seq_printf(seq, b"%8llu\n\0", [cgroup_id(cgrp.cast())]);
        let css = cgrp.cast_mut();
        *css_task_cnt = 0;
        for_each_css_task!(task in css, 1 => {
            if task.pid == *target_pid {
                *css_task_cnt = css_task_cnt.wrapping_add(1);
            }
        });
        0
    }

    holds!(iter_css_task_for_each, cgroup_id_printer => [LinuxSafe, XDP]);
};

/// `progs/sock_iter_batch.c:14` to `:131` with `progs/test_jhash.h`:
/// `iter_tcp_soreuse` and `iter_udp_soreuse`, `iter/tcp` and `iter/udp`
/// programs that take the cookie of the socket, cast it with
/// `bpf_core_cast(sk, struct sock)` (an untrusted pointer whose loads read
/// [`bpf_probe_read_kernel`]), return 0 unless its family matches the
/// `.rodata` `sf`, its state `ss` (where `ss` stands nonzero, TCP alone) and
/// its receive address the loopback address (`skc_v6_rcv_saddr` 72 through
/// the static `ipv6_addr_loopback`, `skc_rcv_saddr` 4 through
/// `ipv4_addr_loopback`), pick `idx` by `sk_num` (14) against the `.rodata`
/// `ports`, store into the `.bss` `bucket[idx]` the listening bucket
/// (`jhash2` of the four words of the address with `net->hash_mix`, `skc_net`
/// 48 of `struct sock_common`, `hash_mix` 712 of `struct net`, xored with
/// `sk_num`, masked with `lhash2_mask` 60 of the `struct inet_hashinfo` at
/// `net->ipv4.tcp_death_row.hashinfo`, 1024 + 128 + 64) or the UDP slot
/// (`udp_portaddr_hash` 10 masked with `mask` 24 of the `struct udp_table`
/// at `net->ipv4.udp_table`, 1024 + 256), and write `idx` and the cookie
/// with `bpf_seq_write`; and `iter_tcp_destroy`, an `iter/tcp` program that
/// aborts with `bpf_sock_destroy` the socket whose cookie equals the
/// `.rodata` `destroy_cookie` and writes the cookie.
/// `prog_tests/sock_iter_batch.c` states
/// `ASSERT_OK(sock_iter_batch__load(skel), ...)` on every load, each with the
/// `.rodata` values of the sockets its subtest opens, so those values read as
/// arguments covering every load: the kernel loads the three programs.
const _: () = {
    #[inline(always)]
    fn rol32(word: u32, shift: u32) -> u32 {
        (word.wrapping_shl(shift))
            | (word.wrapping_shr(shift.wrapping_neg() & 31))
    }

    #[inline(always)]
    fn jhash2(k: &[u32; 4], length: u32, initval: u32) -> u32 {
        let mut length = length;
        let mut a = 0xdead_beef_u32
            .wrapping_add(length << 2)
            .wrapping_add(initval);
        let mut b = a;
        let mut c = a;
        let mut i = 0;
        while length > 3 {
            a = a.wrapping_add(k[i]);
            b = b.wrapping_add(k[i + 1]);
            c = c.wrapping_add(k[i + 2]);
            a = a.wrapping_sub(c);
            a ^= rol32(c, 4);
            c = c.wrapping_add(b);
            b = b.wrapping_sub(a);
            b ^= rol32(a, 6);
            a = a.wrapping_add(c);
            c = c.wrapping_sub(b);
            c ^= rol32(b, 8);
            b = b.wrapping_add(a);
            a = a.wrapping_sub(c);
            a ^= rol32(c, 16);
            c = c.wrapping_add(b);
            b = b.wrapping_sub(a);
            b ^= rol32(a, 19);
            a = a.wrapping_add(c);
            c = c.wrapping_sub(b);
            c ^= rol32(b, 4);
            b = b.wrapping_add(a);
            length -= 3;
            i += 3;
        }
        if length >= 1 {
            if length >= 3 {
                c = c.wrapping_add(k[i + 2]);
            }
            if length >= 2 {
                b = b.wrapping_add(k[i + 1]);
            }
            a = a.wrapping_add(k[i]);
            c ^= b;
            c = c.wrapping_sub(rol32(b, 14));
            a ^= c;
            a = a.wrapping_sub(rol32(c, 11));
            b ^= a;
            b = b.wrapping_sub(rol32(a, 25));
            c ^= b;
            c = c.wrapping_sub(rol32(b, 16));
            a ^= c;
            a = a.wrapping_sub(rol32(c, 4));
            b ^= a;
            b = b.wrapping_sub(rol32(a, 14));
            c ^= b;
            c = c.wrapping_sub(rol32(b, 24));
        }
        c
    }

    #[inline(always)]
    fn ipv6_addr_loopback(a: *const kernel::In6Addr) -> bool {
        (probe32(a, field!(In6Addr, in6_u.u6_addr32))
            | probe32(a, field!(In6Addr, in6_u.u6_addr32) + 4)
            | probe32(a, field!(In6Addr, in6_u.u6_addr32) + 8)
            | (probe32(a, field!(In6Addr, in6_u.u6_addr32) + 12)
                ^ u64::from(1_u32.to_be())))
            == 0
    }

    #[inline(always)]
    fn ipv4_addr_loopback(a: u32) -> bool {
        a == u32::from_be(0x7f00_0001)
    }

    #[inline(always)]
    fn selected(sk: *const kernel::Sock, sf: u32, ss: u32, tcp: bool) -> bool {
        let family = low32(probe16(sk, field!(Sock, __sk_common.skc_family)));
        !(family != sf
            || (tcp
                && ss != 0
                && low32(probe8(sk, field!(Sock, __sk_common.skc_state)))
                    != ss)
            || if family == 10 {
                !ipv6_addr_loopback(
                    field_of(sk, field!(Sock, __sk_common.skc_v6_rcv_saddr))
                        .cast(),
                )
            } else {
                !ipv4_addr_loopback(low32(probe32(
                    sk,
                    field!(Sock, __sk_common.skc_rcv_saddr),
                )))
            })
    }

    #[inline(always)]
    fn index(sk: *const kernel::Sock, ports: &[u16; 2]) -> Option<i32> {
        let sk_num = low16(probe16(sk, field!(Sock, __sk_common.skc_num)));
        if sk_num == ports[0] {
            Some(0)
        } else if sk_num == ports[1] {
            Some(1)
        } else if ports[0] == 0 && ports[1] == 0 {
            Some(0)
        } else {
            None
        }
    }

    #[inline(never)]
    fn iter_tcp_soreuse(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Tcp,
        >,
        sf: &u32,
        ss: &u32,
        ports: &[u16; 2],
        bucket: &mut [u32; 2],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let sk_common: *const u8 =
            nullable_argument::<kernel::SockCommon>(context, 1)
                .map_or(ptr::null(), Trusted::as_ptr)
                .cast();
        let mut sk = sk_common;
        if sk.is_null() {
            return 0;
        }
        let sock_cookie = bpf_get_socket_cookie(sk);
        sk = bpf_rdonly_cast(sk, kernel_type_id::<kernel::Sock>());
        let sock: *const kernel::Sock = sk.cast();
        if !selected(sock, *sf, *ss, true) {
            return 0;
        }
        let Some(idx) = index(sock, ports) else {
            return 0;
        };
        let net: *const kernel::Net =
            probe_ptr(sock, field!(Sock, __sk_common.skc_net));
        let words = [
            low32(probe32(
                sock,
                field!(Sock, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32),
            )),
            low32(probe32(
                sock,
                field!(Sock, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32) + 4,
            )),
            low32(probe32(
                sock,
                field!(Sock, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32) + 8,
            )),
            low32(probe32(
                sock,
                field!(Sock, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32) + 12,
            )),
        ];
        let mut hash =
            jhash2(&words, 4, low32(probe32(net, field!(Net, hash_mix))));
        hash ^= low32(probe16(sock, field!(Sock, __sk_common.skc_num)));
        let hinfo: *const kernel::InetHashinfo =
            probe_ptr(net, field!(Net, ipv4.tcp_death_row.hashinfo));
        bucket[offset(i64::from(idx).cast_unsigned())] =
            hash & low32(probe32(hinfo, field!(InetHashinfo, lhash2_mask)));
        bpf_seq_write(seq, (&raw const idx).cast(), 4);
        bpf_seq_write(seq, (&raw const sock_cookie).cast(), 8);
        0
    }

    #[inline(never)]
    fn iter_tcp_destroy(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Tcp,
        >,
        destroy_cookie: &u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let sk_common = nullable_argument::<kernel::SockCommon>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr)
            .cast::<u8>();
        if sk_common.is_null() {
            return 0;
        }
        let sock_cookie = bpf_get_socket_cookie(sk_common);
        if sock_cookie != *destroy_cookie {
            return 0;
        }
        bpf_sock_destroy(sk_common);
        bpf_seq_write(seq, (&raw const sock_cookie).cast(), 8);
        0
    }

    #[inline(never)]
    fn iter_udp_soreuse(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Udp,
        >,
        sf: &u32,
        ports: &[u16; 2],
        bucket: &mut [u32; 2],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let udp_sk: *const u8 =
            nullable_argument::<kernel::UdpSock>(context, 1)
                .map_or(ptr::null(), Trusted::as_ptr)
                .cast();
        let mut sk = udp_sk;
        if sk.is_null() {
            return 0;
        }
        let sock_cookie = bpf_get_socket_cookie(sk);
        sk = bpf_rdonly_cast(sk, kernel_type_id::<kernel::Sock>());
        let sock: *const kernel::Sock = sk.cast();
        if !selected(sock, *sf, 0, false) {
            return 0;
        }
        let Some(idx) = index(sock, ports) else {
            return 0;
        };
        let udptable: *const kernel::UdpTable = probe_ptr(
            probe_ptr::<_, kernel::Net>(
                sock,
                field!(Sock, __sk_common.skc_net),
            ),
            field!(Net, ipv4.udp_table),
        );
        bucket[offset(i64::from(idx).cast_unsigned())] =
            low32(probe16(sock, field!(Sock, __sk_common.skc_hash) + 2))
                & low32(probe32(udptable, field!(UdpTable, mask)));
        bpf_seq_write(seq, (&raw const idx).cast(), 4);
        bpf_seq_write(seq, (&raw const sock_cookie).cast(), 8);
        0
    }

    holds!(iter_tcp_soreuse, iter_tcp_destroy, iter_udp_soreuse => [LinuxSafe, XDP]);
};

/// `progs/map_percpu_stats.c:8` to `:23`, `dump_bpf_map`: an
/// `iter/bpf_map` program that prints `bpf_map_sum_elem_count(map)` with
/// `"%lld"` for the map whose `id` (84 of `struct bpf_map`) equals the
/// `.bss` global `target_id`. `map_tests/map_percpu_stats.c` states
/// `CHECK(ret != 0, "map_percpu_stats__load", ...)`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn dump_bpf_map(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMap,
        >,
        target_id: &u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let meta = trusted_argument::<kernel::BpfIterMeta>(context, 0);
        let seq = kernel_pointer::<u8>(meta.seq);
        let map = nullable_argument::<kernel::BpfMap>(context, 1)
            .map_or(ptr::null(), Trusted::as_ptr)
            .cast::<BpfMap>();
        if !map.is_null()
            && low32(probe32(map.cast::<kernel::BpfMap>(), field!(BpfMap, id)))
                == *target_id
        {
            let count = bpf_map_sum_elem_count(map).cast_signed();
            seq_printf(seq, b"%lld\0", [count.cast_unsigned()]);
        }
        0
    }

    holds!(dump_bpf_map => [LinuxSafe, XDP]);
};
