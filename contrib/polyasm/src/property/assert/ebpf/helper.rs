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
//! - `progs/test_skb_helpers.c`, with the verdict `prog_tests/skb_helpers.c`
//!   states on its load: `test_skb_helpers`.
//! - `progs/load_bytes_relative.c`, with the verdict
//!   `prog_tests/load_bytes_relative.c` states on its load:
//!   `load_bytes_relative`.
//! - `progs/skb_load_bytes.c`, with the verdict `prog_tests/skb_load_bytes.c`
//!   states on its `__open_and_load`: `skb_process`.
//! - `progs/empty_skb.c`, with the verdict `prog_tests/empty_skb.c` states on
//!   its `__open_and_load`: `redirect_ingress`, `redirect_egress`,
//!   `tc_redirect_ingress`, `tc_redirect_egress`, `tc_adjust_room`.
//! - `progs/csum_diff_test.c`, with the verdicts `prog_tests/test_csum_diff.c`
//!   states on `csum_diff_test__load` for the sixteen length pairs of its
//!   subtests: `compute_checksum` as `csum_diff_push_0` to `csum_diff_edge_3`.
//! - `progs/test_snprintf.c`, with the verdict `prog_tests/snprintf.c` states
//!   on `test_snprintf__open_and_load`: `handler`.
//! - `progs/test_snprintf_single.c`, with the verdicts the subtest
//!   `snprintf_negative` of `prog_tests/snprintf.c` states on
//!   `test_snprintf_single__load` for each format it writes into `fmt`:
//!   `handler` as `snprintf_negative_valid_usage` to
//!   `snprintf_negative_invalid_specifier_9`.
//! - `progs/trace_printk.c`, with the verdict `prog_tests/trace_printk.c`
//!   states on `trace_printk_lskel__load`: `sys_enter`.
//! - `progs/trace_vprintk.c`, with the verdict `prog_tests/trace_vprintk.c`
//!   states on `trace_vprintk_lskel__open_and_load`: `sys_enter`.
//! - `progs/test_legacy_printk.c` loads `handle_legacy` or `handle_modern`
//!   alone, and `prog_tests/legacy_printk.c` leaves the verdict of either load
//!   open ("we expect one of two variants can fail here").
//! - `progs/test_probe_read_user_str.c`, with the verdict
//!   `prog_tests/probe_read_user_str.c` states on its `__open_and_load`:
//!   `on_write`.
//! - `progs/test_probe_user.c`, with the verdict `prog_tests/probe_user.c`
//!   states on `bpf_object__load`: `handle_sys_connect` (the x86-64 object,
//!   which leaves out the `s390` program `handle_sys_socketcall`).
//! - `progs/test_varlen.c`, with the verdict `prog_tests/varlen.c` states on
//!   `test_varlen__open_and_load`: `handler64_unsigned`, `handler64_signed`,
//!   `handler32_unsigned`, `handler32_signed`, `handler_exit`.
//! - `progs/strncmp_test.c`, with the verdicts `prog_tests/test_strncmp.c`
//!   states on `strncmp_test__load` for each program alone: `do_strncmp`,
//!   `strncmp_bad_not_const_str_size`, `strncmp_bad_writable_target`,
//!   `strncmp_bad_not_null_term_target`.
//! - `progs/test_get_stack_rawtp.c` and `progs/test_get_stack_rawtp_err.c`,
//!   with the verdicts `prog_tests/get_stack_raw_tp.c` states on
//!   `bpf_prog_test_load`: `bpf_prog1`, `bpf_prog2`.
//! - `progs/stacktrace_map.c`, `progs/stacktrace_map_skip.c`,
//!   `progs/stacktrace_ips.c`, `progs/perf_event_stackmap.c` and
//!   `progs/test_stacktrace_build_id.c`, with the verdicts
//!   `prog_tests/stacktrace_map.c`, `prog_tests/stacktrace_map_skip.c`,
//!   `prog_tests/stacktrace_ips.c`, `prog_tests/perf_event_stackmap.c` and
//!   `prog_tests/stacktrace_build_id.c` state on their `__open_and_load`:
//!   `oncpu`; `oncpu`; `kprobe_test`, `kprobe_multi_test`, `rawtp_test`,
//!   `fentry_test`, `fexit_test`; `oncpu`; `oncpu`.
//! - `progs/test_perf_buffer.c`, `progs/test_perf_branches.c` and
//!   `progs/get_branch_snapshot.c`, with the verdicts
//!   `prog_tests/perf_buffer.c`, `prog_tests/perf_branches.c` and
//!   `prog_tests/get_branch_snapshot.c` state on their `__open_and_load`:
//!   `handle_sys_enter`; `perf_branches`; `test1`.
//! - `progs/test_ns_current_pid_tgid.c`, with the verdicts
//!   `prog_tests/ns_current_pid_tgid.c` states on
//!   `test_ns_current_pid_tgid__load` for each program alone: `tp_handler`,
//!   `cgroup_bind4`, `sk_msg`.
//! - `progs/test_task_pt_regs.c`, with the verdict `prog_tests/task_pt_regs.c`
//!   states on `test_task_pt_regs__open_and_load`: `handle_uprobe`.
//! - `progs/test_send_signal_kern.c`, with the verdicts
//!   `prog_tests/send_signal.c` and `prog_tests/send_signal_sched_switch.c`
//!   state on `test_send_signal_kern__open_and_load`: `send_signal_tp`,
//!   `send_signal_tp_sched`, `send_signal_perf`.
//! - `progs/read_vsyscall.c` and `progs/test_build_id.c`, with the verdicts
//!   `prog_tests/read_vsyscall.c` and `prog_tests/build_id.c` state on their
//!   `__open_and_load`: `do_probe_read`, `do_copy_from_user`; `uprobe_nofault`,
//!   `uprobe_sleepable`.
//! - `progs/test_ringbuf.c`, `progs/test_ringbuf_n.c`,
//!   `progs/test_ringbuf_map_key.c`, `progs/test_ringbuf_write.c` and
//!   `progs/test_ringbuf_overwrite.c`, with the verdicts `prog_tests/ringbuf.c`
//!   states on their `_lskel__load`: `test_ringbuf`, `test_ringbuf_n`,
//!   `test_ringbuf_mem_map_key`, `test_ringbuf_write`,
//!   `test_overwrite_ringbuf`; `progs/test_ringbuf_multi.c`, with the verdict
//!   `prog_tests/ringbuf_multi.c` states on `test_ringbuf_multi__load`:
//!   `test_ringbuf`.
//! - `progs/fib_lookup.c`, with the verdict `prog_tests/fib_lookup.c` states on
//!   `fib_lookup__open_and_load`: `fib_lookup`, `fib_lookup_xdp`,
//!   `fib_lookup_redirect`, `xdp_count`.
//! - `progs/test_check_mtu.c`, with the verdicts `prog_tests/check_mtu.c`
//!   states on `test_check_mtu__open_and_load` and, with the MTU and the index
//!   of the device written into its `.rodata`, on `test_check_mtu__load`:
//!   `xdp_use_helper_basic`, `xdp_use_helper`, `xdp_exceed_mtu`,
//!   `xdp_minus_delta`, `xdp_input_len`, `xdp_input_len_exceed`,
//!   `tc_use_helper`, `tc_exceed_mtu`, `tc_exceed_mtu_da`, `tc_minus_delta`,
//!   `tc_input_len`, `tc_input_len_exceed`, `tc_chk_segs_flag`.
//! - `progs/netns_cookie_prog.c` and `progs/socket_cookie_prog.c`, with the
//!   verdicts `prog_tests/netns_cookie.c` and `prog_tests/socket_cookie.c`
//!   state on their `__open_and_load`: `get_netns_cookie_sockops`,
//!   `get_netns_cookie_sk_msg`, `get_netns_cookie_tcx`,
//!   `get_netns_cookie_cgroup_skb`; `set_cookie`, `update_cookie_sockops`,
//!   `update_cookie_tracing`.
//! - `progs/snprintf_btf_void.c`, with the verdict `prog_tests/snprintf_btf.c`
//!   states on `snprintf_btf_void__open_and_load`: `dump_type`.
//! - `progs/cgroup_storage.c`, `progs/cg_storage_multi_egress_only.c`,
//!   `progs/cg_storage_multi_isolated.c` and `progs/cg_storage_multi_shared.c`
//!   (with `progs/cg_storage_multi.h`), with the verdicts
//!   `prog_tests/cgroup_storage.c` and `prog_tests/cg_storage_multi.c` state on
//!   their `__open_and_load`: `bpf_prog`, `trigger_oob`; `egress`; `egress1`,
//!   `egress2`, `ingress`; `egress1`, `egress2`, `ingress`.
//! - The output benchmarks, with the verdict the `benchs/*.c` file states on
//!   the load of each (`exit(1)` past a load that fails), at the default
//!   settings of the benchmark: `progs/ringbuf_bench.c` and
//!   `progs/perfbuf_bench.c` (`benchs/bench_ringbufs.c`, `batch_cnt` 500):
//!   `bench_ringbuf`, `bench_perfbuf`; `progs/strncmp_bench.c`
//!   (`benchs/bench_strncmp.c`, `cmp_str_len` 32): `strncmp_no_helper`,
//!   `strncmp_helper`.
//! - `progs/netif_receive_skb.c`, with the verdict `prog_tests/snprintf_btf.c`
//!   states on `netif_receive_skb__load`: `trace_netif_receive_skb`.
//!
//! `struct test_val` holds 48 bytes (`index` and `foo[11]`, `foo` at 4) and
//! `struct other_val` 16 (`foo` 0, `bar` 8); `map_hash_48b` and
//! `map_array_48b` hold one `struct test_val` per key, `map_hash_16b` one
//! `struct other_val` and `map_hash_8b` one 8-byte value per 8-byte key;
//! `map_ringbuf` is a 4096-byte ring buffer; `cgroup_storage` and
//! `percpu_cgroup_storage` hold 64-byte values (`TEST_DATA_LEN`). The
//! context of a `tracepoint` program is the [`TraceEntry`] record of the
//! 8192 bytes of `PERF_MAX_TRACE_SIZE`; the `iter/task` context answers
//! `meta->seq` and `task`, null or a task, as raw pointer arguments.
//!
//! The family gathers, below `3rd/ubpf/tests`, the helper calls of the uBPF
//! suite: `helpers/call.data`, `helpers/call-memfrob.data`,
//! `helpers/call-save.data`, `extensions/call_unwind.data`.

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
///
/// The unprivileged loader reads as
/// `stack_bitwise_and_zero_included_unprivileged` and
/// `stack_jmp_no_min_check_unprivileged`: the kernel ends both loads for it.
const _: () = {
    static MAP_RINGBUF: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn bitwise_and_jmp_correct_bounds(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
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
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn stack_bitwise_and_zero_included(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        r0: u64,
    ) -> u64 {
        let map_ringbuf = &raw const MAP_RINGBUF;
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r6: u64 = 0;
        store64(r10, -128, r6);
        let mut r3 = r0;
        r3 &= 64;
        let r1 = map_ringbuf;
        let r2 = r10.wrapping_offset(-64);
        let r4: u64 = 0;
        bpf_ringbuf_output(r1.cast(), r2, r3, r4)
    }

    #[inline(never)]
    fn stack_bitwise_and_zero_included_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        r0: u64,
    ) -> u64 {
        unprivileged();
        let map_ringbuf = &raw const MAP_RINGBUF;
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r6: u64 = 0;
        store64(r10, -128, r6);
        let mut r3 = r0;
        r3 &= 64;
        let r1 = map_ringbuf;
        let r2 = r10.wrapping_offset(-64);
        let r4: u64 = 0;
        bpf_ringbuf_output(r1.cast(), r2, r3, r4)
    }

    #[inline(never)]
    fn bitwise_and_jmp_wrong_max(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 192]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(192);
        let r2 = load64(ptr::from_ref(context).cast::<u8>(), 8);
        let r1 = r10.wrapping_offset(-64);
        store64(r1, -128, r2);
        let mut r2 = load64(r1, -128);
        r2 &= 65;
        let r4: u64 = 0;
        if r4 < r2 {
            let r3: u64 = 0;
            bpf_probe_read_kernel(
                r1,
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn memory_stack_jmp_correct_bounds(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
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
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn stack_jmp_signed_correct_bounds(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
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
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn memory_stack_jmp_bounds_offset(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 192]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(192);
        let r2 = load64(ptr::from_ref(context).cast::<u8>(), 8);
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
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn memory_stack_jmp_wrong_max(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 192]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(192);
        let r2 = load64(ptr::from_ref(context).cast::<u8>(), 8);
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
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn stack_jmp_no_max_check(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 192]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(192);
        let r2 = load64(ptr::from_ref(context).cast::<u8>(), 8);
        let r1 = r10.wrapping_offset(-64);
        store64(r1, -128, r2);
        let r2 = load64(r1, -128);
        let r4: u64 = 0;
        if r4 < r2 {
            let r3: u64 = 0;
            bpf_probe_read_kernel(
                r1,
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn stack_jmp_no_min_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        r0: u64,
    ) -> u64 {
        let map_ringbuf = &raw const MAP_RINGBUF;
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r6: u64 = 0;
        store64(r10, -128, r6);
        let r3 = r0;
        if r3 <= 64 {
            let r1 = map_ringbuf;
            let r2 = r10.wrapping_offset(-64);
            let r4: u64 = 0;
            bpf_ringbuf_output(r1.cast(), r2, r3, r4);
        }
        0
    }

    #[inline(never)]
    fn stack_jmp_no_min_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        r0: u64,
    ) -> u64 {
        unprivileged();
        let map_ringbuf = &raw const MAP_RINGBUF;
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r6: u64 = 0;
        store64(r10, -128, r6);
        let r3 = r0;
        if r3 <= 64 {
            let r1 = map_ringbuf;
            let r2 = r10.wrapping_offset(-64);
            let r4: u64 = 0;
            bpf_ringbuf_output(r1.cast(), r2, r3, r4);
        }
        0
    }

    #[inline(never)]
    fn jmp_signed_no_min_check(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 192]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(192);
        let r2 = load64(ptr::from_ref(context).cast::<u8>(), 8);
        let r1 = r10.wrapping_offset(-64);
        store64(r1, -128, r2);
        let r2 = load64(r1, -128);
        if r2.cast_signed() > 64 {
            return ended();
        }
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        );
        0
    }

    holds!(
        bitwise_and_jmp_correct_bounds,
        memory_stack_jmp_correct_bounds,
        stack_jmp_signed_correct_bounds,
        stack_bitwise_and_zero_included,
        stack_jmp_no_min_check,
        => [LinuxSafe, XDP]
    );
    breaks!(
        stack_bitwise_and_zero_included_unprivileged,
        bitwise_and_jmp_wrong_max,
        memory_stack_jmp_bounds_offset,
        memory_stack_jmp_wrong_max,
        stack_jmp_no_max_check,
        stack_jmp_no_min_check_unprivileged,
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
    fn memory_map_jmp_correct_bounds(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn memory_map_jmp_wrong_max(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r6 = load64(ptr::from_ref(context).cast::<u8>(), 8);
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
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn map_adjusted_jmp_correct_bounds(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
            );
        }
        0
    }

    #[inline(never)]
    fn map_adjusted_jmp_wrong_max(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r6 = load64(ptr::from_ref(context).cast::<u8>(), 8);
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
                u64::from(low32(r2)),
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
    fn ptr_to_mem_or_null_1(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r1: u64 = 0;
        let r2: u64 = 0;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            ptr::with_exposed_provenance(offset(r1)),
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_2(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r2 = load32(ptr::from_ref(context).cast::<u8>(), 0);
        let r1: u64 = 0;
        store64(r10, -128, r2);
        let mut r2 = load64(r10, -128);
        r2 &= 64;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            ptr::with_exposed_provenance(offset(r1)),
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_3(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_4(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_5(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_6(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_7(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    holds!(
        ptr_to_mem_or_null_1,
        ptr_to_mem_or_null_3,
        ptr_to_mem_or_null_4,
        => [LinuxSafe, XDP]
    );
    pending!(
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
///
/// The unprivileged loader reads as
/// `variable_memory_8_bytes_leak_unprivileged`: the kernel ends the load for
/// it.
const _: () = {
    static MAP_RINGBUF: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn ptr_to_mem_or_null_8(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 0;
        let r2: u64 = 0;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            ptr::with_exposed_provenance_mut(offset(r1)),
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_9(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 0;
        let r2: u64 = 1;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            ptr::with_exposed_provenance_mut(offset(r1)),
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_10(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r1 = r10.wrapping_offset(-8);
        let r2: u64 = 0;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_11(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r2: u64 = 0;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_12(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_13(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn variable_memory_8_bytes_leak(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        r0: u64,
    ) -> u64 {
        let map_ringbuf = &raw const MAP_RINGBUF;
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r6: u64 = 0;
        store64(r10, -128, r6);
        let mut r3 = r0;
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
        bpf_ringbuf_output(r1.cast(), r2, r3, r4);
        0
    }

    #[inline(never)]
    fn variable_memory_8_bytes_leak_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        r0: u64,
    ) -> u64 {
        unprivileged();
        let map_ringbuf = &raw const MAP_RINGBUF;
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r6: u64 = 0;
        store64(r10, -128, r6);
        let mut r3 = r0;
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
        bpf_ringbuf_output(r1.cast(), r2, r3, r4);
        0
    }

    #[inline(never)]
    fn bytes_no_leak_init_memory(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed();
        let _r1 = load64(r10, -16);
        r0.cast_unsigned()
    }

    holds!(
        ptr_to_mem_or_null_10,
        ptr_to_mem_or_null_11,
        bytes_no_leak_init_memory,
        variable_memory_8_bytes_leak,
        => [LinuxSafe, XDP]
    );
    pending!(ptr_to_mem_or_null_12, ptr_to_mem_or_null_13 => [LinuxSafe, XDP]);
    breaks!(
        ptr_to_mem_or_null_8,
        ptr_to_mem_or_null_9,
        variable_memory_8_bytes_leak_unprivileged,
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
    fn access_to_map_full_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r2: u64 = 48;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn access_to_map_partial_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r2: u64 = 8;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn access_to_map_empty_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_ptr();
        let r2: u64 = 0;
        bpf_trace_printk(r1, u64::from(low32(r2)))
    }

    #[inline(never)]
    fn access_to_map_possibly_empty_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_ptr();
        let mut r7 = load64(r0.as_ptr(), 0);
        r7 &= 4;
        let mut r2: u64 = 0;
        r2 = r2.wrapping_add(r7);
        bpf_trace_printk(r1, u64::from(low32(r2)))
    }

    #[inline(never)]
    fn map_out_of_bound_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r2: u64 = 48 + 8;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn access_to_map_negative_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r2: u64 = (-8_i64).cast_unsigned();
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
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
    fn via_const_imm_full_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr().wrapping_add(4);
        let r2: u64 = 48 - 4;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn via_const_imm_partial_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr().wrapping_add(4);
        let r2: u64 = 8;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn via_const_imm_empty_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_ptr().wrapping_add(4);
        let r2: u64 = 0;
        bpf_trace_printk(r1, u64::from(low32(r2)))
    }

    #[inline(never)]
    fn imm_out_of_bound_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr().wrapping_add(4);
        let r2: u64 = 48 - 4 + 8;
        let r3: u64 = 0;
        bpf_probe_read_kernel(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn const_imm_negative_range_adjustment_1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn const_imm_negative_range_adjustment_2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn via_const_reg_full_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn via_const_reg_partial_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn via_const_reg_empty_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3: u64 = 0;
        let r1 = r0.as_ptr().wrapping_add(offset(r3));
        let r2: u64 = 0;
        bpf_trace_printk(r1, u64::from(low32(r2)))
    }

    #[inline(never)]
    fn reg_out_of_bound_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn const_reg_negative_range_adjustment_1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn const_reg_negative_range_adjustment_2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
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
    fn map_via_variable_full_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn map_via_variable_partial_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn map_via_variable_empty_range(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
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
        bpf_trace_printk(r1, u64::from(low32(r2)))
    }

    #[inline(never)]
    fn via_variable_no_max_check_1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn via_variable_wrong_max_check_1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    pending!(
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
    fn bounds_check_using_good_access_1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
    fn bounds_check_using_bad_access_1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
    fn bounds_check_using_good_access_2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
    fn bounds_check_using_bad_access_2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
    fn check_using_s_good_access_1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
    fn using_s_good_access_2_1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
    fn check_using_s_bad_access_1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
    fn check_using_s_good_access_2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
    fn using_s_good_access_2_2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
    fn check_using_s_bad_access_2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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
    static MAP_HASH_16B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 16, 1, 0);

    #[inline(never)]
    fn lookup_helper_access_to_map(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r2 = r0.as_ptr();
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1.cast(), r2))
    }

    #[inline(never)]
    fn update_helper_access_to_map(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r4: u64 = 0;
        let r3 = r0.as_ptr();
        let r2 = r0.as_ptr();
        let r1 = map_hash_16b;
        bpf_map_update_elem(r1.cast(), r2, r3, r4)
    }

    #[inline(never)]
    fn access_to_map_wrong_size(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r4: u64 = 0;
        let r3 = r0.as_ptr();
        let r2 = r0.as_ptr();
        let r1 = map_hash_16b;
        bpf_map_update_elem(r1.cast(), r2, r3, r4)
    }

    #[inline(never)]
    fn adjusted_map_via_const_imm(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r2 = r0.as_ptr().wrapping_add(8);
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1.cast(), r2))
    }

    #[inline(never)]
    fn imm_out_of_bound_1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r2 = r0.as_ptr().wrapping_add(16 - 4);
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1.cast(), r2))
    }

    #[inline(never)]
    fn imm_out_of_bound_2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r2 = r0.as_ptr().wrapping_offset(-4);
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1.cast(), r2))
    }

    #[inline(never)]
    fn adjusted_map_via_const_reg(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3: u64 = 8;
        let r2 = r0.as_ptr().wrapping_add(offset(r3));
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1.cast(), r2))
    }

    #[inline(never)]
    fn reg_out_of_bound_1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3: u64 = 16 - 4;
        let r2 = r0.as_ptr().wrapping_add(offset(r3));
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1.cast(), r2))
    }

    #[inline(never)]
    fn reg_out_of_bound_2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3: i64 = -4;
        let r2 = r0.as_ptr().wrapping_offset(r3 as isize);
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1.cast(), r2))
    }

    #[inline(never)]
    fn to_adjusted_map_via_variable(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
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
        address(bpf_map_lookup_elem(r1.cast(), r2))
    }

    #[inline(never)]
    fn via_variable_no_max_check_2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r3 = load32(r0.as_ptr(), 0);
        let r2 = r0.as_ptr().wrapping_add(offset(r3));
        let r1 = map_hash_16b;
        address(bpf_map_lookup_elem(r1.cast(), r2))
    }

    #[inline(never)]
    fn via_variable_wrong_max_check_2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 16]>,
    ) -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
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
        address(bpf_map_lookup_elem(r1.cast(), r2))
    }

    holds!(update_helper_access_to_map => [LinuxSafe, XDP]);
    pending!(
        lookup_helper_access_to_map,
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
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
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
        let r0 = bpf_get_stack(r1, r2, u64::from(low32(r3)), r4);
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
        bpf_get_stack(r1, r2, u64::from(low32(r3)), r4)
    }

    #[inline(never)]
    fn return_r0_range_is_refined(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
        >,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let r6 = trusted_argument::<kernel::BpfIterMeta>(r1, 0);
        let r6 = kernel_pointer::<u8>(r6.seq);
        let r7 = nullable_argument::<kernel::TaskStruct>(r1, 1)
            .map_or(ptr::null(), |task| task.as_ptr().cast::<u8>());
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
        let r0 =
            bpf_get_task_stack(r1, r2, u64::from(low32(r3)), r4).cast_signed();
        if r0 <= 0 {
            return 0;
        }
        let r1 = r6;
        let r2 = r9;
        let r3 = r0.cast_unsigned();
        bpf_seq_write(r1, r2, u64::from(low32(r3)));
        0
    }

    pending!(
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
///
/// The unprivileged loader reads as
/// `ringbuf_invalid_reservation_offset_1_unprivileged` and
/// `ringbuf_invalid_reservation_offset_2_unprivileged`: the kernel ends both
/// loads for it.
const _: () = {
    static MAP_RINGBUF: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn ringbuf_invalid_reservation_offset_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_ringbuf = &raw const MAP_RINGBUF;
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
    fn ringbuf_invalid_reservation_offset_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_ringbuf = &raw const MAP_RINGBUF;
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
    fn ringbuf_invalid_reservation_offset_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_ringbuf = &raw const MAP_RINGBUF;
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
    fn ringbuf_invalid_reservation_offset_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_ringbuf = &raw const MAP_RINGBUF;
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
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let map_ringbuf = &raw const MAP_RINGBUF;
        let context = ptr::from_ref(context).cast::<u8>();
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
        bpf_fib_lookup(
            r1,
            r2,
            i64::from(low32(r3).cast_signed()).cast_unsigned(),
            u64::from(low32(r4)),
        );
        let r1 = r7;
        let r2: u64 = 0;
        bpf_ringbuf_submit(r1, r2);
        0
    }

    pending!(passing_rb_mem_to_helpers => [LinuxSafe, XDP]);
    breaks!(
        ringbuf_invalid_reservation_offset_1,
        ringbuf_invalid_reservation_offset_1_unprivileged,
        ringbuf_invalid_reservation_offset_2,
        ringbuf_invalid_reservation_offset_2_unprivileged,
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
    fn dynptr_slice_null_buf_size_precise(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut dptr = MaybeUninit::<[u8; 16]>::uninit();
        let dptr = dptr.as_mut_ptr().cast::<u8>();
        bpf_dynptr_from_skb(skb, 0, dptr);
        let p = bpf_dynptr_slice(dptr, 0, ptr::null_mut(), 8);
        if !p.is_null() {
            return i64::from(low8(load8(p, 0)).cast_signed()).cast_unsigned();
        }
        0
    }

    pending!(dynptr_slice_null_buf_size_precise => [LinuxSafe, XDP]);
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
    fn inline_bpf_get_current_task(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        bpf_get_current_task();
        0
    }

    #[inline(never)]
    fn inline_bpf_get_smp_processor_id(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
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
    fn arg_ptr_to_long_uninitialized(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn ptr_to_long_half_uninitialized(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn arg_ptr_to_long_misaligned(
        _context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL, BPF_CGROUP_SYSCTL>,
    ) -> u64 {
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
    fn to_long_size_sizeof_long(
        _context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL, BPF_CGROUP_SYSCTL>,
    ) -> u64 {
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
    fn arg_ptr_to_long_initialized(
        _context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL, BPF_CGROUP_SYSCTL>,
    ) -> u64 {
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
///
/// The call of `bpf_get_local_storage` on `map_hash_8b`, a hash map
/// (`map_type 1`) that `check_map_func_compatibility` closes to the helper
/// wherever the call stands, reads as [`ended`].
///
/// The unprivileged loader reads as `valid_cgroup_storage_access_unprivileged`,
/// `invalid_cgroup_storage_access_1_unprivileged`,
/// `invalid_cgroup_storage_access_2_unprivileged`,
/// `invalid_cgroup_storage_access_3_unprivileged`,
/// `invalid_cgroup_storage_access_4_unprivileged`,
/// `invalid_cgroup_storage_access_5_unprivileged` and
/// `invalid_cgroup_storage_access_6_unprivileged`: the kernel loads
/// `valid_cgroup_storage_access` and ends `invalid_cgroup_storage_access_1`,
/// `invalid_cgroup_storage_access_2`, `invalid_cgroup_storage_access_3`,
/// `invalid_cgroup_storage_access_4`, `invalid_cgroup_storage_access_5` and
/// `invalid_cgroup_storage_access_6` for it.
const _: () = {
    static CGROUP_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGROUP_STORAGE, 16, 64, 0, 0);
    static MAP_HASH_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1, 0);

    #[inline(never)]
    fn valid_cgroup_storage_access(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let r2: u64 = 0;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn valid_cgroup_storage_access_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let r2: u64 = 0;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_1(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let _r2: u64 = 0;
        let _r1 = map_hash_8b;
        ended()
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let map_hash_8b = &raw const MAP_HASH_8B;
        let _r2: u64 = 0;
        let _r1 = map_hash_8b;
        ended()
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_2(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let _r2: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let _r2: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_3(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let r2: u64 = 0;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let mut r1 = load32(r0, 256);
        r1 = r1.wrapping_add(1);
        let _r1 = r1;
        0
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_3_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let r2: u64 = 0;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let mut r1 = load32(r0, 256);
        r1 = r1.wrapping_add(1);
        let _r1 = r1;
        0
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_4(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let r2: u64 = 0;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let mut r1 = load32(r0, -2);
        let r0 = r1;
        r1 = r1.wrapping_add(1);
        let _r1 = r1;
        r0
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_4_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let r2: u64 = 0;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let mut r1 = load32(r0, -2);
        let r0 = r1;
        r1 = r1.wrapping_add(1);
        let _r1 = r1;
        r0
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_5(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let r2: u64 = 7;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_5_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let r2: u64 = 7;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_6(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let context = ptr::from_ref(context).cast::<u8>();
        let r2 = address(context);
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn invalid_cgroup_storage_access_6_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let context = ptr::from_ref(context).cast::<u8>();
        let r2 = address(context);
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    holds!(
        valid_cgroup_storage_access,
        valid_cgroup_storage_access_unprivileged,
        => [LinuxSafe, XDP]
    );
    breaks!(
        invalid_cgroup_storage_access_1,
        invalid_cgroup_storage_access_1_unprivileged,
        invalid_cgroup_storage_access_2,
        invalid_cgroup_storage_access_2_unprivileged,
        invalid_cgroup_storage_access_3,
        invalid_cgroup_storage_access_3_unprivileged,
        invalid_cgroup_storage_access_4,
        invalid_cgroup_storage_access_4_unprivileged,
        invalid_cgroup_storage_access_5,
        invalid_cgroup_storage_access_5_unprivileged,
        invalid_cgroup_storage_access_6,
        invalid_cgroup_storage_access_6_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_cgroup_storage.c:169` to `:305`, the same seven programs
/// on the per-CPU cgroup storage ("valid per-cpu cgroup storage access",
/// "invalid per-cpu cgroup storage access 1" to "6"): the 64-byte value of
/// `percpu_cgroup_storage`, apart from "4", which the source spells with
/// `cgroup_storage`. The verdicts of the block above: the kernel loads the
/// first program and ends the load of the other six.
///
/// The call of `bpf_get_local_storage` on `map_hash_8b`, a hash map
/// (`map_type 1`) that `check_map_func_compatibility` closes to the helper
/// wherever the call stands, reads as [`ended`].
///
/// The unprivileged loader reads as
/// `per_cpu_cgroup_storage_access_unprivileged`,
/// `cpu_cgroup_storage_access_1_unprivileged`,
/// `cpu_cgroup_storage_access_2_unprivileged`,
/// `cpu_cgroup_storage_access_3_unprivileged`,
/// `cpu_cgroup_storage_access_4_unprivileged`,
/// `cpu_cgroup_storage_access_5_unprivileged` and
/// `cpu_cgroup_storage_access_6_unprivileged`: the kernel loads
/// `per_cpu_cgroup_storage_access` and ends `cpu_cgroup_storage_access_1`,
/// `cpu_cgroup_storage_access_2`, `cpu_cgroup_storage_access_3`,
/// `cpu_cgroup_storage_access_4`, `cpu_cgroup_storage_access_5` and
/// `cpu_cgroup_storage_access_6` for it.
const _: () = {
    static PERCPU_CGROUP_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE, 16, 64, 0, 0);
    static MAP_HASH_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1, 0);
    static CGROUP_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGROUP_STORAGE, 16, 64, 0, 0);

    #[inline(never)]
    fn per_cpu_cgroup_storage_access(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let percpu_cgroup_storage = &raw const PERCPU_CGROUP_STORAGE;
        let r2: u64 = 0;
        let r1 = percpu_cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn per_cpu_cgroup_storage_access_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let percpu_cgroup_storage = &raw const PERCPU_CGROUP_STORAGE;
        let r2: u64 = 0;
        let r1 = percpu_cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_1(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let _r2: u64 = 0;
        let _r1 = map_hash_8b;
        ended()
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let map_hash_8b = &raw const MAP_HASH_8B;
        let _r2: u64 = 0;
        let _r1 = map_hash_8b;
        ended()
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_2(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let _r2: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let _r2: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_3(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let percpu_cgroup_storage = &raw const PERCPU_CGROUP_STORAGE;
        let r2: u64 = 0;
        let r1 = percpu_cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let mut r1 = load32(r0, 256);
        r1 = r1.wrapping_add(1);
        let _r1 = r1;
        0
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_3_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let percpu_cgroup_storage = &raw const PERCPU_CGROUP_STORAGE;
        let r2: u64 = 0;
        let r1 = percpu_cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let mut r1 = load32(r0, 256);
        r1 = r1.wrapping_add(1);
        let _r1 = r1;
        0
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_4(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let r2: u64 = 0;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let mut r1 = load32(r0, -2);
        let r0 = r1;
        r1 = r1.wrapping_add(1);
        let _r1 = r1;
        r0
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_4_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let r2: u64 = 0;
        let r1 = cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let mut r1 = load32(r0, -2);
        let r0 = r1;
        r1 = r1.wrapping_add(1);
        let _r1 = r1;
        r0
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_5(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let percpu_cgroup_storage = &raw const PERCPU_CGROUP_STORAGE;
        let r2: u64 = 7;
        let r1 = percpu_cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_5_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let percpu_cgroup_storage = &raw const PERCPU_CGROUP_STORAGE;
        let r2: u64 = 7;
        let r1 = percpu_cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_6(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let percpu_cgroup_storage = &raw const PERCPU_CGROUP_STORAGE;
        let context = ptr::from_ref(context).cast::<u8>();
        let r2 = address(context);
        let r1 = percpu_cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    #[inline(never)]
    fn cpu_cgroup_storage_access_6_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let percpu_cgroup_storage = &raw const PERCPU_CGROUP_STORAGE;
        let context = ptr::from_ref(context).cast::<u8>();
        let r2 = address(context);
        let r1 = percpu_cgroup_storage;
        let r0 = bpf_get_local_storage(r1.cast(), r2);
        let r1 = load32(r0, 0);
        let mut r0 = r1;
        r0 &= 1;
        r0
    }

    holds!(
        per_cpu_cgroup_storage_access,
        per_cpu_cgroup_storage_access_unprivileged,
        => [LinuxSafe, XDP]
    );
    breaks!(
        cpu_cgroup_storage_access_1,
        cpu_cgroup_storage_access_1_unprivileged,
        cpu_cgroup_storage_access_2,
        cpu_cgroup_storage_access_2_unprivileged,
        cpu_cgroup_storage_access_3,
        cpu_cgroup_storage_access_3_unprivileged,
        cpu_cgroup_storage_access_4,
        cpu_cgroup_storage_access_4_unprivileged,
        cpu_cgroup_storage_access_5,
        cpu_cgroup_storage_access_5_unprivileged,
        cpu_cgroup_storage_access_6,
        cpu_cgroup_storage_access_6_unprivileged,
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
    static CGROUP_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGROUP_STORAGE, 16, 64, 0, 0);

    #[inline(never)]
    fn non_zero_flags_on_a_pruned_path(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        r0: u64,
    ) -> u64 {
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let mut r2: u64 = 1;
        if r0 != 0 {
            r2 = 0;
        }
        let r1 = cgroup_storage;
        bpf_get_local_storage(r1.cast(), r2);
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
    static MAP_EVENT_OUTPUT: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 1, 0);

    #[rustc_macro_transparency = "semiopaque"]
    macro perf_event($($line:literal $name:ident: $context:ty;)+) {
        $(
            #[inline(never)]
            fn $name(context: &$context) -> u64 {
                let context = ptr::from_ref(context).cast::<u8>();
                let map = &raw const MAP_EVENT_OUTPUT;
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
        40 perfevent_for_sockops: BpfSockOps<BPF_PROG_TYPE_SOCK_OPS>;
        48 perfevent_for_tc: SkBuff<BPF_PROG_TYPE_SCHED_CLS>;
        56 perfevent_for_lwt_out: SkBuff<BPF_PROG_TYPE_LWT_OUT>;
        64 perfevent_for_xdp: XdpMd<BPF_PROG_TYPE_XDP>;
        72 perfevent_for_socket_filter: SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>;
        80 perfevent_for_sk_skb: SkBuff<BPF_PROG_TYPE_SK_SKB>;
        88 perfevent_for_cgroup_skb: SkBuff<BPF_PROG_TYPE_CGROUP_SKB>;
        96 perfevent_for_cgroup_dev: BpfCgroupDevCtx<BPF_PROG_TYPE_CGROUP_DEVICE>;
        104 perfevent_for_cgroup_sysctl: BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>;
        112 perfevent_for_cgroup_sockopt:
            BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>;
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
    fn flow_dissector_load_bytes(
        context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 1];
        let r10 = frame.len();
        let r1 = context;
        let r2: u64 = 0;
        let r3 = r10 - 1;
        let r4: u64 = 1;
        let r0 = bpf_skb_load_bytes(
            r1,
            u64::from(low32(r2)),
            frame.as_mut_ptr().wrapping_add(r3),
            u64::from(low32(r4)),
        )
        .cast_signed()
        .cast_unsigned();
        if r0 != 0 {
            return 0;
        }
        2
    }

    holds!(flow_dissector_load_bytes => [LinuxSafe, XDP]);
};

/// `progs/test_skb_helpers.c:17`, `test_skb_helpers`: the `tc` program
/// takes the address `bpf_get_current_task()` answers as `task`, copies
/// `task->tgid` (1788 in `struct task_struct`) into the 4-byte frame
/// `tpid` through `bpf_probe_read_kernel` and the string `task->comm`
/// (2264) into the 16-byte frame `comm` through
/// `bpf_probe_read_kernel_str`, returning 0. `prog_tests/skb_helpers.c`
/// states `ASSERT_OK(err, "load")` on `bpf_prog_test_load` of
/// `test_skb_helpers.bpf.o`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn test_skb_helpers(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut comm = MaybeUninit::<[u8; 16]>::uninit();
        let mut tpid = MaybeUninit::<u32>::uninit();
        let task: *const u8 =
            ptr::with_exposed_provenance(offset(bpf_get_current_task()));
        bpf_probe_read_kernel(
            tpid.as_mut_ptr().cast(),
            4,
            task.wrapping_add(field!(TaskStruct, tgid)),
        );
        bpf_probe_read_kernel_str(
            comm.as_mut_ptr().cast(),
            16,
            task.wrapping_add(field!(TaskStruct, comm)),
        );
        0
    }

    pending!(test_skb_helpers => [LinuxSafe, XDP]);
};

/// `progs/load_bytes_relative.c:19`, `load_bytes_relative`: the
/// `cgroup_skb/egress` program calls `bpf_skb_load_bytes_relative` into the
/// 14-byte frame `eth` at 0 from `BPF_HDR_START_MAC` (0), into the 20-byte
/// frame `iph` at 0 from `BPF_HDR_START_NET` (1) and into `iph` at `0xffff`
/// from `BPF_HDR_START_NET`, stores 1 into the frame `test_passed` where the
/// three answer `-EFAULT` (-14), 0 and `-EFAULT`, jumping to `fail` at the
/// first other answer, and at `fail` writes `test_passed` at the frame key 0
/// of the array `test_result` with `BPF_ANY` (0), returning 1.
/// `prog_tests/load_bytes_relative.c` states `CHECK_FAIL(err)` on
/// `bpf_prog_test_load` of `load_bytes_relative.bpf.o`: the kernel loads the
/// program.
const _: () = {
    static TEST_RESULT: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn load_bytes_relative(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
    ) -> u64 {
        let test_result = &raw const TEST_RESULT;
        let context = ptr::from_ref(context).cast::<u8>();
        let mut eth = MaybeUninit::<[u8; 14]>::uninit();
        let mut iph = MaybeUninit::<[u8; 20]>::uninit();
        let map_key: u32 = 0;
        let mut test_passed: u32 = 0;
        'fail: {
            if bpf_skb_load_bytes_relative(
                context,
                0,
                eth.as_mut_ptr().cast(),
                14,
                0,
            )
            .cast_signed()
                != -14
            {
                break 'fail;
            }
            if bpf_skb_load_bytes_relative(
                context,
                0,
                iph.as_mut_ptr().cast(),
                20,
                1,
            )
            .cast_signed()
                != 0
            {
                break 'fail;
            }
            if bpf_skb_load_bytes_relative(
                context,
                0xffff,
                iph.as_mut_ptr().cast(),
                20,
                1,
            )
            .cast_signed()
                != -14
            {
                break 'fail;
            }
            test_passed = 1;
        }
        bpf_map_update_elem(
            test_result,
            ptr::from_ref(&map_key).cast(),
            ptr::from_ref(&test_passed).cast(),
            0,
        );
        bounded(1, 0, 1)
    }

    holds!(load_bytes_relative => [LinuxSafe, XDP]);
};

/// `progs/skb_load_bytes.c:12`, `skb_process`: the `tc` program stores the
/// answer of `bpf_skb_load_bytes(skb, load_offset, buf, 10)` into the global
/// `test_result`, `load_offset` a global and `buf` 16 bytes of the frame,
/// and returns 0. `prog_tests/skb_load_bytes.c` states
/// `ASSERT_OK_PTR(skel, "skel_open_and_load")` on
/// `skb_load_bytes__open_and_load()`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn skb_process(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        load_offset: &u32,
        test_result: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut buf = MaybeUninit::<[u8; 16]>::uninit();
        *test_result = low32(
            bpf_skb_load_bytes(
                context,
                u64::from(*load_offset),
                buf.as_mut_ptr().cast(),
                10,
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    holds!(skb_process => [LinuxSafe, XDP]);
};

/// `progs/empty_skb.c:12` to `:40`, `redirect_ingress`, `redirect_egress`,
/// `tc_redirect_ingress`, `tc_redirect_egress` and `tc_adjust_room`: two
/// `lwt_xmit` and two `tc` programs store into the global `ret` the answer
/// of `bpf_clone_redirect(skb, ifindex, BPF_F_INGRESS)` (`BPF_F_INGRESS` 1)
/// or `bpf_clone_redirect(skb, ifindex, 0)`, `ifindex` a global, and the
/// last `tc` program the answer of `bpf_skb_adjust_room(skb, 4,
/// BPF_ADJ_ROOM_NET, 0)` (`BPF_ADJ_ROOM_NET` 0), each returning 0.
/// `prog_tests/empty_skb.c` states `ASSERT_OK_PTR(bpf_obj,
/// "empty_skb__open_and_load")`: the kernel loads the five programs.
const _: () = {
    #[inline(never)]
    fn redirect_ingress(
        context: &SkBuff<BPF_PROG_TYPE_LWT_XMIT>,
        ifindex: &i32,
        ret: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        *ret = low32(
            bpf_clone_redirect(context, u64::from(ifindex.cast_unsigned()), 1)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    #[inline(never)]
    fn redirect_egress(
        context: &SkBuff<BPF_PROG_TYPE_LWT_XMIT>,
        ifindex: &i32,
        ret: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        *ret = low32(
            bpf_clone_redirect(context, u64::from(ifindex.cast_unsigned()), 0)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    #[inline(never)]
    fn tc_redirect_ingress(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        ifindex: &i32,
        ret: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        *ret = low32(
            bpf_clone_redirect(context, u64::from(ifindex.cast_unsigned()), 1)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    #[inline(never)]
    fn tc_redirect_egress(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        ifindex: &i32,
        ret: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        *ret = low32(
            bpf_clone_redirect(context, u64::from(ifindex.cast_unsigned()), 0)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    #[inline(never)]
    fn tc_adjust_room(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        ret: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        *ret = low32(bpf_skb_adjust_room(context, 4, 0, 0)).cast_signed();
        0
    }

    pending!(
        redirect_ingress,
        redirect_egress,
        tc_redirect_ingress,
        tc_redirect_egress,
        tc_adjust_room,
        => [LinuxSafe, XDP]
    );
};

/// `progs/csum_diff_test.c:20`, `compute_checksum`, once per load of
/// `prog_tests/test_csum_diff.c`: the `tc` program halves the frozen
/// `.rodata` lengths `to_buff_len` and `from_buff_len` into `to_len_half`
/// and `from_len_half`, takes `bpf_csum_diff(from_buff, from_buff_len,
/// to_buff, to_buff_len, seed)` as the `short` `result2` over the 512-byte
/// globals `from_buff` and `to_buff` and the `unsigned short` global
/// `seed`, stores into the `short` global `result` the checksum of the first
/// parts (`from_buff_len - from_len_half`, `to_buff_len - to_len_half`)
/// and then of the second parts at those offsets seeded with it, and
/// keeps `result` where it equals `result2`, storing 0 otherwise; it returns
/// 0. The subtests `csum_diff_push`, `csum_diff_pull`, `csum_diff_diff`
/// and `csum_diff_edge` freeze the pairs (`to_buff_len`, `from_buff_len`)
/// of their four test cases, `_0` to `_3` in each row name, and state
/// `ASSERT_EQ(err, 0, "csum_diff_test load")` on `csum_diff_test__load`:
/// the kernel loads the program in the sixteen loads.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro compute_checksum($($name:ident($to_len:literal, $from_len:literal);)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
                to_buff: &[u8; 512],
                from_buff: &[u8; 512],
                seed: &u16,
                result: &mut i16,
            ) -> u64 {
                let to_buff_len: u32 = $to_len;
                let from_buff_len: u32 = $from_len;
                let to_len_half = to_buff_len / 2;
                let from_len_half = from_buff_len / 2;
                let result2 = low16(
                    bpf_csum_diff(
                        from_buff.as_ptr(),
                        u64::from(from_buff_len),
                        to_buff.as_ptr(),
                        u64::from(to_buff_len),
                        u64::from(u32::from(*seed)),
                    ).cast_signed()
                    .cast_unsigned(),
                )
                .cast_signed();
                *result = low16(
                    bpf_csum_diff(
                        from_buff.as_ptr(),
                        u64::from(from_buff_len - from_len_half),
                        to_buff.as_ptr(),
                        u64::from(to_buff_len - to_len_half),
                        u64::from(u32::from(*seed)),
                    ).cast_signed()
                    .cast_unsigned(),
                )
                .cast_signed();
                *result = low16(
                    bpf_csum_diff(
                        from_buff
                            .as_ptr()
                            .wrapping_add(offset(u64::from(from_buff_len - from_len_half))),
                        u64::from(from_len_half),
                        to_buff
                            .as_ptr()
                            .wrapping_add(offset(u64::from(to_buff_len - to_len_half))),
                        u64::from(to_len_half),
                        u64::from(i32::from(*result).cast_unsigned()),
                    ).cast_signed()
                    .cast_unsigned(),
                )
                .cast_signed();
                *result = if *result == result2 { *result } else { 0 };
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    compute_checksum!(
        csum_diff_push_0(8, 0);
        csum_diff_push_1(16, 0);
        csum_diff_push_2(15, 0);
        csum_diff_push_3(512, 0);
        csum_diff_pull_0(0, 8);
        csum_diff_pull_1(0, 16);
        csum_diff_pull_2(0, 15);
        csum_diff_pull_3(0, 512);
        csum_diff_diff_0(8, 8);
        csum_diff_diff_1(7, 7);
        csum_diff_diff_2(8, 8);
        csum_diff_diff_3(8, 8);
        csum_diff_edge_0(0, 0);
        csum_diff_edge_1(0, 0);
        csum_diff_edge_2(0, 0);
        csum_diff_edge_3(0, 512);
    );
};

/// `progs/test_snprintf.c:38`, `handler`: the `raw_tp/sys_enter` program
/// returns 0 where the low 32 bits of `bpf_get_current_pid_tgid()` differ
/// from the global `pid`, then writes nine formats through `BPF_SNPRINTF`,
/// each a `static const` format of `.rodata` handed to `bpf_snprintf` with
/// the frame `u64` array of its arguments and its size, storing each answer
/// into its global: `"%d %u %x %li %llu %lX"` over -8, 9, 150, -424242, 1337
/// and `0xDABBAD00` into the 64-byte `num_out`; `"%pi4 %pI6"` over the frame
/// arrays `ex_ipv4` (127.0.0.1) and `ex_ipv6` (`::1`) into `ip_out`; `"%ps
/// %pS %pB"` over the address of the `__ksym` `schedule` three times into
/// `sym_out`; `"%pK %px %p"` over 0, `0xFFFF00000ADD4E55` and
/// `0xFFFF00000ADD4E55` into `addr_out`; `"%s % 9c %+2c %-3c %04c %0c %+05s"`
/// over the `static const` strings `str1` and `longstr` and the characters
/// `'a'` to `'e'` into `str_out`; `"%%overflow"` into the 6-byte `over_out`;
/// `"%5d %0900000X"` over 4 and 4 into the 10-byte `pad_out`; `"simple
/// case"` with no argument into `noarg_out`; and `"only interested in length
/// %d"` over 60 into a null buffer of size 0; it returns 0.
/// `prog_tests/snprintf.c` states `ASSERT_OK_PTR(skel, "skel_open")` on
/// `test_snprintf__open_and_load`: the kernel loads the program.
const _: () = {
    static STR1: [u8; 5] = *b"str1\0";
    static LONGSTR: [u8; 8] = *b"longstr\0";
    static NUM_FMT: [u8; 22] = *b"%d %u %x %li %llu %lX\0";
    static IP_FMT: [u8; 10] = *b"%pi4 %pI6\0";
    static SYM_FMT: [u8; 12] = *b"%ps %pS %pB\0";
    static ADDR_FMT: [u8; 11] = *b"%pK %px %p\0";
    static STR_FMT: [u8; 33] = *b"%s % 9c %+2c %-3c %04c %0c %+05s\0";
    static OVER_FMT: [u8; 11] = *b"%%overflow\0";
    static PAD_FMT: [u8; 14] = *b"%5d %0900000X\0";
    static NOARG_FMT: [u8; 12] = *b"simple case\0";
    static NOBUF_FMT: [u8; 29] = *b"only interested in length %d\0";

    #[inline(never)]
    fn handler(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid: &u32,
        pid_tgid: u64,
        schedule: &u8,
        out: (&mut [u8; 64], &mut [u8; 64], &mut [u8; 64], &mut [u8; 64]),
        str_out: &mut [u8; 64],
        over_out: &mut [u8; 6],
        pad_out: &mut [u8; 10],
        noarg_out: &mut [u8; 64],
        rets: (&mut i64, &mut i64, &mut i64, &mut i64, &mut i64),
        over_ret: &mut i64,
        pad_ret: &mut i64,
        noarg_ret: &mut i64,
        nobuf_ret: &mut i64,
    ) -> u64 {
        let (num_out, ip_out, sym_out, addr_out) = out;
        let (num_ret, ip_ret, sym_ret, addr_ret, str_ret) = rets;
        let ex_ipv4: [u8; 4] = [127, 0, 0, 1];
        let ex_ipv6: [u8; 16] =
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        if low32(pid_tgid) != *pid {
            return 0;
        }
        let param: [u64; 6] = [
            i64::from(-8_i32).cast_unsigned(),
            9,
            150,
            i64::from(-424242_i32).cast_unsigned(),
            1337,
            0xDABBAD00,
        ];
        *num_ret = bpf_snprintf(
            num_out.as_mut_ptr(),
            64,
            NUM_FMT.as_ptr(),
            param.as_ptr(),
            48,
        )
        .cast_signed();
        let param: [u64; 2] =
            [address(ex_ipv4.as_ptr()), address(ex_ipv6.as_ptr())];
        *ip_ret = bpf_snprintf(
            ip_out.as_mut_ptr(),
            64,
            IP_FMT.as_ptr(),
            param.as_ptr(),
            16,
        )
        .cast_signed();
        let param: [u64; 3] =
            [address(schedule), address(schedule), address(schedule)];
        *sym_ret = bpf_snprintf(
            sym_out.as_mut_ptr(),
            64,
            SYM_FMT.as_ptr(),
            param.as_ptr(),
            24,
        )
        .cast_signed();
        let param: [u64; 3] = [0, 0xFFFF00000ADD4E55, 0xFFFF00000ADD4E55];
        *addr_ret = bpf_snprintf(
            addr_out.as_mut_ptr(),
            64,
            ADDR_FMT.as_ptr(),
            param.as_ptr(),
            24,
        )
        .cast_signed();
        let param: [u64; 7] = [
            address(STR1.as_ptr()),
            u64::from(b'a'),
            u64::from(b'b'),
            u64::from(b'c'),
            u64::from(b'd'),
            u64::from(b'e'),
            address(LONGSTR.as_ptr()),
        ];
        *str_ret = bpf_snprintf(
            str_out.as_mut_ptr(),
            64,
            STR_FMT.as_ptr(),
            param.as_ptr(),
            56,
        )
        .cast_signed();
        let param: [u64; 0] = [];
        *over_ret = bpf_snprintf(
            over_out.as_mut_ptr(),
            6,
            OVER_FMT.as_ptr(),
            param.as_ptr(),
            0,
        )
        .cast_signed();
        let param: [u64; 2] = [4, 4];
        *pad_ret = bpf_snprintf(
            pad_out.as_mut_ptr(),
            10,
            PAD_FMT.as_ptr(),
            param.as_ptr(),
            16,
        )
        .cast_signed();
        let param: [u64; 0] = [];
        *noarg_ret = bpf_snprintf(
            noarg_out.as_mut_ptr(),
            64,
            NOARG_FMT.as_ptr(),
            param.as_ptr(),
            0,
        )
        .cast_signed();
        let param: [u64; 1] = [60];
        *nobuf_ret = bpf_snprintf(
            ptr::null_mut(),
            0,
            NOBUF_FMT.as_ptr(),
            param.as_ptr(),
            8,
        )
        .cast_signed();
        0
    }

    pending!(handler => [LinuxSafe, XDP]);
};

/// `progs/test_snprintf_single.c:11`, `handler`: the `raw_tp/sys_enter`
/// program hands the frozen 10-byte `.rodata` `fmt` to `bpf_snprintf` with a
/// null buffer of size 0 and the frame `unsigned long long arg = 42` of
/// `sizeof(arg)` (8) bytes, one argument, and returns 0. The subtest
/// `snprintf_negative` of `prog_tests/snprintf.c` writes the first
/// `MIN(strlen(fmt) + 1, 10)` bytes of each format into `fmt` before
/// `test_snprintf_single__load`; the kernel checks the format at the load
/// (`check_bpf_snprintf_call`, `bpf_bprintf_prepare`: "Invalid format
/// string", and "string is not zero-terminated" for ten bytes without a
/// zero), and the file states `ASSERT_OK` on `"valid %d"` and `"\x80"`
/// ("valid usage", "non ascii plain text") and `ASSERT_ERR` on
/// `"0123456789"` ("no terminating zero"), `"%d %d"` ("too many
/// specifiers"), `"%pi5"`, `"%a"`, `"%"`, `"%12345678"`, `"%--------"`,
/// `"%lc"`, `"%llc"` ("invalid specifier 1" to "7"), `"%\x80"` ("non ascii
/// in specifier"), `"\x1"` ("non printable character"), `"%p%"` and `"%s%"`
/// ("invalid specifier 8" and "9"): the kernel loads the two programs of
/// the `ASSERT_OK` rows and ends the fourteen others.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro handler($($line:literal, $name:ident, $fmt:expr;)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
            ) -> u64 {
                static FMT: [u8; 10] = $fmt;
                let arg: u64 = 42;
                bpf_snprintf(
                    ptr::null_mut(),
                    0,
                    FMT.as_ptr(),
                    ptr::from_ref(&arg),
                    8,
                );
                0
            }
        )+
    }

    handler! {
        106, snprintf_negative_valid_usage, *b"valid %d\0\0";
        117, snprintf_negative_non_ascii_plain_text, *b"\x80\0\0\0\0\0\0\0\0\0";
        108, snprintf_negative_no_terminating_zero, *b"0123456789";
        109, snprintf_negative_too_many_specifiers, *b"%d %d\0\0\0\0\0";
        110, snprintf_negative_invalid_specifier_1, *b"%pi5\0\0\0\0\0\0";
        111, snprintf_negative_invalid_specifier_2, *b"%a\0\0\0\0\0\0\0\0";
        112, snprintf_negative_invalid_specifier_3, *b"%\0\0\0\0\0\0\0\0\0";
        113, snprintf_negative_invalid_specifier_4, *b"%12345678\0";
        114, snprintf_negative_invalid_specifier_5, *b"%--------\0";
        115, snprintf_negative_invalid_specifier_6, *b"%lc\0\0\0\0\0\0\0";
        116, snprintf_negative_invalid_specifier_7, *b"%llc\0\0\0\0\0\0";
        118, snprintf_negative_non_ascii_in_specifier, *b"%\x80\0\0\0\0\0\0\0\0";
        119, snprintf_negative_non_printable_character, *b"\x01\0\0\0\0\0\0\0\0\0";
        120, snprintf_negative_invalid_specifier_8, *b"%p%\0\0\0\0\0\0\0";
        121, snprintf_negative_invalid_specifier_9, *b"%s%\0\0\0\0\0\0\0";
    }

    pending!(
        snprintf_negative_valid_usage,
        snprintf_negative_non_ascii_plain_text,
        => [LinuxSafe, XDP]
    );
    breaks!(
        snprintf_negative_no_terminating_zero,
        snprintf_negative_too_many_specifiers,
        snprintf_negative_invalid_specifier_1,
        snprintf_negative_invalid_specifier_2,
        snprintf_negative_invalid_specifier_3,
        snprintf_negative_invalid_specifier_4,
        snprintf_negative_invalid_specifier_5,
        snprintf_negative_invalid_specifier_6,
        snprintf_negative_invalid_specifier_7,
        snprintf_negative_non_ascii_in_specifier,
        snprintf_negative_non_printable_character,
        snprintf_negative_invalid_specifier_8,
        snprintf_negative_invalid_specifier_9,
        => [LinuxSafe, XDP]
    );
};

/// `progs/trace_printk.c:23`, `sys_enter`: the `fentry` program of
/// `sys_nanosleep` stores into `trace_printk_ret` the answer of
/// `bpf_trace_printk` on the global `.rodata` `fmt` ("Testing,testing %d\n",
/// whose first byte `prog_tests/trace_printk.c` turns to `'t'` before the
/// load) of `sizeof(fmt)` (20) bytes over `++trace_printk_ran`, into
/// `trace_printk_utf8_ret` the answer on the `static const` UTF-8 format
/// "中文,测试 %d\n" (18 bytes with its zero) over
/// `++trace_printk_utf8_ran`, and into `trace_printk_invalid_spec_ret` the
/// answer on `"%\x80\n"` (4 bytes), whose format the helper checks at the
/// call; it returns 0. The file states `ASSERT_OK(err,
/// "trace_printk__load")` on `trace_printk_lskel__load`: the kernel loads
/// the program.
const _: () = {
    static UTF8_FMT: [u8; 18] =
        *b"\xe4\xb8\xad\xe6\x96\x87,\xe6\xb5\x8b\xe8\xaf\x95 %d\n\0";
    static INVALID_SPEC_FMT: [u8; 4] = *b"%\x80\n\0";

    #[inline(never)]
    fn sys_enter(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        fmt: &[u8; 20],
        trace_printk_ret: &mut i32,
        trace_printk_ran: &mut i32,
        trace_printk_invalid_spec_ret: &mut i32,
        trace_printk_utf8_ret: &mut i32,
        trace_printk_utf8_ran: &mut i32,
    ) -> u64 {
        *trace_printk_ran = trace_printk_ran.wrapping_add(1);
        *trace_printk_ret =
            low32(bpf_trace_printk(fmt.as_ptr(), 20)).cast_signed();
        *trace_printk_utf8_ran = trace_printk_utf8_ran.wrapping_add(1);
        *trace_printk_utf8_ret =
            low32(bpf_trace_printk(UTF8_FMT.as_ptr(), 18)).cast_signed();
        *trace_printk_invalid_spec_ret =
            low32(bpf_trace_printk(INVALID_SPEC_FMT.as_ptr(), 4)).cast_signed();
        0
    }

    holds!(sys_enter => [LinuxSafe, XDP]);
};

/// `progs/trace_vprintk.c:16`, `sys_enter`: the `fentry` program of
/// `sys_nanosleep` prints `"\t"` through `bpf_trace_printk` (`bpf_printk`
/// with no argument), stores into `trace_vprintk_ret` the answer of
/// `bpf_trace_vprintk` on the `static const` format `"%s,%d,%s,%d,%s,%d,%s,
/// %d,%s,%d %d\n"` over the frame array of the eleven arguments (the
/// `static const` strings `one`, `three`, `five`, `seven`, `nine`, the
/// numbers 2 to 10 and `++trace_vprintk_ran`, 88 bytes), and into
/// `null_data_vprintk_ret` the answer on `"%pS\n"` with null data of size 0;
/// it returns 0. `prog_tests/trace_vprintk.c` states `ASSERT_OK_PTR(skel,
/// "trace_vprintk__open_and_load")`: the kernel loads the program.
const _: () = {
    static TAB_FMT: [u8; 2] = *b"\t\0";
    static FMT: [u8; 34] = *b"%s,%d,%s,%d,%s,%d,%s,%d,%s,%d %d\n\0";
    static ONE: [u8; 2] = *b"1\0";
    static THREE: [u8; 2] = *b"3\0";
    static FIVE: [u8; 2] = *b"5\0";
    static SEVEN: [u8; 2] = *b"7\0";
    static NINE: [u8; 2] = *b"9\0";
    static F: [u8; 5] = *b"%pS\n\0";

    #[inline(never)]
    fn sys_enter(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        null_data_vprintk_ret: &mut i32,
        trace_vprintk_ret: &mut i32,
        trace_vprintk_ran: &mut i32,
    ) -> u64 {
        bpf_trace_printk(TAB_FMT.as_ptr(), 2);
        *trace_vprintk_ran = trace_vprintk_ran.wrapping_add(1);
        let param: [u64; 11] = [
            address(ONE.as_ptr()),
            2,
            address(THREE.as_ptr()),
            4,
            address(FIVE.as_ptr()),
            6,
            address(SEVEN.as_ptr()),
            8,
            address(NINE.as_ptr()),
            10,
            i64::from(*trace_vprintk_ran).cast_unsigned(),
        ];
        *trace_vprintk_ret = low32(
            bpf_trace_vprintk(FMT.as_ptr(), 34, param.as_ptr(), 88)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        *null_data_vprintk_ret =
            low32(bpf_trace_vprintk(F.as_ptr(), 5, ptr::null(), 0))
                .cast_signed();
        0
    }

    pending!(sys_enter => [LinuxSafe, XDP]);
};

/// `progs/test_probe_read_user_str.c:15`, `on_write`: the
/// `tracepoint/syscalls/sys_enter_nanosleep` program returns 0 where the
/// global `pid` differs from the upper half of `bpf_get_current_pid_tgid()`,
/// and stores into `ret` the answer of `bpf_probe_read_user_str` into the
/// 256-byte global `buf` from the address the global `user_ptr` holds,
/// returning 0. `prog_tests/probe_read_user_str.c` states `CHECK(!skel,
/// "test_probe_read_user_str__open_and_load", ...)`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn on_write(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        ret: &mut i64,
        user_ptr: &u64,
        buf: &mut [u8; 256],
        pid_tgid: u64,
    ) -> u64 {
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *ret = bpf_probe_read_user_str(
            buf.as_mut_ptr(),
            256,
            ptr::with_exposed_provenance(offset(*user_ptr)),
        )
        .cast_signed();
        0
    }

    holds!(on_write => [LinuxSafe, XDP]);
};

/// `progs/test_probe_user.c:31`, `handle_sys_connect`: the `ksyscall/connect`
/// program reads the inner `struct pt_regs` of the syscall from `di` (112)
/// of its `pt_regs` context (168 bytes, `LINUX_HAS_SYSCALL_WRAPPER` on
/// x86-64) and the arguments `fd`, `uservaddr` and `addrlen` from its `di`,
/// `si` (104) and `dx` (96) through `BPF_CORE_READ`, probe loads of 8 bytes;
/// the `static` `handle_sys_connect_common` returns 0 where the `test_pid`
/// (16) of the 20-byte global `bss` (`old` 0, `struct sockaddr_in`) stands
/// nonzero and differs from the upper half of `bpf_get_current_pid_tgid()`,
/// copies 16 user bytes at `uservaddr` into `bss.old` with
/// `bpf_probe_read_user`, fills the 16-byte frame `new` with `0xab` and
/// writes it to `uservaddr` with `bpf_probe_write_user`, returning 0.
/// `prog_tests/probe_user.c` states `CHECK(err, "obj_load", "err %d\n",
/// err)` on `bpf_object__load`: the kernel loads the program.
const _: () = {
    #[inline(always)]
    fn probe64<T>(pointer: *const T, off: usize) -> u64 {
        let mut word = 0_u64;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut word).cast(),
            8,
            field_of(pointer, off),
        );
        word
    }

    #[inline(never)]
    fn handle_sys_connect_common(
        uservaddr: *mut u8,
        bss: &mut [u8; 20],
        pid_tgid: u64,
    ) -> i32 {
        let cur = low32(pid_tgid >> 32);
        let test_pid = low32(load32(bss.as_ptr(), 16));
        if test_pid != 0 && cur != test_pid {
            return 0;
        }
        bpf_probe_read_user(bss.as_mut_ptr(), 16, uservaddr);
        let new = [0xab_u8; 16];
        bpf_probe_write_user(uservaddr, new.as_ptr(), 16);
        0
    }

    #[inline(never)]
    fn handle_sys_connect(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut [u8; 20],
        pid_tgid: u64,
    ) -> u64 {
        let regs = kernel_pointer::<kernel::PtRegs>(load64(
            ptr::from_ref(context).cast::<u8>(),
            112,
        ));
        let _fd = low32(probe64(regs, field!(PtRegs, di))).cast_signed();
        let uservaddr: *mut u8 = ptr::with_exposed_provenance_mut(offset(
            probe64(regs, field!(PtRegs, si)),
        ));
        let _addrlen = low32(probe64(regs, field!(PtRegs, dx))).cast_signed();
        i64::from(handle_sys_connect_common(uservaddr, bss, pid_tgid))
            .cast_unsigned()
    }

    pending!(handle_sys_connect => [LinuxSafe, XDP]);
};

/// `progs/test_varlen.c:43` to `:153`, `handler64_unsigned`,
/// `handler64_signed`, `handler32_unsigned`, `handler32_signed` and
/// `handler_exit`: each of the first four programs returns 0 where the
/// global `test_pid` differs from the upper half of
/// `bpf_get_current_pid_tgid()` or the global `capture` stands false, then
/// copies the strings of the 256-byte globals `buf_in1` and `buf_in2` one
/// after the other into its 512-byte global `payload` (`MAX_LEN +
/// MAX_LEN`) with `bpf_probe_read_kernel_str` of `MAX_LEN` (256) bytes,
/// moving the pointer by each length the helper answers (`len >= 0` on a
/// `long`, or `len <= MAX_LEN` on a `u32` for `handler32_unsigned`) and
/// storing it, and stores the distance of the pointer from the start
/// into its total; `handler64_unsigned` also stores the answer of
/// `bpf_probe_read_kernel_str` of 1 byte at `payload_bad + 2` (the 5-byte
/// global `payload_bad`) from `(void *)-1` into `ret_bad_read`; each
/// returns 0. `handler_exit` returns 1 where `bpf_probe_read_kernel` of 8
/// bytes from the address 0 into the frame `bla` answers nonzero, 0
/// otherwise. `prog_tests/varlen.c` states `CHECK(!skel, "skel_open",
/// "failed to open skeleton\n")` on `test_varlen__open_and_load`: the
/// kernel loads the five programs.
const _: () = {
    const MAX_LEN: u32 = 256;

    #[inline(never)]
    fn handler64_unsigned(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        test_pid: &i32,
        capture: &bool,
        buf_in: (&[u8; 256], &[u8; 256]),
        payload1: &mut [u8; 512],
        payload1_len1: &mut u64,
        payload1_len2: &mut u64,
        total1: &mut u64,
        payload_bad: &mut [u8; 5],
        ret_bad_read: &mut u64,
        pid_tgid: u64,
    ) -> u64 {
        let (buf_in1, buf_in2) = buf_in;
        let pid = low32(pid_tgid >> 32).cast_signed();
        let start = payload1.as_mut_ptr();
        let mut payload = start;
        if *test_pid != pid || !*capture {
            return 0;
        }
        let len = bpf_probe_read_kernel_str(
            payload,
            u64::from(MAX_LEN),
            buf_in1.as_ptr(),
        )
        .cast_signed();
        if len >= 0 {
            payload = payload.wrapping_add(offset(len.cast_unsigned()));
            *payload1_len1 = len.cast_unsigned();
        }
        let len = bpf_probe_read_kernel_str(
            payload,
            u64::from(MAX_LEN),
            buf_in2.as_ptr(),
        )
        .cast_signed();
        if len >= 0 {
            payload = payload.wrapping_add(offset(len.cast_unsigned()));
            *payload1_len2 = len.cast_unsigned();
        }
        *total1 = address(payload).wrapping_sub(address(start));
        *ret_bad_read = bpf_probe_read_kernel_str(
            payload_bad.as_mut_ptr().wrapping_add(2),
            1,
            ptr::with_exposed_provenance(offset(u64::MAX)),
        )
        .cast_signed()
        .cast_unsigned();
        0
    }

    #[inline(always)]
    fn read_signed(
        payload_start: *mut u8,
        buf_in1: &[u8; 256],
        buf_in2: &[u8; 256],
        len1: &mut i32,
        len2: &mut i32,
        total: &mut i32,
    ) {
        let mut payload = payload_start;
        let len = bpf_probe_read_kernel_str(
            payload,
            u64::from(MAX_LEN),
            buf_in1.as_ptr(),
        )
        .cast_signed();
        if len >= 0 {
            payload = payload.wrapping_add(offset(len.cast_unsigned()));
            *len1 = low32(len.cast_unsigned()).cast_signed();
        }
        let len = bpf_probe_read_kernel_str(
            payload,
            u64::from(MAX_LEN),
            buf_in2.as_ptr(),
        )
        .cast_signed();
        if len >= 0 {
            payload = payload.wrapping_add(offset(len.cast_unsigned()));
            *len2 = low32(len.cast_unsigned()).cast_signed();
        }
        *total = low32(address(payload).wrapping_sub(address(payload_start)))
            .cast_signed();
    }

    #[inline(never)]
    fn handler64_signed(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        test_pid: &i32,
        capture: &bool,
        buf_in: (&[u8; 256], &[u8; 256]),
        payload3: &mut [u8; 512],
        payload3_len1: &mut i32,
        payload3_len2: &mut i32,
        total3: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        let (buf_in1, buf_in2) = buf_in;
        let pid = low32(pid_tgid >> 32).cast_signed();
        if *test_pid != pid || !*capture {
            return 0;
        }
        read_signed(
            payload3.as_mut_ptr(),
            buf_in1,
            buf_in2,
            payload3_len1,
            payload3_len2,
            total3,
        );
        0
    }

    #[inline(never)]
    fn handler32_unsigned(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        test_pid: &i32,
        capture: &bool,
        buf_in: (&[u8; 256], &[u8; 256]),
        payload2: &mut [u8; 512],
        payload2_len1: &mut i32,
        payload2_len2: &mut i32,
        total2: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        let (buf_in1, buf_in2) = buf_in;
        let pid = low32(pid_tgid >> 32).cast_signed();
        let start = payload2.as_mut_ptr();
        let mut payload = start;
        if *test_pid != pid || !*capture {
            return 0;
        }
        let len = low32(
            bpf_probe_read_kernel_str(
                payload,
                u64::from(MAX_LEN),
                buf_in1.as_ptr(),
            )
            .cast_signed()
            .cast_unsigned(),
        );
        if len <= MAX_LEN {
            payload = payload.wrapping_add(offset(u64::from(len)));
            *payload2_len1 = len.cast_signed();
        }
        let len = low32(
            bpf_probe_read_kernel_str(
                payload,
                u64::from(MAX_LEN),
                buf_in2.as_ptr(),
            )
            .cast_signed()
            .cast_unsigned(),
        );
        if len <= MAX_LEN {
            payload = payload.wrapping_add(offset(u64::from(len)));
            *payload2_len2 = len.cast_signed();
        }
        *total2 =
            low32(address(payload).wrapping_sub(address(start))).cast_signed();
        0
    }

    #[inline(never)]
    fn handler32_signed(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        test_pid: &i32,
        capture: &bool,
        buf_in: (&[u8; 256], &[u8; 256]),
        payload4: &mut [u8; 512],
        payload4_len1: &mut i32,
        payload4_len2: &mut i32,
        total4: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        let (buf_in1, buf_in2) = buf_in;
        let pid = low32(pid_tgid >> 32).cast_signed();
        if *test_pid != pid || !*capture {
            return 0;
        }
        read_signed(
            payload4.as_mut_ptr(),
            buf_in1,
            buf_in2,
            payload4_len1,
            payload4_len2,
            total4,
        );
        0
    }

    #[inline(never)]
    fn handler_exit(_context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>) -> u64 {
        let mut bla = MaybeUninit::<i64>::uninit();
        if bpf_probe_read_kernel(bla.as_mut_ptr().cast(), 8, ptr::null())
            .cast_signed()
            != 0
        {
            1
        } else {
            0
        }
    }

    holds!(handler_exit => [LinuxSafe, XDP]);
    pending!(
        handler64_unsigned,
        handler64_signed,
        handler32_unsigned,
        handler32_signed,
        => [LinuxSafe, XDP]
    );
};

/// `progs/strncmp_test.c:23` to `:53`, `do_strncmp`,
/// `strncmp_bad_not_const_str_size`, `strncmp_bad_writable_target` and
/// `strncmp_bad_not_null_term_target`: each `tp/syscalls/sys_enter_nanosleep`
/// program stores into the global `cmp_ret` the answer of `bpf_strncmp` on
/// the 8-byte `.bss` `str`: `do_strncmp`, past the check of `target_pid`
/// against the upper half of `bpf_get_current_pid_tgid()`, of
/// `STRNCMP_STR_SZ` (8) bytes against the `.rodata` `target` ("EEEEEEE");
/// the second of the size the `.data` `no_const_str_size` holds, a value
/// the program may write (`R2 unbounded memory access, use 'var &= const'
/// or 'if (var < const)'`); the third against
/// the `.bss` `writable_target`, a writable map (`R3 does not point to a
/// readonly map'`); the fourth against the `.rodata` `no_str_target`
/// ("12345678", 8 bytes with no zero, `string is not zero-terminated`); each
/// returns 0. `prog_tests/test_strncmp.c` switches each program on alone and
/// states `ASSERT_EQ(err, 0, "strncmp_test load")` on the first and
/// `ASSERT_ERR(err, ...)` on the three others: the kernel loads the first
/// program and ends the others.
const _: () = {
    static TARGET: [u8; 8] = *b"EEEEEEE\0";
    static NO_STR_TARGET: [u8; 8] = *b"12345678";

    #[inline(never)]
    fn do_strncmp(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        str: &[u8; 8],
        cmp_ret: &mut i32,
        target_pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        if pid_tgid >> 32 != i64::from(*target_pid).cast_unsigned() {
            return 0;
        }
        *cmp_ret =
            low32(bpf_strncmp(str.as_ptr(), 8, TARGET.as_ptr())).cast_signed();
        0
    }

    #[inline(never)]
    fn strncmp_bad_not_const_str_size(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        str: &[u8; 8],
        cmp_ret: &mut i32,
        no_const_str_size: &u32,
    ) -> u64 {
        *cmp_ret = low32(
            bpf_strncmp(
                str.as_ptr(),
                u64::from(*no_const_str_size),
                TARGET.as_ptr(),
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    #[inline(never)]
    fn strncmp_bad_writable_target(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        str: &[u8; 8],
        cmp_ret: &mut i32,
        writable_target: &mut [u8; 8],
    ) -> u64 {
        *cmp_ret = low32(
            bpf_strncmp(str.as_ptr(), 8, writable_target.as_mut_ptr())
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    #[inline(never)]
    fn strncmp_bad_not_null_term_target(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        str: &[u8; 8],
        cmp_ret: &mut i32,
    ) -> u64 {
        *cmp_ret = low32(
            bpf_strncmp(str.as_ptr(), 8, NO_STR_TARGET.as_ptr())
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    holds!(do_strncmp => [LinuxSafe, XDP]);
    breaks!(
        strncmp_bad_not_const_str_size,
        strncmp_bad_writable_target,
        strncmp_bad_not_null_term_target,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_get_stack_rawtp.c:58`, `bpf_prog1`: the
/// `raw_tracepoint/sys_enter` program looks up the key 0 of the per-CPU
/// array `stackdata_map`, whose value reads as the 4816 bytes of `struct
/// stack_trace_t` (`pid` 0, `kern_stack_size` 4, `user_stack_size` 8,
/// `user_stack_buildid_size` 12, `kern_stack` 16, `user_stack` 816,
/// `user_stack_buildid` 1616, 100 entries each, a `struct
/// bpf_stack_build_id` taking 32 bytes), returns 0 at a null answer, stores
/// the low half of `bpf_get_current_pid_tgid()` into `pid` and the answers of
/// `bpf_get_stack` into the three sizes (`max_len` 800 bytes with flags 0 and
/// `BPF_F_USER_STACK` (256), `max_buildid_len` 3200 bytes with
/// `BPF_F_USER_STACK | BPF_F_USER_BUILD_ID` (2304)), hands the value to
/// `bpf_perf_event_output` on `perfmap`; then looks up the key 0 of the
/// per-CPU array `rawdata_map` (1600 bytes), returns 0 at a null answer,
/// writes the user stack of `max_len` bytes and returns 0 at a negative
/// `usize`, writes the kernel stack at `raw_data + usize` of `max_len -
/// usize` bytes and returns 0 at a negative `ksize`, and hands `raw_data` of
/// `usize + ksize` bytes to `bpf_perf_event_output` where that `int` lies in
/// `1..=max_len`; it returns 0. `prog_tests/get_stack_raw_tp.c` states
/// `CHECK(err, "prog_load raw tp", ...)` on `bpf_prog_test_load` of
/// `test_get_stack_rawtp.bpf.o`: the kernel loads the program.
const _: () = {
    static PERFMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 2, 0);
    static STACKDATA_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 4816, 1, 0);
    static RAWDATA_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 1600, 1, 0);

    #[inline(never)]
    fn bpf_prog1(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid_tgid: u64,
    ) -> u64 {
        let perfmap = &raw const PERFMAP;
        let stackdata_map = &raw const STACKDATA_MAP;
        let rawdata_map = &raw const RAWDATA_MAP;
        let context = ptr::from_ref(context).cast::<u8>();
        let key: u32 = 0;
        let data =
            bpf_map_lookup_elem(stackdata_map, ptr::from_ref(&key).cast());
        if data.is_null() {
            return 0;
        }
        let max_len: i32 = 800;
        let max_buildid_len: i32 = 3200;
        store32(data, 0, u64::from(low32(pid_tgid)));
        let size = bpf_get_stack(
            context,
            data.wrapping_add(16),
            u64::from(max_len.cast_unsigned()),
            0,
        )
        .cast_signed();
        store32(data, 4, u64::from(low32(size.cast_unsigned())));
        let size = bpf_get_stack(
            context,
            data.wrapping_add(816),
            u64::from(max_len.cast_unsigned()),
            256,
        )
        .cast_signed();
        store32(data, 8, u64::from(low32(size.cast_unsigned())));
        let size = bpf_get_stack(
            context,
            data.wrapping_add(1616),
            u64::from(max_buildid_len.cast_unsigned()),
            256 | 2048,
        )
        .cast_signed();
        store32(data, 12, u64::from(low32(size.cast_unsigned())));
        bpf_perf_event_output(context, perfmap, 0, data, 4816);
        let raw_data =
            bpf_map_lookup_elem(rawdata_map, ptr::from_ref(&key).cast());
        if raw_data.is_null() {
            return 0;
        }
        let usize = bpf_get_stack(
            context,
            raw_data,
            u64::from(max_len.cast_unsigned()),
            256,
        )
        .cast_signed();
        if usize < 0 {
            return 0;
        }
        let ksize = bpf_get_stack(
            context,
            raw_data.wrapping_add(offset(usize.cast_unsigned())),
            u64::from(low32(
                i64::from(max_len).wrapping_sub(usize).cast_unsigned(),
            )),
            0,
        )
        .cast_signed();
        if ksize < 0 {
            return 0;
        }
        let total_size =
            low32(usize.wrapping_add(ksize).cast_unsigned()).cast_signed();
        if total_size > 0 && total_size <= max_len {
            bpf_perf_event_output(
                context,
                perfmap,
                0,
                raw_data,
                i64::from(total_size).cast_unsigned(),
            );
        }
        0
    }

    pending!(bpf_prog1 => [LinuxSafe, XDP]);
};

/// `progs/test_get_stack_rawtp_err.c:9`, `bpf_prog2`: the
/// `raw_tracepoint/sys_enter` program hands the 80-byte frame array `stack`
/// of size 0 and the flags `-1` to `bpf_get_stack`, returns the answer
/// where it stands at 0 and above, and otherwise loops `error++` forever,
/// a loop the kernel walks without end (`infinite loop detected`).
/// `prog_tests/get_stack_raw_tp.c` states `CHECK(err >= 0, "prog_load raw
/// tp", ...)` on `bpf_prog_test_load` of `test_get_stack_rawtp_err.bpf.o`:
/// the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn bpf_prog2(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut stack = MaybeUninit::<[u64; 10]>::uninit();
        let mut error = low32(
            bpf_get_stack(context, stack.as_mut_ptr().cast(), 0, u64::MAX)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        if error >= 0 {
            return i64::from(error).cast_unsigned();
        }
        loop {
            error = error.wrapping_add(1);
        }
    }

    breaks!(bpf_prog2 => [LinuxSafe, XDP]);
};

/// `progs/stacktrace_map.c:55`, `oncpu`: the `tracepoint/sched/sched_switch`
/// program returns 0 where the lookup of the key 0 of `control_map` answers
/// a nonzero value, stores the answer of `bpf_get_stackid` on the stack
/// trace map `stackmap` with flags 0 into the frame `__u32 key`, and where
/// its `int` stands at 0 and above stores it into the global `stack_id`,
/// hands `key` and the frame `val` 0 to `bpf_map_update_elem` on
/// `stackid_hmap`, looks `key` up in the array `stack_amap` (127 `__u64`
/// per entry) and writes the stack of `max_len` (`PERF_MAX_STACK_DEPTH *
/// sizeof(__u64)`, 1016) bytes into a non-null answer with `bpf_get_stack`;
/// it returns 0. `prog_tests/stacktrace_map.c` states `ASSERT_OK_PTR(skel,
/// "skel_open_and_load")` on `stacktrace_map__open_and_load`: the kernel
/// loads the program.
const _: () = {
    static CONTROL_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static STACKID_HMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 16384, 0);
    static STACKMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK_TRACE, 4, 1016, 16384, 0);
    static STACK_AMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 1016, 16384, 0);

    #[inline(never)]
    fn oncpu(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        stack_id: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let control_map = &raw const CONTROL_MAP;
        let stackid_hmap = &raw const STACKID_HMAP;
        let stackmap = &raw const STACKMAP;
        let stack_amap = &raw const STACK_AMAP;
        let max_len: u32 = 127 * 8;
        let key: u32 = 0;
        let val: u32 = 0;
        let value_p =
            bpf_map_lookup_elem(control_map, ptr::from_ref(&key).cast());
        if !value_p.is_null() && load32(value_p, 0) != 0 {
            return 0;
        }
        let key = low32(bpf_get_stackid(context, stackmap, 0));
        if key.cast_signed() >= 0 {
            *stack_id = key;
            bpf_map_update_elem(
                stackid_hmap,
                ptr::from_ref(&key).cast(),
                ptr::from_ref(&val).cast(),
                0,
            );
            let stack_p =
                bpf_map_lookup_elem(stack_amap, ptr::from_ref(&key).cast());
            if !stack_p.is_null() {
                bpf_get_stack(context, stack_p, u64::from(max_len), 0);
            }
        }
        0
    }

    holds!(oncpu => [LinuxSafe, XDP]);
};

/// `progs/stacktrace_map_skip.c:36`, `oncpu`: the
/// `tracepoint/sched/sched_switch` program returns 0 where the global `pid`
/// differs from the upper half of `bpf_get_current_pid_tgid()` or the global
/// `control` stands nonzero, stores the answer of `bpf_get_stackid` on
/// `stackmap` (2 `__u64` per entry) skipping `TEST_STACK_DEPTH` (2) frames
/// into `key`, and where its `int` stands at 0 and above updates
/// `stackid_hmap` at `key` with 0, looks `key` up in `stack_amap` and, at a
/// non-null answer, writes 16 bytes of the stack skipping 2 frames with
/// `bpf_get_stack` and stores 1 into the global `failed` where the first
/// `__u64` reads 0; it stores 2 into `failed` where the `int` stands below
/// 0, and returns 0. `prog_tests/stacktrace_map_skip.c` states
/// `ASSERT_OK_PTR(skel, "skel_open_and_load")`: the kernel loads the
/// program.
const _: () = {
    static STACKMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK_TRACE, 4, 16, 16384, 0);
    static STACKID_HMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 16384, 0);
    static STACK_AMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 16384, 0);

    #[inline(never)]
    fn oncpu(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        control: &i32,
        failed: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let stackmap = &raw const STACKMAP;
        let stackid_hmap = &raw const STACKID_HMAP;
        let stack_amap = &raw const STACK_AMAP;
        let max_len: u32 = 2 * 8;
        let val: u32 = 0;
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        if *control != 0 {
            return 0;
        }
        let key = low32(bpf_get_stackid(context, stackmap, 2));
        if key.cast_signed() >= 0 {
            bpf_map_update_elem(
                stackid_hmap,
                ptr::from_ref(&key).cast(),
                ptr::from_ref(&val).cast(),
                0,
            );
            let stack_p =
                bpf_map_lookup_elem(stack_amap, ptr::from_ref(&key).cast());
            if !stack_p.is_null() {
                bpf_get_stack(context, stack_p, u64::from(max_len), 2);
                if load64(stack_p, 0) == 0 {
                    *failed = 1;
                }
            }
        } else {
            *failed = 2;
        }
        0
    }

    holds!(oncpu => [LinuxSafe, XDP]);
};

/// `progs/stacktrace_ips.c:35` to `:73`, `kprobe_test`,
/// `kprobe_multi_test`, `rawtp_test`, `fentry_test` and `fexit_test`: the
/// `kprobe`, `kprobe.multi`, `raw_tp/bpf_testmod_test_read`,
/// `fentry/bpf_testmod_stacktrace_test` and
/// `fexit/bpf_testmod_stacktrace_test` programs each store into the global
/// `__u32 stack_key` the answer of `bpf_get_stackid` on their context and
/// the stack trace map `stackmap`, with flags 0 for the first three and 2
/// for the tracing programs, and return 0; the global function `unused`
/// stands outside every program, which calls it nowhere.
/// `prog_tests/stacktrace_ips.c` states `ASSERT_OK_PTR(skel,
/// "stacktrace_ips__open_and_load")`: the kernel loads the five programs.
const _: () = {
    static STACKMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK_TRACE, 4, 1016, 16384, 0);

    #[rustc_macro_transparency = "semiopaque"]
    macro stackid($($name:ident: $context:ty, $flags:literal;)+) {
        $(
            #[inline(never)]
            fn $name(context: &$context, stack_key: &mut u32) -> u64 {
                let stackmap = &raw const STACKMAP;
                *stack_key = low32(bpf_get_stackid(
                    ptr::from_ref(context).cast::<u8>(),
                    stackmap,
                    $flags,
                ));
                0
            }
        )+
    }

    stackid! {
        kprobe_test: PtRegs<BPF_PROG_TYPE_KPROBE>, 0;
        kprobe_multi_test:
            PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>, 0;
        rawtp_test: BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>, 0;
        fentry_test:
            BpfRawTracepointArgs<0, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>, 2;
        fexit_test:
            BpfRawTracepointArgs<0, BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT>, 2;
    }

    holds!(
        kprobe_test,
        kprobe_multi_test,
        rawtp_test,
        fentry_test,
        fexit_test,
        => [LinuxSafe, XDP]
    );
};

/// `progs/perf_event_stackmap.c:31`, `oncpu`: the `perf_event` program
/// stores 2 into the global `stackid_kernel` and `stackid_user` where
/// `bpf_get_stackid` on `stackmap` with the flags 0 and `BPF_F_USER_STACK`
/// (256) answers 0 and above, returns 0 at a null lookup of the key 0 of the
/// per-CPU array `stackdata_map` (1016 bytes), and stores 2 into
/// `stack_kernel` and `stack_user` where `bpf_get_stack` of
/// `sizeof(stack_trace_t)` (1016) bytes into the value with the same flags
/// answers above 0; it returns 0. `prog_tests/perf_event_stackmap.c` states
/// `ASSERT_OK_PTR(skel, "skel_open")` on
/// `perf_event_stackmap__open_and_load`: the kernel loads the program.
const _: () = {
    static STACKMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK_TRACE, 4, 1016, 16384, 0);
    static STACKDATA_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 1016, 1, 0);

    #[inline(never)]
    fn oncpu(
        context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        stackid_kernel: &mut i64,
        stackid_user: &mut i64,
        stack_kernel: &mut i64,
        stack_user: &mut i64,
    ) -> u64 {
        let stackmap = &raw const STACKMAP;
        let stackdata_map = &raw const STACKDATA_MAP;
        let context = ptr::from_ref(context).cast::<u8>();
        let key: u32 = 0;
        let val = bpf_get_stackid(context, stackmap, 0).cast_signed();
        if val >= 0 {
            *stackid_kernel = 2;
        }
        let val = bpf_get_stackid(context, stackmap, 256).cast_signed();
        if val >= 0 {
            *stackid_user = 2;
        }
        let trace =
            bpf_map_lookup_elem(stackdata_map, ptr::from_ref(&key).cast());
        if trace.is_null() {
            return 0;
        }
        let val = bpf_get_stack(context, trace, 1016, 0).cast_signed();
        if val > 0 {
            *stack_kernel = 2;
        }
        let val = bpf_get_stack(context, trace, 1016, 256).cast_signed();
        if val > 0 {
            *stack_user = 2;
        }
        0
    }

    holds!(oncpu => [LinuxSafe, XDP]);
};

/// `progs/test_stacktrace_build_id.c:43`, `oncpu`: the
/// `kprobe/urandom_read_iter` program returns 0 where the lookup of the key
/// 0 of `control_map` answers a nonzero value, stores the answer of
/// `bpf_get_stackid` on the `BPF_F_STACK_BUILD_ID` stack trace map
/// `stackmap` with `BPF_F_USER_STACK` (256) into `key`, and where its `int`
/// stands at 0 and above updates `stackid_hmap` at `key` with 0, looks
/// `key` up in `stack_amap` and writes `max_len` (`sizeof(struct
/// bpf_stack_build_id) * PERF_MAX_STACK_DEPTH`, 4064) bytes of the stack
/// with `BPF_F_USER_STACK | BPF_F_USER_BUILD_ID` (2304) into a non-null
/// answer; it returns 0. `prog_tests/stacktrace_build_id.c` states
/// `CHECK(!skel, "skel_open_and_load", ...)`: the kernel loads the program.
const _: () = {
    static CONTROL_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static STACKID_HMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 16384, 0);
    static STACKMAP: BpfMap = BpfMap::new(
        BPF_MAP_TYPE_STACK_TRACE,
        4,
        4064,
        128,
        BPF_F_STACK_BUILD_ID,
    );
    static STACK_AMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4064, 128, 0);

    #[inline(never)]
    fn oncpu(args: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        let control_map = &raw const CONTROL_MAP;
        let stackid_hmap = &raw const STACKID_HMAP;
        let stackmap = &raw const STACKMAP;
        let stack_amap = &raw const STACK_AMAP;
        let args = ptr::from_ref(args).cast::<u8>();
        let max_len: u32 = 32 * 127;
        let key: u32 = 0;
        let val: u32 = 0;
        let value_p =
            bpf_map_lookup_elem(control_map, ptr::from_ref(&key).cast());
        if !value_p.is_null() && load32(value_p, 0) != 0 {
            return 0;
        }
        let key = low32(bpf_get_stackid(args, stackmap, 256));
        if key.cast_signed() >= 0 {
            bpf_map_update_elem(
                stackid_hmap,
                ptr::from_ref(&key).cast(),
                ptr::from_ref(&val).cast(),
                0,
            );
            let stack_p =
                bpf_map_lookup_elem(stack_amap, ptr::from_ref(&key).cast());
            if !stack_p.is_null() {
                bpf_get_stack(args, stack_p, u64::from(max_len), 256 | 2048);
            }
        }
        0
    }

    holds!(oncpu => [LinuxSafe, XDP]);
};

/// `progs/test_perf_buffer.c:23`, `handle_sys_enter`: the
/// `tp/raw_syscalls/sys_enter` program writes `bpf_get_smp_processor_id()`
/// into the frame `int cpu`, returns 1 where the lookup of the key 0 of
/// `my_pid_map` answers null or an `int` other than the upper half of
/// `bpf_get_current_pid_tgid()`, and hands `&cpu` of 4 bytes to
/// `bpf_perf_event_output` on `perf_buf_map` with `BPF_F_CURRENT_CPU`
/// (`0xffffffff`), returning 1. `prog_tests/perf_buffer.c` states
/// `CHECK(!skel, "skel_load", ...)` on `test_perf_buffer__open_and_load`:
/// the kernel loads the program.
const _: () = {
    static MY_PID_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static PERF_BUF_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 0, 0);

    #[inline(never)]
    fn handle_sys_enter(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid_tgid: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let my_pid_map = &raw const MY_PID_MAP;
        let perf_buf_map = &raw const PERF_BUF_MAP;
        let zero: i32 = 0;
        let cpu = low32(bpf_get_smp_processor_id()).cast_signed();
        let my_pid =
            bpf_map_lookup_elem(my_pid_map, ptr::from_ref(&zero).cast());
        if my_pid.is_null() {
            return 1;
        }
        let cur_pid = low32(pid_tgid >> 32).cast_signed();
        if cur_pid != low32(load32(my_pid, 0)).cast_signed() {
            return 1;
        }
        bpf_perf_event_output(
            context,
            perf_buf_map,
            0xffffffff,
            ptr::from_ref(&cpu).cast(),
            4,
        );
        1
    }

    holds!(handle_sys_enter => [LinuxSafe, XDP]);
};

/// `progs/test_perf_branches.c:23`, `perf_branches`: the `perf_event`
/// program adds 1 to the global `run_cnt`, stores into `written_stack` the
/// answer of `bpf_read_branch_records` into the zeroed 96-byte frame array
/// `entries` and returns 1 where it reads 0, stores into `required_size`
/// the answer for a null buffer of size 0 with
/// `BPF_F_GET_BRANCH_RECORDS_SIZE` (1), stores into `written_global` the
/// answer into the 720-byte global `fpbe` and returns 1 where it reads 0,
/// then stores the three answers into their globals and 1 into `valid`,
/// returning 0. `prog_tests/perf_branches.c` states `CHECK(!skel,
/// "test_perf_branches_load", ...)` on
/// `test_perf_branches__open_and_load`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn perf_branches(
        context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        valid: &mut i32,
        run_cnt: &mut i32,
        outs: (&mut i32, &mut i32, &mut i32),
        fpbe: &mut [u8; 720],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let (required_size_out, written_stack_out, written_global_out) = outs;
        let mut entries = [0_u64; 12];
        *run_cnt = run_cnt.wrapping_add(1);
        let written_stack = low32(
            bpf_read_branch_records(
                context,
                entries.as_mut_ptr().cast(),
                96,
                0,
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        if written_stack == 0 {
            return 1;
        }
        let required_size = low32(
            bpf_read_branch_records(context, ptr::null_mut(), 0, 1)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        let written_global = low32(
            bpf_read_branch_records(context, fpbe.as_mut_ptr(), 720, 0)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        if written_global == 0 {
            return 1;
        }
        *required_size_out = required_size;
        *written_stack_out = written_stack;
        *written_global_out = written_global;
        *valid = 1;
        0
    }

    pending!(perf_branches => [LinuxSafe, XDP]);
};

/// `progs/get_branch_snapshot.c:24`, `test1`: the
/// `fexit/bpf_testmod_loop_test` program stores into the global `long
/// total_entries` the answer of `bpf_get_branch_snapshot` into the global
/// array `entries` (32 `struct perf_branch_entry` of 24 bytes, `from` 0, `to`
/// 8) of `sizeof(entries)` (768) bytes divided by `sizeof(struct
/// perf_branch_entry)` (24), an unsigned division of the `size_t` it
/// promotes to; for `i` from 0 below `ENTRY_CNT` (32), breaking at `i >=
/// total_entries`, it adds 1 to the global `test1_hits` where `from` and
/// `to` both lie in `address_low..address_high`, and otherwise adds 1 to
/// `wasted_entries` while `test1_hits` reads 0; it returns 0.
/// `prog_tests/get_branch_snapshot.c` states `ASSERT_OK_PTR(skel,
/// "get_branch_snapshot__open_and_load")`: the kernel loads the program.
const _: () = {
    #[inline(always)]
    fn gbs_in_range(val: u64, address_low: &u64, address_high: &u64) -> bool {
        val >= *address_low && val < *address_high
    }

    #[inline(never)]
    fn test1(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test1_hits: &mut u64,
        address_low: &u64,
        address_high: &u64,
        wasted_entries: &mut i32,
        total_entries: &mut i64,
        entries: &mut [u8; 768],
    ) -> u64 {
        *total_entries =
            bpf_get_branch_snapshot(entries.as_mut_ptr(), 768, 0).cast_signed();
        *total_entries = div64(total_entries.cast_unsigned(), 24).cast_signed();
        let mut i: i64 = 0;
        while i < 32 {
            if i >= *total_entries {
                break;
            }
            let entry = entries
                .as_ptr()
                .wrapping_add(offset(i.cast_unsigned().wrapping_mul(24)));
            if gbs_in_range(load64(entry, 0), address_low, address_high)
                && gbs_in_range(load64(entry, 8), address_low, address_high)
            {
                *test1_hits = test1_hits.wrapping_add(1);
            } else if *test1_hits == 0 {
                *wasted_entries = wasted_entries.wrapping_add(1);
            }
            i += 1;
        }
        0
    }

    holds!(test1 => [LinuxSafe, XDP]);
};

/// `progs/test_ns_current_pid_tgid.c:32`, `:39` and `:46`, `tp_handler`,
/// `cgroup_bind4` and `sk_msg`: each program runs the `static`
/// `get_pid_tgid`, which hands the globals `dev` and `ino` and the 8-byte
/// frame `struct bpf_pidns_info` (`pid` 0, `tgid` 4) to
/// `bpf_get_ns_current_pid_tgid` and, where it answers 0, stores `pid` and
/// `tgid` into the globals `user_pid` and `user_tgid`; the tracepoint
/// program returns 0, the `cgroup/bind4` program 1 (inside the `[0, 3]` of
/// the hook) and the `sk_msg` program `SK_PASS` (1).
/// `prog_tests/ns_current_pid_tgid.c` switches each program on alone and
/// states `ASSERT_OK(err, "test_ns_current_pid_tgid__load")`: the kernel
/// loads the three programs.
const _: () = {
    #[inline(never)]
    fn get_pid_tgid(
        user_pid: &mut u64,
        user_tgid: &mut u64,
        dev: &u64,
        ino: &u64,
    ) {
        let mut nsdata = [0_u8; 8];
        if bpf_get_ns_current_pid_tgid(*dev, *ino, nsdata.as_mut_ptr(), 8)
            .cast_signed()
            != 0
        {
            return;
        }
        *user_pid = load32(nsdata.as_ptr(), 0);
        *user_tgid = load32(nsdata.as_ptr(), 4);
    }

    #[inline(never)]
    fn tp_handler(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        user_pid: &mut u64,
        user_tgid: &mut u64,
        dev: &u64,
        ino: &u64,
    ) -> u64 {
        get_pid_tgid(user_pid, user_tgid, dev, ino);
        0
    }

    #[inline(never)]
    fn cgroup_bind4(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_BIND,
        >,
        user_pid: &mut u64,
        user_tgid: &mut u64,
        dev: &u64,
        ino: &u64,
    ) -> u64 {
        get_pid_tgid(user_pid, user_tgid, dev, ino);
        bounded(1, 0, 3)
    }

    #[inline(never)]
    fn sk_msg(
        _context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        user_pid: &mut u64,
        user_tgid: &mut u64,
        dev: &u64,
        ino: &u64,
    ) -> u64 {
        get_pid_tgid(user_pid, user_tgid, dev, ino);
        1
    }

    holds!(tp_handler, cgroup_bind4, sk_msg => [LinuxSafe, XDP]);
};

/// `progs/test_task_pt_regs.c:18`, `handle_uprobe`: the `uprobe` program
/// hands the `struct pt_regs` that `bpf_task_pt_regs` answers for
/// `bpf_get_current_task_btf()` and then its own `pt_regs` context to
/// `bpf_probe_read_kernel` of `PT_REGS_SIZE` (168) bytes into the 168-byte
/// globals `current_regs` and `ctx_regs`, returning 0 where either answers
/// nonzero, and stores 1 into `uprobe_res`, returning 0.
/// `prog_tests/task_pt_regs.c` states `ASSERT_OK_PTR(skel, "skel_open")` on
/// `test_task_pt_regs__open_and_load`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn handle_uprobe(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        current_regs: &mut [u8; 168],
        ctx_regs: &mut [u8; 168],
        uprobe_res: &mut i32,
    ) -> u64 {
        let current = bpf_get_current_task_btf();
        let regs = bpf_task_pt_regs(current);
        if bpf_probe_read_kernel(current_regs.as_mut_ptr(), 168, regs)
            .cast_signed()
            != 0
        {
            return 0;
        }
        if bpf_probe_read_kernel(
            ctx_regs.as_mut_ptr(),
            168,
            ptr::from_ref(context).cast::<u8>(),
        )
        .cast_signed()
            != 0
        {
            return 0;
        }
        *uprobe_res = 1;
        0
    }

    pending!(handle_uprobe => [LinuxSafe, XDP]);
};

/// `progs/test_send_signal_kern.c:52`, `:58` and `:64`, `send_signal_tp`,
/// `send_signal_tp_sched` and `send_signal_perf`: each program runs the
/// `__always_inline` `bpf_send_signal_test`, which returns 0 where the
/// global `status` stands nonzero or `pid` reads 0; where the upper half of
/// `bpf_get_current_pid_tgid()` equals `pid` it takes the task of a nonzero
/// `target_pid` with the kfunc `bpf_task_from_pid` (returning 0 at a null
/// answer, `value` 8), then sends `sig` through the kfunc
/// `bpf_send_signal_task` (`PIDTYPE_PID` 0 under `signal_thread`,
/// `PIDTYPE_TGID` 1 otherwise) where `target_pid` reads nonzero again past
/// the call, or through `bpf_send_signal_thread` or `bpf_send_signal`, and
/// stores 1 into `status` at an answer of 0; it releases the task it holds
/// with `bpf_task_release` and returns 0. `prog_tests/send_signal.c` states
/// `ASSERT_OK_PTR(skel, "skel_open_and_load")` on
/// `test_send_signal_kern__open_and_load`: the kernel loads the three
/// programs.
const _: () = {
    #[inline(always)]
    fn bpf_send_signal_test(
        sig: &u32,
        pid: &u32,
        status: &mut u32,
        signal_thread: &u32,
        target_pid: &u32,
        pid_tgid: u64,
    ) -> i32 {
        let mut target_task: Option<Referenced<'static, kernel::TaskStruct>> =
            None;
        if *status != 0 || *pid == 0 {
            return 0;
        }
        if pid_tgid >> 32 == u64::from(*pid) {
            let first = *target_pid;
            let value: u64 = 8;
            if first != 0 {
                let Some(task) = bpf_task_from_pid(
                    i64::from(first.cast_signed()).cast_unsigned(),
                ) else {
                    return 0;
                };
                target_task = Some(task);
            }
            let second = if first != 0 { *target_pid } else { 0 };
            let task =
                target_task.as_ref().map_or(ptr::null(), Referenced::as_ptr);
            let ret = if *signal_thread != 0 {
                if second != 0 {
                    low32(bpf_send_signal_task(
                        kernel_object(task),
                        i64::from(sig.cast_signed()).cast_unsigned(),
                        0,
                        value,
                    ))
                    .cast_signed()
                } else {
                    low32(bpf_send_signal_thread(u64::from(*sig))).cast_signed()
                }
            } else if second != 0 {
                low32(bpf_send_signal_task(
                    kernel_object(task),
                    i64::from(sig.cast_signed()).cast_unsigned(),
                    1,
                    value,
                ))
                .cast_signed()
            } else {
                low32(bpf_send_signal(u64::from(*sig))).cast_signed()
            };
            if ret == 0 {
                *status = 1;
            }
        }
        if let Some(task) = target_task {
            bpf_task_release(task);
        }
        0
    }

    #[inline(never)]
    fn send_signal_tp(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        sig: &u32,
        pid: &u32,
        status: &mut u32,
        signal_thread: &u32,
        target_pid: &u32,
        pid_tgid: u64,
    ) -> u64 {
        i64::from(bpf_send_signal_test(
            sig,
            pid,
            status,
            signal_thread,
            target_pid,
            pid_tgid,
        ))
        .cast_unsigned()
    }

    #[inline(never)]
    fn send_signal_tp_sched(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        sig: &u32,
        pid: &u32,
        status: &mut u32,
        signal_thread: &u32,
        target_pid: &u32,
        pid_tgid: u64,
    ) -> u64 {
        i64::from(bpf_send_signal_test(
            sig,
            pid,
            status,
            signal_thread,
            target_pid,
            pid_tgid,
        ))
        .cast_unsigned()
    }

    #[inline(never)]
    fn send_signal_perf(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        sig: &u32,
        pid: &u32,
        status: &mut u32,
        signal_thread: &u32,
        target_pid: &u32,
        pid_tgid: u64,
    ) -> u64 {
        i64::from(bpf_send_signal_test(
            sig,
            pid,
            status,
            signal_thread,
            target_pid,
            pid_tgid,
        ))
        .cast_unsigned()
    }

    pending!(
        send_signal_tp,
        send_signal_tp_sched,
        send_signal_perf,
        => [LinuxSafe, XDP]
    );
};

/// `progs/read_vsyscall.c:23` and `:41`, `do_probe_read` and
/// `do_copy_from_user`: each program returns 0 where the upper half of
/// `bpf_get_current_pid_tgid()` differs from the global `target_pid`, then
/// copies 8 bytes from the address the global `user_ptr` holds into the
/// unwritten 8-byte frame `buf` and stores each answer into the global `int
/// read_ret[10]`: the `fentry` program through `bpf_probe_read_kernel`,
/// `bpf_probe_read_kernel_str`, `bpf_probe_read`, `bpf_probe_read_str`,
/// `bpf_probe_read_user` and `bpf_probe_read_user_str` into `read_ret[0]`
/// to `[5]`, and the sleepable `fentry.s` program through
/// `bpf_copy_from_user`, `bpf_copy_from_user_task` on
/// `bpf_get_current_task_btf()`, and the `__weak __ksym` kfuncs
/// `bpf_copy_from_user_str` and `bpf_copy_from_user_task_str` with flags 0
/// into `read_ret[6]` to `[9]`; each returns 0. `prog_tests/read_vsyscall.c`
/// states `ASSERT_OK_PTR(skel, "read_vsyscall open_load")` on
/// `read_vsyscall__open_and_load`: the kernel loads the two programs.
const _: () = {
    #[inline(always)]
    fn ret32(ret: i64) -> i32 {
        low32(ret.cast_unsigned()).cast_signed()
    }

    #[inline(never)]
    fn do_probe_read(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        target_pid: &i32,
        user_ptr: &u64,
        read_ret: &mut [i32; 10],
        pid_tgid: u64,
    ) -> u64 {
        let mut buf = MaybeUninit::<[u8; 8]>::uninit();
        let buf = buf.as_mut_ptr().cast::<u8>();
        if pid_tgid >> 32 != i64::from(*target_pid).cast_unsigned() {
            return 0;
        }
        let user_ptr: *const u8 =
            ptr::with_exposed_provenance(offset(*user_ptr));
        read_ret[0] =
            ret32(bpf_probe_read_kernel(buf, 8, user_ptr).cast_signed());
        read_ret[1] =
            ret32(bpf_probe_read_kernel_str(buf, 8, user_ptr).cast_signed());
        read_ret[2] = ret32(bpf_probe_read(buf, 8, user_ptr).cast_signed());
        read_ret[3] = ret32(bpf_probe_read_str(buf, 8, user_ptr).cast_signed());
        read_ret[4] =
            ret32(bpf_probe_read_user(buf, 8, user_ptr).cast_signed());
        read_ret[5] =
            ret32(bpf_probe_read_user_str(buf, 8, user_ptr).cast_signed());
        0
    }

    #[inline(never)]
    fn do_copy_from_user(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        target_pid: &i32,
        user_ptr: &u64,
        read_ret: &mut [i32; 10],
        pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let mut buf = MaybeUninit::<[u8; 8]>::uninit();
        let buf = buf.as_mut_ptr().cast::<u8>();
        if pid_tgid >> 32 != i64::from(*target_pid).cast_unsigned() {
            return 0;
        }
        let user_ptr: *const u8 =
            ptr::with_exposed_provenance(offset(*user_ptr));
        read_ret[6] = ret32(bpf_copy_from_user(buf, 8, user_ptr).cast_signed());
        read_ret[7] = ret32(
            bpf_copy_from_user_task(
                buf,
                8,
                user_ptr,
                bpf_get_current_task_btf(),
                0,
            )
            .cast_signed(),
        );
        read_ret[8] =
            low32(bpf_copy_from_user_str(buf, 8, user_ptr, 0)).cast_signed();
        read_ret[9] = low32(bpf_copy_from_user_task_str(
            buf,
            8,
            user_ptr,
            bpf_get_current_task_btf(),
            0,
        ))
        .cast_signed();
        0
    }

    holds!(do_probe_read => [LinuxSafe, XDP]);
    pending!(do_copy_from_user => [LinuxSafe, XDP]);
};

/// `progs/test_build_id.c:14` and `:23`, `uprobe_nofault` and
/// `uprobe_sleepable`: the `uprobe.multi` program and its sleepable
/// `uprobe.multi.s` form store into `res_nofault` and `res_sleepable` the
/// answer of `bpf_get_stack` into the global array of 128 `struct
/// bpf_stack_build_id` (4096 bytes) `stack_nofault` or `stack_sleepable`
/// of `sizeof` the array with `BPF_F_USER_STACK | BPF_F_USER_BUILD_ID`
/// (2304), and return 0. `prog_tests/build_id.c` states
/// `ASSERT_OK_PTR(skel, "skel_open")` on `test_build_id__open_and_load`: the
/// kernel loads the two programs.
const _: () = {
    #[inline(never)]
    fn uprobe_nofault(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        stack_nofault: &mut [u8; 4096],
        res_nofault: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        *res_nofault = low32(
            bpf_get_stack(
                context,
                stack_nofault.as_mut_ptr(),
                4096,
                256 | 2048,
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    #[inline(never)]
    fn uprobe_sleepable(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        stack_sleepable: &mut [u8; 4096],
        res_sleepable: &mut i32,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        *res_sleepable = low32(
            bpf_get_stack(
                context,
                stack_sleepable.as_mut_ptr(),
                4096,
                256 | 2048,
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    holds!(uprobe_nofault, uprobe_sleepable => [LinuxSafe, XDP]);
};

/// `progs/test_ringbuf.c:40`, `test_ringbuf`: the `fentry` program of
/// `sys_getpgid` returns 0 where the upper half of
/// `bpf_get_current_pid_tgid()` differs from the global `pid`, reserves the
/// 32 bytes of `struct sample` (`pid` 0, `seq` 4, `value` 8, `comm` 16) in
/// `ringbuf`, adds 1 to the global `dropped` with `__sync_fetch_and_add`
/// and returns 0 at a null answer, writes `pid`, the 16 bytes of
/// `bpf_get_current_comm`, `value` and the low half of `seq++`, adds 1 to
/// `total`, and, where `sample->seq` reads odd, copies the sample into the
/// ring with `bpf_ringbuf_output` of 32 bytes and the global `flags`,
/// discards it and adds 1 to `discarded`, and otherwise submits it with
/// `flags`; it stores the four `bpf_ringbuf_query` answers
/// (`BPF_RB_AVAIL_DATA`, `BPF_RB_RING_SIZE`, `BPF_RB_CONS_POS`,
/// `BPF_RB_PROD_POS`) into their globals and returns 0.
/// `prog_tests/ringbuf.c` states `CHECK(err != 0, "skel_load", "skeleton
/// load failed\n")` on `test_ringbuf_lskel__load`: the kernel loads the
/// program.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 0, 0);

    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    #[inline(always)]
    fn add_one(global: &mut i64) {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicI64::from_ptr(ptr::from_mut(global)) }
            .fetch_add(1, Relaxed);
    }

    #[inline(never)]
    fn test_ringbuf(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        pid: &i32,
        value: &i64,
        flags: &i64,
        total: &mut i64,
        discarded: &mut i64,
        dropped: &mut i64,
        queries: (&mut i64, &mut i64, &mut i64, &mut i64),
        seq: &mut i64,
        pid_tgid: u64,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let (avail_data, ring_size, cons_pos, prod_pos) = queries;
        let cur_pid = low32(pid_tgid >> 32).cast_signed();
        if cur_pid != *pid {
            return 0;
        }
        let sample = bpf_ringbuf_reserve(ringbuf, 32, 0);
        if sample.is_null() {
            add_one(dropped);
            return 0;
        }
        store32(sample, 0, u64::from(pid.cast_unsigned()));
        bpf_get_current_comm(sample.wrapping_add(16), 16);
        store64(sample, 8, value.cast_unsigned());
        store32(sample, 4, u64::from(low32(seq.cast_unsigned())));
        *seq = seq.wrapping_add(1);
        add_one(total);
        if load32(sample, 4) & 1 != 0 {
            bpf_ringbuf_output(ringbuf, sample, 32, flags.cast_unsigned());
            bpf_ringbuf_discard(sample, flags.cast_unsigned());
            add_one(discarded);
        } else {
            bpf_ringbuf_submit(sample, flags.cast_unsigned());
        }
        *avail_data = bpf_ringbuf_query(ringbuf, 0).cast_signed();
        *ring_size = bpf_ringbuf_query(ringbuf, 1).cast_signed();
        *cons_pos = bpf_ringbuf_query(ringbuf, 2).cast_signed();
        *prod_pos = bpf_ringbuf_query(ringbuf, 3).cast_signed();
        0
    }

    pending!(test_ringbuf => [LinuxSafe, XDP]);
};

/// `progs/test_ringbuf_n.c:28`, `test_ringbuf_n`: the `fentry` program of
/// `sys_getpgid` returns 0 where the upper half of
/// `bpf_get_current_pid_tgid()` differs from the global `pid`, reserves the
/// 32 bytes of `struct sample` (`pid` 0, `value` 8, `comm` 16) in `ringbuf`,
/// returns 0 at a null answer, writes `pid`, `value` and the 16 bytes of
/// `bpf_get_current_comm`, submits the sample and returns 0.
/// `prog_tests/ringbuf.c` states `ASSERT_OK(err,
/// "test_ringbuf_n_lskel__load")`: the kernel loads the program.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 0, 0);

    #[inline(never)]
    fn test_ringbuf_n(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &i32,
        value: &i64,
        pid_tgid: u64,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let cur_pid = low32(pid_tgid >> 32).cast_signed();
        if cur_pid != *pid {
            return 0;
        }
        let sample = bpf_ringbuf_reserve(ringbuf, 32, 0);
        if sample.is_null() {
            return 0;
        }
        store32(sample, 0, u64::from(pid.cast_unsigned()));
        store64(sample, 8, value.cast_unsigned());
        bpf_get_current_comm(sample.wrapping_add(16), 16);
        bpf_ringbuf_submit(sample, 0);
        0
    }

    pending!(test_ringbuf_n => [LinuxSafe, XDP]);
};

/// `progs/test_ringbuf_map_key.c:35`, `test_ringbuf_mem_map_key`: the
/// `fentry` program of `sys_getpgid` returns 0 where the upper half of
/// `bpf_get_current_pid_tgid()` differs from the global `pid`, reserves the
/// 32 bytes of `struct sample` in `ringbuf`, returns 0 at a null answer,
/// writes `pid`, the comm, `++seq` and 42, hands the reserved sample as
/// the key of `bpf_map_lookup_elem` on `hash_map` (`struct sample` keys)
/// and keeps the answer (`__sink`), hands the sample as the key and
/// `&sample->seq` as the value to `bpf_map_update_elem` with `BPF_ANY` (0),
/// and submits the sample, returning 0. `prog_tests/ringbuf.c` states
/// `ASSERT_OK(err, "test_ringbuf_map_key_lskel__load")`: the kernel loads
/// the program.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 0, 0);
    static HASH_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 32, 4, 1000, 0);

    #[inline(never)]
    fn test_ringbuf_mem_map_key(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &i32,
        seq: &mut i64,
        pid_tgid: u64,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let hash_map = &raw const HASH_MAP;
        let cur_pid = low32(pid_tgid >> 32).cast_signed();
        if cur_pid != *pid {
            return 0;
        }
        let sample = bpf_ringbuf_reserve(ringbuf, 32, 0);
        if sample.is_null() {
            return 0;
        }
        store32(sample, 0, u64::from(pid.cast_unsigned()));
        bpf_get_current_comm(sample.wrapping_add(16), 16);
        *seq = seq.wrapping_add(1);
        store32(sample, 4, u64::from(low32(seq.cast_unsigned())));
        store64(sample, 8, 42);
        let _lookup_val = bpf_map_lookup_elem(hash_map, sample);
        bpf_map_update_elem(hash_map, sample, sample.wrapping_add(4), 0);
        bpf_ringbuf_submit(sample, 0);
        0
    }

    pending!(test_ringbuf_mem_map_key => [LinuxSafe, XDP]);
};

/// `progs/test_ringbuf_write.c:21`, `test_ringbuf_write`: the `fentry`
/// program of `sys_getpgid` returns 0 where the upper half of
/// `bpf_get_current_pid_tgid()` differs from the global `pid`, reserves
/// `0x30000` bytes of `ringbuf` (`max_entries` `0x40000`, which
/// `prog_tests/ringbuf.c` sets) twice, returning 0 at a null first answer
/// and discarding the first and adding 1 to `discarded` at a null second
/// answer, then adds 1 to `passed`, stores the `int` 256 at `sample2 +
/// 4084`, discards both and returns 0. The file states `ASSERT_OK(err,
/// "skel_load")` on `test_ringbuf_write_lskel__load`: the kernel loads the
/// program.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 0, 0);

    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    #[inline(always)]
    fn add_one(global: &mut i64) {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicI64::from_ptr(ptr::from_mut(global)) }
            .fetch_add(1, Relaxed);
    }

    #[inline(never)]
    fn test_ringbuf_write(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &i32,
        passed: &mut i64,
        discarded: &mut i64,
        pid_tgid: u64,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let cur_pid = low32(pid_tgid >> 32).cast_signed();
        if cur_pid != *pid {
            return 0;
        }
        let sample1 = bpf_ringbuf_reserve(ringbuf, 0x30000, 0);
        if sample1.is_null() {
            return 0;
        }
        let sample2 = bpf_ringbuf_reserve(ringbuf, 0x30000, 0);
        if sample2.is_null() {
            bpf_ringbuf_discard(sample1, 0);
            add_one(discarded);
            return 0;
        }
        add_one(passed);
        let foo = sample2.wrapping_add(4084);
        store32(foo, 0, 256);
        bpf_ringbuf_discard(sample1, 0);
        bpf_ringbuf_discard(sample2, 0);
        0
    }

    pending!(test_ringbuf_write => [LinuxSafe, XDP]);
};

/// `progs/test_ringbuf_overwrite.c:36`, `test_overwrite_ringbuf`: the
/// `fentry` program of `sys_getpgid` reserves the frozen `.rodata` sizes
/// `LEN1` to `LEN5` in the `BPF_F_RB_OVERWRITE` ring buffer `ringbuf`
/// (`prog_tests/ringbuf.c` sets them from the 4096-byte page: 2048, 1024,
/// `4096 - 2048 - 1024 - 3 * BPF_RINGBUF_HDR_SZ` = 1000, 992 and 1000), with
/// the discards and the submits of the source on each null answer, storing
/// 1 into `reserve1_fail` to `reserve5_fail`; it fills `LEN3` bytes of the
/// fifth record with `0xdd`, submits it, stores the five
/// `bpf_ringbuf_query` answers into their globals and returns 0. The file
/// states `ASSERT_OK(err, "skel_load")` on
/// `test_ringbuf_overwrite_lskel__load`: the kernel loads the program.
const _: () = {
    static RINGBUF: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 0, BPF_F_RB_OVERWRITE);

    const LEN1: u64 = 2048;
    const LEN2: u64 = 1024;
    const LEN3: u64 = 1000;
    const LEN4: u64 = 992;
    const LEN5: u64 = 1000;

    #[inline(never)]
    fn test_overwrite_ringbuf(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &i32,
        fails: (&mut i64, &mut i64, &mut i64, &mut i64, &mut i64),
        queries: (&mut u64, &mut u64, &mut u64, &mut u64, &mut u64),
        pid_tgid: u64,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let (
            reserve1_fail,
            reserve2_fail,
            reserve3_fail,
            reserve4_fail,
            reserve5_fail,
        ) = fails;
        let (avail_data, ring_size, cons_pos, prod_pos, over_pos) = queries;
        let cur_pid = low32(pid_tgid >> 32).cast_signed();
        if cur_pid != *pid {
            return 0;
        }
        let rec1 = bpf_ringbuf_reserve(ringbuf, LEN1, 0);
        if rec1.is_null() {
            *reserve1_fail = 1;
            return 0;
        }
        let rec2 = bpf_ringbuf_reserve(ringbuf, LEN2, 0);
        if rec2.is_null() {
            bpf_ringbuf_discard(rec1, 0);
            *reserve2_fail = 1;
            return 0;
        }
        let rec3 = bpf_ringbuf_reserve(ringbuf, LEN3, 0);
        if rec3.is_null() {
            *reserve3_fail = 1;
        } else {
            bpf_ringbuf_discard(rec1, 0);
            bpf_ringbuf_discard(rec2, 0);
            bpf_ringbuf_discard(rec3, 0);
            return 0;
        }
        let rec4 = bpf_ringbuf_reserve(ringbuf, LEN4, 0);
        if rec4.is_null() {
            *reserve4_fail = 1;
            bpf_ringbuf_discard(rec1, 0);
            bpf_ringbuf_discard(rec2, 0);
            return 0;
        }
        bpf_ringbuf_submit(rec1, 0);
        bpf_ringbuf_submit(rec2, 0);
        bpf_ringbuf_submit(rec4, 0);
        let rec5 = bpf_ringbuf_reserve(ringbuf, LEN5, 0);
        if rec5.is_null() {
            *reserve5_fail = 1;
            return 0;
        }
        let mut i: i32 = 0;
        while u64::from(i.cast_unsigned()) < LEN3 {
            store8(rec5, isize::try_from(i).unwrap_or(isize::MAX), 0xdd);
            i += 1;
        }
        bpf_ringbuf_submit(rec5, 0);
        *ring_size = bpf_ringbuf_query(ringbuf, 1);
        *avail_data = bpf_ringbuf_query(ringbuf, 0);
        *cons_pos = bpf_ringbuf_query(ringbuf, 2);
        *prod_pos = bpf_ringbuf_query(ringbuf, 3);
        *over_pos = bpf_ringbuf_query(ringbuf, 4);
        0
    }

    pending!(test_overwrite_ringbuf => [LinuxSafe, XDP]);
};

/// `progs/test_ringbuf_multi.c:57`, `test_ringbuf`: the
/// `tp/syscalls/sys_enter_getpgid` program returns 0 where the upper half of
/// `bpf_get_current_pid_tgid()` differs from the global `pid`, looks up the
/// ring buffer of the array of maps `ringbuf_arr` at the global
/// `target_ring`, adds 1 to `skipped` and returns 1 at a null answer,
/// reserves the 32 bytes of `struct sample` in it, adds 1 to `dropped` and
/// returns 1 at a null answer, writes `pid`, the comm, `value` and the low
/// half of `total`, adds 1 to `total`, submits the sample and returns 0.
/// `prog_tests/ringbuf_multi.c` states `CHECK(err != 0, "skel_load",
/// "skeleton load failed\n")` on `test_ringbuf_multi__load`: the kernel
/// loads the program.
const _: () = {
    static RINGBUF_ARR: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 4, 0)
            .inner(&RINGBUF_ARR_INNER);
    static RINGBUF_ARR_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn test_ringbuf(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        target_ring: &i32,
        value: &i64,
        total: &mut i64,
        dropped: &mut i64,
        skipped: &mut i64,
        pid_tgid: u64,
    ) -> u64 {
        let ringbuf_arr = &raw const RINGBUF_ARR;
        let cur_pid = low32(pid_tgid >> 32).cast_signed();
        if cur_pid != *pid {
            return 0;
        }
        let rb =
            bpf_map_lookup_elem(ringbuf_arr, ptr::from_ref(target_ring).cast());
        if rb.is_null() {
            *skipped = skipped.wrapping_add(1);
            return 1;
        }
        let sample = bpf_ringbuf_reserve(rb.cast(), 32, 0);
        if sample.is_null() {
            *dropped = dropped.wrapping_add(1);
            return 1;
        }
        store32(sample, 0, u64::from(pid.cast_unsigned()));
        bpf_get_current_comm(sample.wrapping_add(16), 16);
        store64(sample, 8, value.cast_unsigned());
        store32(sample, 4, u64::from(low32(total.cast_unsigned())));
        *total = total.wrapping_add(1);
        bpf_ringbuf_submit(sample, 0);
        0
    }

    pending!(test_ringbuf => [LinuxSafe, XDP]);
};

/// `progs/fib_lookup.c:18` to `:76`, `fib_lookup`, `fib_lookup_xdp`,
/// `fib_lookup_redirect` and `xdp_count`: the `tc` program and the first
/// `xdp` program store into the global `fib_lookup_ret` the answer of
/// `bpf_fib_lookup` on their context, the 64-byte global `struct
/// bpf_fib_lookup` `fib_params` (`ifindex` 8) of `sizeof(fib_params)` bytes
/// and the global `lookup_flags`, and return `TC_ACT_SHOT` (2) and
/// `XDP_DROP` (1); `fib_lookup_redirect` copies `fib_params` into the frame
/// `params`, looks it up the same way, and at `BPF_FIB_LKUP_RET_SUCCESS` (0)
/// adds 1 to `redirected` and returns `bpf_redirect(params.ifindex, 0)`,
/// otherwise adds 1 to `passed` and returns `XDP_PASS` (2); `xdp_count`
/// returns `XDP_DROP` where the 14-byte Ethernet header ends past
/// `data_end` or its `h_proto` (12) differs from `bpf_htons(ETH_P_IP)`, or
/// where the 20-byte IPv4 header past it ends past `data_end` or its
/// `protocol` (23) differs from `IPPROTO_TCP` (6), and otherwise adds 1 to
/// `delivered` and returns `XDP_DROP`. `prog_tests/fib_lookup.c` states
/// `ASSERT_OK_PTR(skel, "skel open_and_load")` on
/// `fib_lookup__open_and_load`: the kernel loads the four programs.
const _: () = {
    #[inline(never)]
    fn fib_lookup(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        fib_params: &mut [u8; 64],
        fib_lookup_ret: &mut i32,
        lookup_flags: &i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        *fib_lookup_ret = low32(
            bpf_fib_lookup(
                context,
                fib_params.as_mut_ptr(),
                64,
                u64::from(lookup_flags.cast_unsigned()),
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        2
    }

    #[inline(never)]
    fn fib_lookup_xdp(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        fib_params: &mut [u8; 64],
        fib_lookup_ret: &mut i32,
        lookup_flags: &i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        *fib_lookup_ret = low32(
            bpf_fib_lookup(
                context,
                fib_params.as_mut_ptr(),
                64,
                u64::from(lookup_flags.cast_unsigned()),
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        1
    }

    #[inline(never)]
    fn fib_lookup_redirect(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        fib_params: &[u8; 64],
        lookup_flags: &i32,
        redirected: &mut i32,
        passed: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut params = *fib_params;
        let ret = bpf_fib_lookup(
            context,
            params.as_mut_ptr(),
            64,
            u64::from(lookup_flags.cast_unsigned()),
        )
        .cast_signed();
        if ret == 0 {
            *redirected = redirected.wrapping_add(1);
            return bpf_redirect(
                u64::from(low32(load32(params.as_ptr(), 8))),
                0,
            )
            .cast_signed()
            .cast_unsigned();
        }
        *passed = passed.wrapping_add(1);
        2
    }

    #[inline(never)]
    fn xdp_count(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        delivered: &mut i32,
    ) -> u64 {
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        if data.wrapping_add(14) > data_end
            || load16(data, 12) != u64::from(0x0800_u16.swap_bytes())
        {
            return 1;
        }
        let iph = data.wrapping_add(14);
        if iph.wrapping_add(20) > data_end || load8(iph, 9) != 6 {
            return 1;
        }
        *delivered = delivered.wrapping_add(1);
        1
    }

    holds!(fib_lookup, fib_lookup_xdp, fib_lookup_redirect => [LinuxSafe, XDP]);
    pending!(xdp_count => [LinuxSafe, XDP]);
};

/// `progs/test_check_mtu.c:23` to `:302`, the thirteen programs on
/// `bpf_check_mtu`, the frozen `.rodata` `GLOBAL_USER_MTU` (`int`) and
/// `GLOBAL_USER_IFINDEX` (`__u32`), which `prog_tests/check_mtu.c` leaves at
/// 0 for `test_check_mtu__open_and_load` and sets to the MTU and the index
/// of the device before each `test_check_mtu__load` (each reads here as a
/// shared reference to the value the load writes), and the frame `__u32
/// mtu_len` the helper writes: each `xdp` program checks the MTU of its
/// device (`ifindex` 0 or `GLOBAL_USER_IFINDEX`) with the `delta` the source
/// computes on `__u32` lengths (`GLOBAL_USER_MTU - (data_len - ETH_HLEN) + 1`,
/// `-((data_len - ETH_HLEN) + 1)`, `data_end - data` for `data_len`,
/// `ETH_HLEN` 14) or with the input length in `mtu_len` (`data_len -
/// ETH_HLEN`, `GLOBAL_USER_MTU + 1`), stores `mtu_len` into
/// `global_bpf_mtu_xdp` and returns `XDP_PASS` (2), `XDP_DROP` (1) or
/// `XDP_ABORTED` (0) on the answer (`BPF_MTU_CHK_RET_FRAG_NEEDED` 1); each
/// `tc` program does the same on `ctx->len` (0) or on `data_end - data` of
/// the `__sk_buff` (76, 80), storing into `global_bpf_mtu_tc` or
/// `global_bpf_mtu_xdp` and returning `BPF_OK` (0), `BPF_DROP` (2) or
/// `BPF_REDIRECT` (7); `tc_chk_segs_flag` returns `BPF_OK` where the check
/// with `BPF_MTU_CHK_SEGS` (1) answers `-EINVAL`. The file states `CHECK(!skel,
/// "open and load skel", "failed")` and `CHECK(err, "skel_load", "failed:
/// %d\n", err)` on the loads: the kernel loads the thirteen programs under
/// every setting.
const _: () = {
    const ETH_HLEN: u32 = 14;

    #[inline(always)]
    fn check<C>(
        context: *const C,
        ifindex: u32,
        mtu_len: &mut u32,
        delta: i32,
        flags: u64,
    ) -> i64 {
        bpf_check_mtu(
            context.cast(),
            u64::from(ifindex),
            ptr::from_mut(mtu_len),
            i64::from(delta).cast_unsigned(),
            flags,
        )
        .cast_signed()
    }

    #[inline(always)]
    fn packet_len(packet: &[u8]) -> u32 {
        let range = packet.as_ptr_range();
        low32(address(range.end).wrapping_sub(address(range.start)))
    }

    #[inline(never)]
    fn xdp_use_helper_basic(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let context = ptr::from_ref(context);
        let mut mtu_len: u32 = 0;
        if check(context, 0, &mut mtu_len, 0, 0) != 0 {
            return 0;
        }
        2
    }

    #[inline(never)]
    fn xdp_use_helper(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        global_user_mtu: &i32,
        global_user_ifindex: &u32,
        global_bpf_mtu_xdp: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context);
        let mut retval: i32 = 2;
        let mut mtu_len: u32 = 0;
        let mut ifindex: u32 = 0;
        let delta: i32 = 0;
        if *global_user_ifindex > 0 {
            ifindex = *global_user_ifindex;
        }
        'out: {
            if check(context, ifindex, &mut mtu_len, delta, 0) != 0 {
                retval = 0;
                break 'out;
            }
            if mtu_len != global_user_mtu.cast_unsigned() {
                retval = 1;
            }
        }
        *global_bpf_mtu_xdp = mtu_len;
        i64::from(retval).cast_unsigned()
    }

    #[inline(never)]
    fn xdp_exceed_mtu(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        global_user_mtu: &i32,
        global_user_ifindex: &u32,
        global_bpf_mtu_xdp: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context);
        let ifindex = *global_user_ifindex;
        let data_len = packet_len(packet);
        let mut retval: i32 = 0;
        let mut mtu_len: u32 = 0;
        let delta = global_user_mtu
            .cast_unsigned()
            .wrapping_sub(data_len.wrapping_sub(ETH_HLEN))
            .wrapping_add(1)
            .cast_signed();
        let err = low32(
            check(context, ifindex, &mut mtu_len, delta, 0).cast_unsigned(),
        )
        .cast_signed();
        if err != 0 {
            retval = 2;
            if err != 1 {
                retval = 1;
            }
        }
        *global_bpf_mtu_xdp = mtu_len;
        i64::from(retval).cast_unsigned()
    }

    #[inline(never)]
    fn xdp_minus_delta(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        global_user_ifindex: &u32,
        global_bpf_mtu_xdp: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context);
        let mut retval: i32 = 2;
        let ifindex = *global_user_ifindex;
        let data_len = packet_len(packet);
        let mut mtu_len: u32 = 0;
        let delta = data_len
            .wrapping_sub(ETH_HLEN)
            .wrapping_add(1)
            .wrapping_neg()
            .cast_signed();
        if check(context, ifindex, &mut mtu_len, delta, 0) != 0 {
            retval = 0;
        }
        *global_bpf_mtu_xdp = mtu_len;
        i64::from(retval).cast_unsigned()
    }

    #[inline(never)]
    fn xdp_input_len(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        global_user_ifindex: &u32,
        global_bpf_mtu_xdp: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context);
        let mut retval: i32 = 2;
        let ifindex = *global_user_ifindex;
        let data_len = packet_len(packet);
        let mut mtu_len = data_len.wrapping_sub(ETH_HLEN);
        if check(context, ifindex, &mut mtu_len, 0, 0) != 0 {
            retval = 0;
        }
        *global_bpf_mtu_xdp = mtu_len;
        i64::from(retval).cast_unsigned()
    }

    #[inline(never)]
    fn xdp_input_len_exceed(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        global_user_mtu: &i32,
        global_user_ifindex: &u32,
        global_bpf_mtu_xdp: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context);
        let mut retval: i32 = 0;
        let ifindex = *global_user_ifindex;
        let mut mtu_len = global_user_mtu.cast_unsigned();
        mtu_len = mtu_len.wrapping_add(1);
        let err =
            low32(check(context, ifindex, &mut mtu_len, 0, 0).cast_unsigned())
                .cast_signed();
        if err == 1 {
            retval = 2;
        }
        *global_bpf_mtu_xdp = mtu_len;
        i64::from(retval).cast_unsigned()
    }

    #[inline(never)]
    fn tc_use_helper(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        global_user_mtu: &i32,
        global_bpf_mtu_tc: &mut u32,
    ) -> u64 {
        let mut retval: i32 = 0;
        let mut mtu_len: u32 = 0;
        let delta: i32 = 0;
        'out: {
            if check(ptr::from_ref(context), 0, &mut mtu_len, delta, 0) != 0 {
                retval = 2;
                break 'out;
            }
            if mtu_len != global_user_mtu.cast_unsigned() {
                retval = 7;
            }
        }
        *global_bpf_mtu_tc = mtu_len;
        i64::from(retval).cast_unsigned()
    }

    #[inline(never)]
    fn tc_exceed_mtu(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        global_user_mtu: &i32,
        global_user_ifindex: &u32,
        global_bpf_mtu_tc: &mut u32,
    ) -> u64 {
        let ifindex = *global_user_ifindex;
        let mut retval: i32 = 2;
        let skb_len = low32(load32(ptr::from_ref(context).cast::<u8>(), 0));
        let mut mtu_len: u32 = 0;
        let delta = global_user_mtu
            .cast_unsigned()
            .wrapping_sub(skb_len.wrapping_sub(ETH_HLEN))
            .wrapping_add(1)
            .cast_signed();
        let err = low32(
            check(ptr::from_ref(context), ifindex, &mut mtu_len, delta, 0)
                .cast_unsigned(),
        )
        .cast_signed();
        if err != 0 {
            retval = 0;
            if err != 1 {
                retval = 2;
            }
        }
        *global_bpf_mtu_tc = mtu_len;
        i64::from(retval).cast_unsigned()
    }

    #[inline(never)]
    fn tc_exceed_mtu_da(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        global_user_mtu: &i32,
        global_user_ifindex: &u32,
        global_bpf_mtu_tc: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context);
        let ifindex = *global_user_ifindex;
        let data_len = packet_len(packet);
        let mut retval: i32 = 2;
        let mut mtu_len: u32 = 0;
        let delta = global_user_mtu
            .cast_unsigned()
            .wrapping_sub(data_len.wrapping_sub(ETH_HLEN))
            .wrapping_add(1)
            .cast_signed();
        let err = low32(
            check(context, ifindex, &mut mtu_len, delta, 0).cast_unsigned(),
        )
        .cast_signed();
        if err != 0 {
            retval = 0;
            if err != 1 {
                retval = 2;
            }
        }
        *global_bpf_mtu_tc = mtu_len;
        i64::from(retval).cast_unsigned()
    }

    #[inline(never)]
    fn tc_minus_delta(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        global_user_ifindex: &u32,
        global_bpf_mtu_xdp: &mut u32,
    ) -> u64 {
        let mut retval: i32 = 0;
        let ifindex = *global_user_ifindex;
        let skb_len = low32(load32(ptr::from_ref(context).cast::<u8>(), 0));
        let mut mtu_len: u32 = 0;
        let delta = skb_len
            .wrapping_sub(ETH_HLEN)
            .wrapping_add(1)
            .wrapping_neg()
            .cast_signed();
        if check(ptr::from_ref(context), ifindex, &mut mtu_len, delta, 0) != 0 {
            retval = 2;
        }
        *global_bpf_mtu_xdp = mtu_len;
        i64::from(retval).cast_unsigned()
    }

    #[inline(never)]
    fn tc_input_len(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        global_user_mtu: &i32,
        global_user_ifindex: &u32,
        global_bpf_mtu_xdp: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context);
        let mut retval: i32 = 0;
        let ifindex = *global_user_ifindex;
        let mut mtu_len = global_user_mtu.cast_unsigned();
        if check(context, ifindex, &mut mtu_len, 0, 0) != 0 {
            retval = 2;
        }
        *global_bpf_mtu_xdp = mtu_len;
        i64::from(retval).cast_unsigned()
    }

    #[inline(never)]
    fn tc_input_len_exceed(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        global_user_mtu: &i32,
        global_user_ifindex: &u32,
        global_bpf_mtu_xdp: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context);
        let mut retval: i32 = 2;
        let ifindex = *global_user_ifindex;
        let mut mtu_len = global_user_mtu.cast_unsigned();
        mtu_len = mtu_len.wrapping_add(1);
        let err =
            low32(check(context, ifindex, &mut mtu_len, 0, 0).cast_unsigned())
                .cast_signed();
        if err == 1 {
            retval = 0;
        }
        *global_bpf_mtu_xdp = mtu_len;
        i64::from(retval).cast_unsigned()
    }

    #[inline(never)]
    fn tc_chk_segs_flag(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        global_user_ifindex: &u32,
    ) -> u64 {
        let context = ptr::from_ref(context);
        let mut mtu_len: u32 = 0;
        let err = low32(
            check(context, *global_user_ifindex, &mut mtu_len, 0, 1)
                .cast_unsigned(),
        )
        .cast_signed();
        if err == -22 { 0 } else { 2 }
    }

    holds!(
        xdp_use_helper_basic,
        xdp_use_helper,
        xdp_input_len_exceed,
        tc_use_helper,
        tc_exceed_mtu,
        tc_minus_delta,
        tc_input_len,
        tc_input_len_exceed,
        tc_chk_segs_flag,
        => [LinuxSafe, XDP]
    );
    pending!(
        xdp_exceed_mtu,
        xdp_minus_delta,
        xdp_input_len,
        tc_exceed_mtu_da,
        => [LinuxSafe, XDP]
    );
};

/// `progs/netns_cookie_prog.c:34` to `:101`: the `sockops` program returns
/// 1 where `family` (20) differs from `AF_INET6` (10) or `sk` (184) stands
/// null, stores the low half of `bpf_get_netns_cookie(ctx)` into the socket
/// storage `sockops_netns_cookies` it creates (`BPF_SK_STORAGE_GET_F_CREATE`
/// 1) at `BPF_SOCK_OPS_TCP_CONNECT_CB` (3), returning 1 at a null storage,
/// and updates `sock_map` at the key 0 with `BPF_NOEXIST` at
/// `BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB` (4), returning 1; the `sk_msg`
/// program does the same on `msg->family` (16), `msg->sk` (72) and
/// `sk_msg_netns_cookies`; the `tcx/ingress` and `cgroup_skb/ingress`
/// programs store `bpf_get_netns_cookie(NULL)` and the cookie of their
/// context into their two globals and return `TCX_PASS` (0) and `SK_PASS`
/// (1). `prog_tests/netns_cookie.c` states `ASSERT_OK_PTR(skel,
/// "skel_open")` on `netns_cookie_prog__open_and_load`: the kernel loads the
/// four programs.
const _: () = {
    static SOCKOPS_NETNS_COOKIES: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 4, 0, BPF_F_NO_PREALLOC);
    static SOCK_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 8, 2, 0);
    static SK_MSG_NETNS_COOKIES: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 4, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn get_netns_cookie_sockops(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u64 {
        let sockops_netns_cookies = &raw const SOCKOPS_NETNS_COOKIES;
        let sock_map = &raw const SOCK_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<Socket>(load64(ctx, 184));
        let key: u32 = 0;
        if load32(ctx, 20) != 10 {
            return bounded(1, 0, 1);
        }
        if sk.is_null() {
            return bounded(1, 0, 1);
        }
        match load32(ctx, 0) {
            3 => {
                let cookie = bpf_sk_storage_get(
                    sockops_netns_cookies,
                    sk.cast(),
                    ptr::null_mut(),
                    1,
                );
                if cookie.is_null() {
                    return bounded(1, 0, 1);
                }
                store32(cookie, 0, bpf_get_netns_cookie(ctx));
            }
            4 => {
                bpf_sock_map_update(
                    ctx,
                    sock_map,
                    ptr::from_ref(&key).cast(),
                    1,
                );
            }
            _ => {}
        }
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn get_netns_cookie_sk_msg(
        msg: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
        let sk_msg_netns_cookies = &raw const SK_MSG_NETNS_COOKIES;
        let ctx = ptr::from_ref(msg).cast::<u8>();
        let sk = kernel_pointer::<Socket>(load64(ctx, 72));
        if load32(ctx, 16) != 10 {
            return 1;
        }
        if sk.is_null() {
            return 1;
        }
        let cookie = bpf_sk_storage_get(
            sk_msg_netns_cookies,
            sk.cast(),
            ptr::null_mut(),
            1,
        );
        if cookie.is_null() {
            return 1;
        }
        store32(cookie, 0, bpf_get_netns_cookie(ctx));
        1
    }

    #[inline(never)]
    fn get_netns_cookie_tcx(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
        tcx_init_netns_cookie: &mut i32,
        tcx_netns_cookie: &mut i32,
    ) -> u64 {
        *tcx_init_netns_cookie =
            low32(bpf_get_netns_cookie(ptr::null())).cast_signed();
        *tcx_netns_cookie =
            low32(bpf_get_netns_cookie(ptr::from_ref(skb).cast::<u8>()))
                .cast_signed();
        0
    }

    #[inline(never)]
    fn get_netns_cookie_cgroup_skb(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
        cgroup_skb_init_netns_cookie: &mut i32,
        cgroup_skb_netns_cookie: &mut i32,
    ) -> u64 {
        *cgroup_skb_init_netns_cookie =
            low32(bpf_get_netns_cookie(ptr::null())).cast_signed();
        *cgroup_skb_netns_cookie =
            low32(bpf_get_netns_cookie(ptr::from_ref(skb).cast::<u8>()))
                .cast_signed();
        bounded(1, 0, 1)
    }

    pending!(
        get_netns_cookie_sockops,
        get_netns_cookie_sk_msg,
        get_netns_cookie_tcx,
        get_netns_cookie_cgroup_skb,
        => [LinuxSafe, XDP]
    );
};

/// `progs/socket_cookie_prog.c:33`, `:52` and `:79`, `set_cookie`,
/// `update_cookie_sockops` and `update_cookie_tracing`: the value of the
/// socket storage `socket_cookies` reads as the 16 bytes of `struct
/// socket_cookie` (`cookie_key` 0, `cookie_value` 8). The `cgroup/connect6`
/// program returns 1 where `family` (28) or `user_family` (0) of `struct
/// bpf_sock_addr` (72 bytes) differs from `AF_INET6` (10), creates the
/// storage of `ctx->sk` (64), returning 1 at a null answer, writes `0xF`
/// into `cookie_value` and `bpf_get_socket_cookie(ctx)` into `cookie_key`,
/// returning 1; the `sockops` program returns 1 where `family` (20)
/// differs from `AF_INET6`, `op` (0) from `BPF_SOCK_OPS_TCP_CONNECT_CB` (3)
/// or `sk` (184) stands null, where the storage of `sk` answers null or its
/// `cookie_key` differs from `bpf_get_socket_cookie(ctx)`, and otherwise
/// ors `local_port << 8` (68) into `cookie_value`, returning 1; the
/// `fexit/inet_stream_connect` program reads `uaddr->sa_family` (2 bytes of
/// `struct sockaddr`) and `sock->sk` (`struct socket`) through its BTF
/// pointer arguments, the 4 arguments and the `int` return slot of its
/// target forming its context, returns 0 for a family other than `AF_INET6`, at
/// a null storage of `sock->sk` and at a `cookie_key` other than the cookie of
/// `sock->sk`, and otherwise ors `0xF0` into `cookie_value`, returning 0.
/// `prog_tests/socket_cookie.c` states `ASSERT_OK_PTR(skel, "skel_open")` on
/// `socket_cookie_prog__open_and_load`: the kernel loads the three programs.
const _: () = {
    static SOCKET_COOKIES: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC);

    #[inline(always)]
    fn probe<T>(pointer: *const T, off: usize, size: u32) -> u64 {
        let mut word = 0_u64;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut word).cast(),
            u64::from(size),
            field_of(pointer, off),
        );
        word
    }

    #[inline(never)]
    fn set_cookie(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_CONNECT,
        >,
    ) -> u64 {
        let socket_cookies = &raw const SOCKET_COOKIES;
        let ctx = ptr::from_ref(context).cast::<u8>();
        if load32(ctx, 28) != 10 || load32(ctx, 0) != 10 {
            return bounded(1, 0, 1);
        }
        let sk = kernel_pointer::<Socket>(load64(ctx, 64));
        let p =
            bpf_sk_storage_get(socket_cookies, sk.cast(), ptr::null_mut(), 1);
        if p.is_null() {
            return bounded(1, 0, 1);
        }
        store32(p, 8, 0xF);
        store64(p, 0, bpf_get_socket_cookie(ctx));
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn update_cookie_sockops(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u64 {
        let socket_cookies = &raw const SOCKET_COOKIES;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<Socket>(load64(ctx, 184));
        if load32(ctx, 20) != 10 {
            return bounded(1, 0, 1);
        }
        if load32(ctx, 0) != 3 {
            return bounded(1, 0, 1);
        }
        if sk.is_null() {
            return bounded(1, 0, 1);
        }
        let p =
            bpf_sk_storage_get(socket_cookies, sk.cast(), ptr::null_mut(), 0);
        if p.is_null() {
            return bounded(1, 0, 1);
        }
        if load64(p, 0) != bpf_get_socket_cookie(ctx) {
            return bounded(1, 0, 1);
        }
        store32(p, 8, load32(p, 8) | (load32(ctx, 68) << 8));
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn update_cookie_tracing(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
    ) -> u64 {
        let socket_cookies = &raw const SOCKET_COOKIES;
        let sock = kernel_pointer::<kernel::Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let uaddr = kernel_pointer::<kernel::Sockaddr>(load64(
            ptr::from_ref(context).cast::<u8>(),
            8,
        ));
        if probe(uaddr, field!(Sockaddr, sa_family), 2) != 10 {
            return 0;
        }
        let sk: *const u8 = kernel_pointer(probe(sock, field!(Socket, sk), 8));
        let p =
            bpf_sk_storage_get(socket_cookies, sk.cast(), ptr::null_mut(), 0);
        if p.is_null() {
            return 0;
        }
        let sk: *const u8 = kernel_pointer(probe(sock, field!(Socket, sk), 8));
        if load64(p, 0) != bpf_get_socket_cookie(sk) {
            return 0;
        }
        store32(p, 8, load32(p, 8) | 0xF0);
        0
    }

    pending!(
        set_cookie,
        update_cookie_sockops,
        update_cookie_tracing,
        => [LinuxSafe, XDP]
    );
};

/// `progs/snprintf_btf_void.c:7` to `:24`, `dump_type` (`raw_tp/sys_enter`):
/// it prints the 256-byte `.bss` global `obj` as the type the global
/// `type_id` names (`struct btf_ptr` on the frame: `ptr` `obj`, `type_id`,
/// `flags` 0) into the 64-byte global `out` with `bpf_snprintf_btf` and
/// stores the answer into `ret`. `prog_tests/snprintf_btf.c` states
/// `ASSERT_OK_PTR(skel, "skel_open_and_load")`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn dump_type(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        type_id: &u32,
        obj: &[u8; 256],
        out: &mut [u8; 64],
        ret: &mut i64,
    ) -> u64 {
        let mut btf_ptr = [0_u64; 2];
        btf_ptr[0] = address(obj.as_ptr());
        btf_ptr[1] = u64::from(*type_id);
        *ret = bpf_snprintf_btf(
            out.as_mut_ptr(),
            64,
            btf_ptr.as_ptr().cast(),
            16,
            0,
        )
        .cast_signed();
        0
    }

    pending!(dump_type => [LinuxSafe, XDP]);
};

/// `progs/cgroup_storage.c:7` to `:67`: `bpf_prog` (`cgroup_skb/egress`)
/// adds 1 to the 8-byte value `bpf_get_local_storage(&cgroup_storage, 0)`
/// answers, which the kernel holds non-null, and returns its low bit;
/// `trigger_oob` (`cgroup/sock_create`) writes `0x12345678` into the 4-byte
/// value of `cgroup_storage_oob` past a null check and hands that value to
/// `bpf_map_update_elem` of the per-CPU LRU hash `lru_map` (4-byte values)
/// with `BPF_ANY`, returning 1. `prog_tests/cgroup_storage.c` states
/// `ASSERT_OK_PTR(skel, "load program")` on `cgroup_storage__open_and_load`:
/// the kernel loads both programs.
const _: () = {
    static CGROUP_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGROUP_STORAGE, 16, 8, 0, 0);
    static CGROUP_STORAGE_OOB: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGROUP_STORAGE, 16, 4, 0, 0);
    static LRU_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_PERCPU_HASH, 4, 4, 1, 0);

    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    #[inline(never)]
    fn bpf_prog(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        _skb: *const u8,
    ) -> u64 {
        let cgroup_storage = &raw const CGROUP_STORAGE;
        let counter = bpf_get_local_storage(cgroup_storage, 0);
        // SAFETY: the kernel answers the 8-byte storage of the cgroup.
        unsafe { AtomicU64::from_ptr(counter.cast()) }.fetch_add(1, Relaxed);
        bounded(load64(counter, 0) & 1, 0, 3)
    }

    #[inline(never)]
    fn trigger_oob(
        _context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET_SOCK_CREATE,
        >,
        _sk: *const u8,
    ) -> u64 {
        let cgroup_storage_oob = &raw const CGROUP_STORAGE_OOB;
        let lru_map = &raw const LRU_MAP;
        let key: u32 = 0;
        let value: u32 = 0x12345678;
        let cgroup_val = bpf_get_local_storage(cgroup_storage_oob, 0);
        if cgroup_val.is_null() {
            return bounded(0, 0, 1);
        }
        store32(cgroup_val, 0, u64::from(value));
        bpf_map_update_elem(
            lru_map,
            (&raw const key).cast(),
            cgroup_val.cast_const(),
            0,
        );
        bounded(1, 0, 1)
    }

    holds!(bpf_prog, trigger_oob, => [LinuxSafe, XDP]);
};

/// `progs/cg_storage_multi_egress_only.c`, `progs/cg_storage_multi_isolated.c`
/// and `progs/cg_storage_multi_shared.c` with `progs/cg_storage_multi.h`: the
/// `cgroup_skb` programs add 1 to `egress_pkts` (0) or `ingress_pkts` (4) of
/// the 8-byte `struct cgroup_value` `bpf_get_local_storage(&cgroup_storage, 0)`
/// answers and to the global `invocations`, and return 1, `cgroup_storage` the
/// `BPF_MAP_TYPE_CGROUP_STORAGE` of the object under the 16-byte `struct
/// bpf_cgroup_storage_key` (`progs/cg_storage_multi_egress_only.c`,
/// `progs/cg_storage_multi_isolated.c`) or the 8-byte `__u64`
/// (`progs/cg_storage_multi_shared.c`), the first argument of each block:
/// `egress` of the first object, and `egress1`, `egress2` (egress) and
/// `ingress` of each of the other two. `prog_tests/cg_storage_multi.c` states
/// `CHECK(!obj, "skel-load", "errno %d", errno)` on each `__open_and_load`: the
/// kernel loads the seven programs.
#[rustc_macro_transparency = "semiopaque"]
macro cg_storage_multi(
    $key_size:literal;
    $($name:ident @ $attach:ident: $field:literal;)+
) {
    const _: () = {
        use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

        static CGROUP_STORAGE: BpfMap =
            BpfMap::new(BPF_MAP_TYPE_CGROUP_STORAGE, $key_size, 8, 0, 0);

        $(
            #[inline(never)]
            fn $name(
                _skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, $attach>,
                invocations: &mut u32,
            ) -> u64 {
                let cgroup_storage = &raw const CGROUP_STORAGE;
                let ptr_cg_storage = bpf_get_local_storage(cgroup_storage, 0);
                // SAFETY: the kernel answers the 8-byte storage of the
                // cgroup, and the second atomic adds to the 4 bytes of the
                // global.
                unsafe {
                    AtomicU32::from_ptr(ptr_cg_storage.wrapping_add($field).cast())
                        .fetch_add(1, Relaxed);
                    AtomicU32::from_ptr(ptr::from_mut(invocations)).fetch_add(1, Relaxed);
                }
                bounded(1, 0, 3)
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    };
}

cg_storage_multi!(16; egress @ BPF_CGROUP_INET_EGRESS: 0;);
cg_storage_multi!(
    16;
    egress1 @ BPF_CGROUP_INET_EGRESS: 0;
    egress2 @ BPF_CGROUP_INET_EGRESS: 0;
    ingress @ BPF_CGROUP_INET_INGRESS: 4;
);
cg_storage_multi!(
    8;
    egress1 @ BPF_CGROUP_INET_EGRESS: 0;
    egress2 @ BPF_CGROUP_INET_EGRESS: 0;
    ingress @ BPF_CGROUP_INET_INGRESS: 4;
);

/// `progs/ringbuf_bench.c:8` to `:72` at the default settings of
/// `benchs/bench_ringbufs.c` (`batch_cnt` 500, `use_output`,
/// `bench_producer` and `wakeup_data_size` 0): `bench_ringbuf` (`fentry/`
/// `sys_getpgid`) reserves 8 bytes of `ringbuf` 500 times, adding 1 to
/// `dropped` at a null answer and otherwise writing `sample_val` and
/// submitting the sample with the flags `get_flags` answers (0 where
/// `wakeup_data_size` reads 0). `benchs/bench_ringbufs.c` states
/// `fprintf(stderr, "failed to load skeleton\n")` and `exit(1)` past a
/// failing `ringbuf_bench__load`: the kernel loads the program.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 0, 0);

    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    const BATCH_CNT: i32 = 500;
    const USE_OUTPUT: i64 = 0;
    const BENCH_PRODUCER: bool = false;
    const WAKEUP_DATA_SIZE: i64 = 0;

    #[inline(always)]
    fn add_one(global: &mut i64) {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicI64::from_ptr(ptr::from_mut(global)) }
            .fetch_add(1, Relaxed);
    }

    #[inline(always)]
    fn get_flags(ringbuf: &'static BpfMap) -> u64 {
        if BENCH_PRODUCER {
            return 1;
        }
        if WAKEUP_DATA_SIZE == 0 {
            return 0;
        }
        let sz = bpf_ringbuf_query(ringbuf, 0).cast_signed();
        if sz >= WAKEUP_DATA_SIZE { 2 } else { 1 }
    }

    #[inline(never)]
    fn bench_ringbuf(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        sample_val: &i64,
        dropped: &mut i64,
        hits: &mut i64,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        if USE_OUTPUT == 0 {
            let mut i: i32 = 0;
            while i < BATCH_CNT {
                let sample = bpf_ringbuf_reserve(ringbuf, 8, 0);
                if sample.is_null() {
                    add_one(dropped);
                } else {
                    store64(sample, 0, sample_val.cast_unsigned());
                    let flags = get_flags(&RINGBUF);
                    bpf_ringbuf_submit(sample, flags);
                    if BENCH_PRODUCER {
                        add_one(hits);
                    }
                }
                i += 1;
            }
        } else {
            let mut i: i32 = 0;
            while i < BATCH_CNT {
                let flags = get_flags(&RINGBUF);
                if bpf_ringbuf_output(
                    ringbuf,
                    ptr::from_ref(sample_val).cast(),
                    8,
                    flags,
                )
                .cast_signed()
                    != 0
                {
                    add_one(dropped);
                } else if BENCH_PRODUCER {
                    add_one(hits);
                }
                i += 1;
            }
        }
        0
    }

    pending!(bench_ringbuf => [LinuxSafe, XDP]);
};

/// `progs/perfbuf_bench.c:8` to `:33` at the default `batch_cnt` 500 of
/// `benchs/bench_ringbufs.c`: `bench_perfbuf` (`fentry/` `sys_getpgid`)
/// writes the 8 bytes of `sample_val` into `perfbuf` with
/// `BPF_F_CURRENT_CPU` 500 times, adding 1 to `dropped` at a nonzero
/// answer. `benchs/bench_ringbufs.c` states `exit(1)` past a failing
/// `perfbuf_bench__load`: the kernel loads the program.
const _: () = {
    static PERFBUF: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 0, 0);

    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    const BATCH_CNT: i32 = 500;

    #[inline(never)]
    fn bench_perfbuf(
        ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        sample_val: &i64,
        dropped: &mut i64,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let perfbuf = &raw const PERFBUF;
        let mut i: i32 = 0;
        while i < BATCH_CNT {
            if bpf_perf_event_output(
                ctx,
                perfbuf,
                0xffffffff,
                ptr::from_ref(sample_val).cast(),
                8,
            )
            .cast_signed()
                != 0
            {
                // SAFETY: the atomic adds to the 8 bytes of the global.
                unsafe { AtomicI64::from_ptr(ptr::from_mut(dropped)) }
                    .fetch_add(1, Relaxed);
            }
            i += 1;
        }
        0
    }

    holds!(bench_perfbuf => [LinuxSafe, XDP]);
};

/// `progs/strncmp_bench.c:8` to `:53` at the default `cmp_str_len` 32 of
/// `benchs/bench_strncmp.c`, the `.rodata` string `target` and the `.bss`
/// string `str` (`STRNCMP_STR_SZ` 4096 bytes each), the bench writing `'1' +
/// random() % 9` into each of the first 4095 bytes of `target` and a zero
/// into the last before the load, the bytes the frozen `.rodata` holds and
/// the static `TARGET` spells with `random()` at zero: `strncmp_no_helper`
/// compares the first `cmp_str_len + 1` bytes byte by byte
/// (`local_strncmp`, stopping at a difference or a NUL of `str`) and
/// `strncmp_helper` with `bpf_strncmp`, each adding 1 to `hits` where `str`
/// sorts first. `benchs/bench_strncmp.c` states `fprintf(stderr, "failed to
/// load skeleton\n")` and `exit(1)` past a failing `strncmp_bench__load`:
/// the kernel loads both programs.
const _: () = {
    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    const CMP_STR_LEN: u32 = 32;

    static TARGET: [u8; 4096] = {
        let mut target = [b'1'; 4096];
        target[4095] = 0;
        target
    };

    #[inline(always)]
    fn local_strncmp(s1: &[u8; 4096], sz: u32, s2: &[u8; 4096]) -> i32 {
        let mut ret: i32 = 0;
        let mut i: u32 = 0;
        while i < sz {
            let index = offset(u64::from(i));
            ret = i32::from(s1[index]).wrapping_sub(i32::from(s2[index]));
            if ret != 0 || s1[index] == 0 {
                break;
            }
            i += 1;
        }
        ret
    }

    #[inline(always)]
    fn add_one(hits: &mut i64) {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicI64::from_ptr(ptr::from_mut(hits)) }
            .fetch_add(1, Relaxed);
    }

    #[inline(never)]
    fn strncmp_no_helper(
        _ctx: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        str: &[u8; 4096],
        hits: &mut i64,
    ) -> u64 {
        if local_strncmp(str, CMP_STR_LEN + 1, &TARGET) < 0 {
            add_one(hits);
        }
        0
    }

    #[inline(never)]
    fn strncmp_helper(
        _ctx: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        str: &[u8; 4096],
        hits: &mut i64,
    ) -> u64 {
        if bpf_strncmp(
            str.as_ptr(),
            u64::from(CMP_STR_LEN + 1),
            TARGET.as_ptr(),
        )
        .cast_signed()
            < 0
        {
            add_one(hits);
        }
        0
    }

    holds!(strncmp_helper => [LinuxSafe, XDP]);
    pending!(strncmp_no_helper => [LinuxSafe, XDP]);
};

/// `progs/netif_receive_skb.c:9` to `:196` with `progs/btf_ptr.h`,
/// `trace_netif_receive_skb`: a `tp_btf/netif_receive_skb` program that
/// looks up the 2048-byte value of `strdata` (per-CPU array, `STRSIZE`),
/// returning 0 at null, prints the `skb` through `bpf_snprintf_btf` with the
/// 16-byte `struct btf_ptr` (`ptr` 0, `type_id` 8, `flags` 12) six times,
/// counting `num_subtests` and `ran_subtests`, sets `ret` to `-ERANGE` (-34)
/// where a null `ptr` prints, and runs the 52 `TEST_BTF` and `TEST_BTF_C`
/// cases: each adds 1 to `num_subtests`, stops at a negative `ret`, adds 1 to
/// `ran_subtests`, points a static `struct btf_ptr` at its static object,
/// sets `ret` to `-EINVAL` (-22) for a zero type id, prints the object with
/// its flags and `BTF_F_COMPACT` (1) (`BTF_F_NONAME` 2, `BTF_F_PTR_RAW` 4,
/// `BTF_F_ZERO` 8), stops at a nonzero answer, and compares the 2048-byte
/// string with its 256-byte expected string (`EXPECTED_STRSIZE`) through
/// `__strncmp`, setting `ret` to `-EBADMSG` (-74) past two `bpf_printk` at a
/// mismatch. Each case reads as a row of its object size, flags, expected
/// string and the fields of its object (`struct btf_enum`: `name_off` 0,
/// `val` 4; `struct bpf_prog_info`: `name` 64 of 232 bytes; `struct
/// __sk_buff`: `cb` 48 of 192 bytes; `struct bpf_insn`: `code` 0, the
/// registers 1, `off` 2, `imm` 4), and the type ids
/// `bpf_core_type_id_kernel` writes as an argument. `prog_tests/snprintf_btf.c`
/// states `CHECK(err, "skel_load")` on `netif_receive_skb__load`: the kernel
/// loads the program.
const _: () = {
    const INT: usize = 0;
    const CHAR: usize = 1;
    const UINT64_T: usize = 2;
    const U64: usize = 3;
    const ATOMIC_T: usize = 4;
    const BPF_CMD: usize = 5;
    const BTF_ENUM: usize = 6;
    const LIST_HEAD: usize = 7;
    const BPF_PROG_INFO: usize = 8;
    const UAPI_SK_BUFF: usize = 9;
    const BPF_INSN: usize = 10;
    const SK_BUFF: usize = 11;

    #[repr(C)]
    struct Bss {
        ret: i64,
        num_subtests: i32,
        ran_subtests: i32,
        skip: bool,
    }

    const fn object<const N: usize>(fields: &[(usize, usize, i64)]) -> [u8; N] {
        let mut data = [0_u8; N];
        let mut f = 0;
        while f < fields.len() {
            let (off, width, value) = fields[f];
            let bytes = value.to_le_bytes();
            let mut i = 0;
            while i < width {
                data[off + i] = bytes[i];
                i += 1;
            }
            f += 1;
        }
        data
    }

    const fn expected(text: &[u8]) -> [u8; 256] {
        let mut data = [0_u8; 256];
        let mut i = 0;
        while i < text.len() {
            data[i] = text[i];
            i += 1;
        }
        data
    }

    #[inline(always)]
    fn __strncmp(m1: *const u8, m2: *const u8, len: usize) -> i32 {
        let mut delta: i32 = 0;
        let mut i: usize = 0;
        while i < len {
            let a = low8(load8(m1, i.cast_signed()));
            let b = low8(load8(m2, i.cast_signed()));
            delta = i32::from(a) - i32::from(b);
            if delta != 0 || a == 0 || b == 0 {
                break;
            }
            i += 1;
        }
        delta
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro test_btf(
        $str:ident, $bss:ident, $type_ids:ident;
        $($ty:ident $size:literal $flags:literal $text:literal [$(($off:literal, $width:literal, $value:literal)),*];)+
    ) {
        $(
            'test: {
                static DATA: [u8; $size] = object::<$size>(&[$(($off, $width, $value)),*]);
                static EXPECTED: [u8; 256] = expected($text);
                static mut PTR: [u64; 2] = [0; 2];
                $bss.num_subtests = $bss.num_subtests.wrapping_add(1);
                if $bss.ret < 0 {
                    break 'test;
                }
                $bss.ran_subtests = $bss.ran_subtests.wrapping_add(1);
                let p = (&raw mut PTR).cast::<u8>();
                store64(p, 0, address(&raw const DATA));
                store32(p, 8, u64::from($type_ids[$ty]));
                if load32(p, 8) == 0 {
                    $bss.ret = -22;
                    break 'test;
                }
                $bss.ret = bpf_snprintf_btf($str, 2048, p, 16, $flags | 1).cast_signed();
                if $bss.ret != 0 {
                    break 'test;
                }
                let cmp = __strncmp($str, EXPECTED.as_ptr(), 256);
                if cmp != 0 {
                    let got = *b"(%d) got %s\0";
                    bpf_trace_printk(got.as_ptr(), 12);
                    let want = *b"(%d) expected %s\0";
                    bpf_trace_printk(want.as_ptr(), 17);
                    $bss.ret = -74;
                    break 'test;
                }
            }
        )+
    }

    #[inline(never)]
    fn trace_netif_receive_skb(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        strdata: Option<&mut [u8; 2048]>,
        type_ids: [u32; 12],
        bss: &mut Bss,
    ) -> u64 {
        let skb = trusted_argument::<kernel::SkBuff>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr()
        .cast::<u8>();
        static mut P: [u64; 2] = [0; 2];
        let Some(strdata) = strdata else {
            return 0;
        };
        let str = strdata.as_mut_ptr();
        let p = (&raw mut P).cast::<u8>();
        store32(p, 8, u64::from(type_ids[SK_BUFF]));
        store64(p, 0, address(skb));
        let mut i = 0;
        while i < 6 {
            bss.num_subtests = bss.num_subtests.wrapping_add(1);
            bss.ret = bpf_snprintf_btf(str, 2048, p, 16, 0).cast_signed();
            if bss.ret < 0 {
                let fmt = *b"returned %d when writing skb\0";
                bpf_trace_printk(fmt.as_ptr(), 29);
            }
            bss.ran_subtests = bss.ran_subtests.wrapping_add(1);
            i += 1;
        }
        store64(p, 0, 0);
        let ret = bpf_snprintf_btf(str, 2048, p, 16, 0).cast_signed();
        if ret >= 0 {
            let fmt = *b"printing %llx should generate error, got (%d)\0";
            bpf_trace_printk(fmt.as_ptr(), 46);
            bss.ret = -34;
        }
        test_btf!(
            str, bss, type_ids;
            INT 4 0 b"(int)1234" [(0, 4, 1234)];
            INT 4 2 b"1234" [(0, 4, 1234)];
            INT 4 0 b"(int)0" [];
            INT 4 2 b"0" [];
            INT 4 8 b"(int)0" [];
            INT 4 10 b"0" [];
            INT 4 0 b"(int)-4567" [(0, 4, -4567)];
            INT 4 2 b"-4567" [(0, 4, -4567)];
            CHAR 1 0 b"(char)100" [(0, 1, 100)];
            CHAR 1 2 b"100" [(0, 1, 100)];
            CHAR 1 0 b"(char)0" [];
            CHAR 1 2 b"0" [];
            CHAR 1 8 b"(char)0" [];
            CHAR 1 10 b"0" [];
            UINT64_T 8 0 b"(uint64_t)100" [(0, 8, 100)];
            U64 8 2 b"1" [(0, 8, 1)];
            U64 8 0 b"(u64)0" [];
            U64 8 2 b"0" [];
            U64 8 8 b"(u64)0" [];
            U64 8 10 b"0" [];
            ATOMIC_T 4 0 b"(atomic_t){.counter = (int)1,}" [(0, 4, 1)];
            ATOMIC_T 4 2 b"{1,}" [(0, 4, 1)];
            ATOMIC_T 4 0 b"(atomic_t){}" [];
            ATOMIC_T 4 2 b"{}" [];
            ATOMIC_T 4 8 b"(atomic_t){.counter = (int)0,}" [];
            ATOMIC_T 4 10 b"{0,}" [];
            BPF_CMD 4 0 b"(enum bpf_cmd)BPF_MAP_CREATE" [];
            BPF_CMD 4 0 b"(enum bpf_cmd)BPF_MAP_CREATE" [];
            BPF_CMD 4 2 b"BPF_MAP_CREATE" [];
            BPF_CMD 4 10 b"BPF_MAP_CREATE" [];
            BPF_CMD 4 8 b"(enum bpf_cmd)BPF_MAP_CREATE" [];
            BPF_CMD 4 10 b"BPF_MAP_CREATE" [];
            BPF_CMD 4 0 b"(enum bpf_cmd)2000" [(0, 4, 2000)];
            BPF_CMD 4 2 b"2000" [(0, 4, 2000)];
            BTF_ENUM 8 0 b"(struct btf_enum){.name_off = (__u32)3,.val = (__s32)-1,}" [(0, 4, 3), (4, 4, -1)];
            BTF_ENUM 8 2 b"{3,-1,}" [(0, 4, 3), (4, 4, -1)];
            BTF_ENUM 8 2 b"{-1,}" [(4, 4, -1)];
            BTF_ENUM 8 10 b"{0,-1,}" [(4, 4, -1)];
            BTF_ENUM 8 0 b"(struct btf_enum){}" [];
            BTF_ENUM 8 2 b"{}" [];
            BTF_ENUM 8 8 b"(struct btf_enum){.name_off = (__u32)0,.val = (__s32)0,}" [];
            LIST_HEAD 16 4 b"(struct list_head){.next = (struct list_head *)0x0000000000000001,}" [(0, 8, 1)];
            LIST_HEAD 16 4 b"(struct list_head){}" [];
            BPF_PROG_INFO 232 0 b"(struct bpf_prog_info){.name = (char[])['f','o','o',],}" [(64, 1, 102), (65, 1, 111), (66, 1, 111)];
            BPF_PROG_INFO 232 2 b"{['f','o','o',],}" [(64, 1, 102), (65, 1, 111), (66, 1, 111)];
            BPF_PROG_INFO 232 0 b"(struct bpf_prog_info){}" [(65, 1, 102), (66, 1, 111), (67, 1, 111)];
            BPF_PROG_INFO 232 0 b"(struct bpf_prog_info){.name = (char[])[1,2,3,],}" [(64, 1, 1), (65, 1, 2), (66, 1, 3)];
            UAPI_SK_BUFF 192 0 b"(struct __sk_buff){.cb = (__u32[])[1,2,3,4,5,],}" [(48, 4, 1), (52, 4, 2), (56, 4, 3), (60, 4, 4), (64, 4, 5)];
            UAPI_SK_BUFF 192 2 b"{[1,2,3,4,5,],}" [(48, 4, 1), (52, 4, 2), (56, 4, 3), (60, 4, 4), (64, 4, 5)];
            UAPI_SK_BUFF 192 0 b"(struct __sk_buff){.cb = (__u32[])[1,],}" [(56, 4, 1)];
            BPF_INSN 8 0 b"(struct bpf_insn){.code = (__u8)1,.dst_reg = (__u8)0x2,.src_reg = (__u8)0x3,.off = (__s16)4,.imm = (__s32)5,}" [(0, 1, 1), (1, 1, 0x32), (2, 2, 4), (4, 4, 5)];
            BPF_INSN 8 2 b"{1,0x2,0x3,4,5,}" [(0, 1, 1), (1, 1, 0x32), (2, 2, 4), (4, 4, 5)];
        );
        0
    }

    pending!(trace_netif_receive_skb => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/helpers/call.data`, `call-memfrob.data`, `call-save.data`
/// and `extensions/call_unwind.data`: `mov %r1, 1` to `mov %r5, 5; call 0`,
/// `gather_bytes` of the five bytes (`-- result 0x0102030405`); `mov %r6,
/// %r1; add %r1, 2; mov %r2, 4; call 1; ldxdw %r0, [%r6]; be64 %r0` over the
/// 8 bytes `01` to `08` of `-- mem`, `memfrob` on bytes 2 to 5 (`-- result
/// 0x102292e2f2c0708`); `r6` to `r9` set to `0x0001`, `0x0020`, `0x0300` and
/// `0x4000`, then helpers 1, 0, 2 and 3 each called with 1 in the argument
/// registers it rewrites (`r1` still the memory for `memfrob`), and the `or`
/// of `r6` to `r9` checked against `0x4321` after each (`-- result 0x4321`,
/// the four registers the calls keep); and `mov %r1, 0; call 5; mov %r0, 2`,
/// `unwind` answering 0, which ends the run with `r0` at 0 (`-- result 0x0`):
/// uBPF loads the four programs.
const _: () = {
    #[inline(never)]
    fn call() -> u64 {
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        gather_bytes(r1, r2, r3, r4, r5)
    }

    #[inline(never)]
    fn call_memfrob(mem: &mut [u8; 8]) -> u64 {
        let r6 = mem.as_mut_ptr();
        let mut r1 = r6;
        r1 = r1.wrapping_add(2);
        let r2: u64 = 4;
        memfrob(r1, r2);
        let mut r0 = load64(r6, 0);
        r0 = r0.swap_bytes();
        r0
    }

    #[inline(never)]
    fn call_save(mem: &mut [u8; 8]) -> u64 {
        let r6: u64 = 0x0001;
        let r7: u64 = 0x0020;
        let r8: u64 = 0x0300;
        let r9: u64 = 0x4000;
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x0001;
        memfrob(r1, r2);
        let r0 = r6 | r7 | r8 | r9;
        if r0 != 0x4321 {
            return r0;
        }
        gather_bytes(0x0001, 0x0001, 0x0001, 0x0001, 0x0001);
        let r0 = r6 | r7 | r8 | r9;
        if r0 != 0x4321 {
            return r0;
        }
        trash_registers();
        let r0 = r6 | r7 | r8 | r9;
        if r0 != 0x4321 {
            return r0;
        }
        sqrti(0x0001);
        r6 | r7 | r8 | r9
    }

    #[inline(never)]
    fn call_unwind() -> u64 {
        let r1: u64 = 0;
        let r0 = unwind(r1);
        if r0 == 0 {
            return r0;
        }
        2
    }

    holds!(call, call_memfrob, call_save, call_unwind => [EBPF]);
};
