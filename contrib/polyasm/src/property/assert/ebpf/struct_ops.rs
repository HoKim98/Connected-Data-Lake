//! Struct ops: the programs a `struct_ops` map attaches as the operators
//! of a kernel struct, which the kernel checks against the member they
//! fill (its sleepable flag, its return type, the `__ref` arguments it hands
//! over, which the program releases or returns once and never carries into
//! a tail call or a global function), and around which the kernel writes
//! the prologue and epilogue of the struct (`gen_prologue`,
//! `gen_epilogue`), the program itself staying as the source spells it.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/dummy_st_ops_fail.c`: `test_unsupported_field_sleepable`.
//! - `progs/struct_ops_kptr_return_fail__invalid_scalar.c`:
//!   `kptr_return_fail__invalid_scalar`.
//! - `progs/struct_ops_kptr_return_fail__local_kptr.c`:
//!   `kptr_return_fail__local_kptr`.
//! - `progs/struct_ops_kptr_return_fail__nonzero_offset.c`:
//!   `kptr_return_fail__nonzero_offset`.
//! - `progs/struct_ops_kptr_return_fail__wrong_type.c`:
//!   `kptr_return_fail__wrong_type`.
//! - `progs/struct_ops_multi_args.c`: `test_refcounted_multi`.
//! - `progs/struct_ops_refcounted_fail__global_subprog.c`:
//!   `refcounted_fail__global_subprog`.
//! - `progs/struct_ops_refcounted_fail__ref_leak.c`:
//!   `refcounted_fail__ref_leak`.
//! - `progs/struct_ops_refcounted_fail__tail_call.c`:
//!   `refcounted_fail__tail_call`.
//! - `progs/bpf_qdisc_fail__untrusted_write.c`: `untrusted_write`.
//! - `progs/epilogue_exit.c`: `test_epilogue_exit`, `syscall_epilogue_exit0`,
//!   `syscall_epilogue_exit1`.
//! - `progs/pro_epilogue.c`: `test_prologue`, `test_epilogue`,
//!   `test_pro_epilogue`, `syscall_prologue`, `syscall_epilogue`,
//!   `syscall_pro_epilogue`.
//! - `progs/pro_epilogue_goto_start.c`: `test_prologue_goto_start`,
//!   `test_epilogue_goto_start`, `test_pro_epilogue_goto_start`,
//!   `syscall_prologue_goto_start`, `syscall_epilogue_goto_start`,
//!   `syscall_pro_epilogue_goto_start`.
//! - `progs/pro_epilogue_with_kfunc.c`: `test_kfunc_pro_epilogue`,
//!   `syscall_pro_epilogue`.
//! - `progs/bad_struct_ops.c` and `progs/bad_struct_ops2.c`, with the verdicts
//!   `prog_tests/bad_struct_ops.c` states on their loads: `test_1`
//!   (`invalid_prog_reuse`), `foo` (`unused_program`).
//! - `progs/struct_ops_arena_fail.c`, `progs/struct_ops_maybe_null_fail.c` and
//!   `progs/tcp_ca_untrusted_btf_write.c`, with the verdicts
//!   `prog_tests/test_struct_ops_arena.c`,
//!   `prog_tests/test_struct_ops_maybe_null.c` and `prog_tests/bpf_tcp_ca.c`
//!   state on their `__open_and_load`: `test_arena_no_arena`,
//!   `test_maybe_null_struct_ptr`, `untrusted_btf_write_init`.
//! - `progs/bpf_tcp_nogpl.c` and `progs/tcp_ca_unsupp_cong_op.c`, with the
//!   verdicts `prog_tests/bpf_tcp_ca.c` states on their `__open_and_load`:
//!   `nogpltcp_init`, `unsupp_cong_op_get_info`.
//! - `progs/struct_ops_maybe_null.c`, `progs/struct_ops_kptr_return.c` and
//!   `progs/struct_ops_refcounted.c`, with the verdicts
//!   `prog_tests/test_struct_ops_maybe_null.c`,
//!   `prog_tests/test_struct_ops_kptr_return.c` and
//!   `prog_tests/test_struct_ops_refcounted.c` state: `test_maybe_null`,
//!   `kptr_return`, `refcounted`.
//! - `progs/struct_ops_autocreate.c` and `progs/struct_ops_autocreate2.c`, with
//!   the verdicts `prog_tests/struct_ops_autocreate.c` states on their loads:
//!   `test_1`, `foo`, and the load the loader ends (`cant_load_full_object`).
//! - `progs/struct_ops_forgotten_cb.c`, `progs/struct_ops_nulled_out_cb.c`,
//!   `progs/struct_ops_detach.c` and `progs/struct_ops_module.c`, with the
//!   verdicts `prog_tests/test_struct_ops_module.c` states on their loads:
//!   `test_1_forgotten` and its unreferenced load
//!   (`test_1_forgotten_unreferenced`); `test_1`, `test_2`, `test_3`,
//!   `test_2_v2` and the two loads the loader ends
//!   (`struct_ops_module_load_not_zeroed`,
//!   `struct_ops_module_load_not_zeroed_op`).
//! - `progs/struct_ops_private_stack.c`,
//!   `progs/struct_ops_private_stack_fail.c` and
//!   `progs/struct_ops_private_stack_recur.c`, with the verdicts
//!   `prog_tests/struct_ops_private_stack.c` states on their loads: `test_1`
//!   and `test_2` of each.
//! - `progs/struct_ops_multi_pages.c`, with the verdict
//!   `prog_tests/test_struct_ops_multi_pages.c` states: `tramp_1` to
//!   `tramp_40`.
//! - `progs/struct_ops_id_ops_mapping1.c` and
//!   `progs/struct_ops_id_ops_mapping2.c`, with the verdicts
//!   `prog_tests/test_struct_ops_id_ops_mapping.c` states: `test_1`,
//!   `sys_enter`, `syscall_prog` of each.
//! - `progs/dummy_st_ops_success.c` and `progs/trace_dummy_st_ops.c`, with the
//!   verdicts `prog_tests/dummy_st_ops.c` states: `test_1`, `test_2`,
//!   `test_sleepable`, `fentry_test_1`.
//! - `progs/struct_ops_assoc.c`, `progs/struct_ops_assoc_reuse.c` and
//!   `progs/struct_ops_assoc_in_timer.c`, with the verdicts
//!   `prog_tests/test_struct_ops_assoc.c` states on their `__open_and_load`:
//!   `test_1_a`, `test_1_b`, `sys_enter_prog_a`, `sys_enter_prog_b`,
//!   `syscall_prog_a`, `syscall_prog_b`; `test_1_a`, `syscall_prog_a`,
//!   `syscall_prog_b`; `test_1`, `syscall_prog`.
//! - `progs/struct_ops_arena.c`, with the verdict
//!   `prog_tests/test_struct_ops_arena.c` states on its `__open_and_load`:
//!   `test_arena_cb`, `test_arena_nullable_cb`, `test_arena_stack_cb`,
//!   `test_arena_multislot_cb`, `trigger`.
//! - `progs/struct_ops_arena_attach.c`, with the verdicts
//!   `prog_tests/test_struct_ops_arena.c` states on its loads:
//!   `fentry_test_arena`, `fexit_test_arena`, `freplace_test_arena`.
//! - `progs/bpf_dctcp_release.c`, with the verdict `prog_tests/bpf_tcp_ca.c`
//!   states on its `__open_and_load` ("rel_setsockopt"): `dctcp_nouse_release`.
//! - `progs/tcp_ca_incompl_cong_ops.c`, `progs/tcp_ca_update.c` and
//!   `progs/tcp_ca_write_sk_pacing.c`, with the verdicts
//!   `prog_tests/bpf_tcp_ca.c` states: `incompl_cong_ops_ssthresh`,
//!   `incompl_cong_ops_undo_cwnd`; `ca_update_1_init`, `ca_update_2_init`,
//!   `ca_update_cong_control`, `ca_update_ssthresh`, `ca_update_undo_cwnd`;
//!   `write_sk_pacing_init`, `write_sk_pacing_cong_control`,
//!   `write_sk_pacing_ssthresh`, `write_sk_pacing_undo_cwnd`.
//! - `progs/tcp_ca_kfunc.c`, with the verdict `prog_tests/bpf_tcp_ca.c` states:
//!   `init`, `in_ack_event`, `cong_control`, `cong_avoid`, `sndbuf_expand`,
//!   `undo_cwnd`, `cwnd_event`, `cwnd_event_tx_start`, `ssthresh`,
//!   `min_tso_segs`, `set_state`, `pkts_acked`.
//! - `progs/bpf_cc_cubic.c`, `progs/bpf_dctcp.c` and `progs/bpf_cubic.c` with
//!   `progs/bpf_tracing_net.h`, with the verdicts `prog_tests/bpf_tcp_ca.c`
//!   states: `bpf_cubic_init`, `bpf_cubic_cwnd_event_tx_start`,
//!   `bpf_cubic_cong_control`, `bpf_cubic_recalc_ssthresh`, `bpf_cubic_state`,
//!   `bpf_cubic_acked`, `bpf_cubic_undo_cwnd`; `bpf_dctcp_init`,
//!   `bpf_dctcp_ssthresh`, `bpf_dctcp_update_alpha`, `bpf_dctcp_state`,
//!   `bpf_dctcp_cwnd_event`, `bpf_dctcp_cwnd_undo`, `bpf_dctcp_cong_avoid`;
//!   `bpf_cubic_init`, `bpf_cubic_cwnd_event_tx_start`, `bpf_cubic_cong_avoid`,
//!   `bpf_cubic_recalc_ssthresh`, `bpf_cubic_state`, `bpf_cubic_acked`,
//!   `bpf_cubic_undo_cwnd`.
//! - `progs/bpf_qdisc_fail__incompl_ops.c`, `progs/bpf_qdisc_fifo.c` and
//!   `progs/bpf_qdisc_fq.c` with `progs/bpf_qdisc_common.h`, with the verdicts
//!   `prog_tests/bpf_qdisc.c` states: `bpf_qdisc_test_enqueue`,
//!   `bpf_qdisc_test_dequeue`, `bpf_qdisc_test_reset`,
//!   `bpf_qdisc_test_destroy`; `bpf_fifo_enqueue`, `bpf_fifo_dequeue`,
//!   `bpf_fifo_init`, `bpf_fifo_reset`, `bpf_fifo_destroy`; `bpf_fq_enqueue`,
//!   `bpf_fq_dequeue`, `bpf_fq_reset`, `bpf_fq_init`, `bpf_fq_destroy`.
//! - `progs/bpf_smc.c`, with the verdict `prog_tests/test_bpf_smc.c` states:
//!   `bpf_smc_release`, `bpf_smc_switch_to_fallback`, `smc_run`,
//!   `bpf_smc_set_tcp_option_cond`, `bpf_smc_set_tcp_option`.
//! - outside `tools/testing/selftests/bpf`: the `struct binfmt_misc_ops`
//!   objects of `tools/testing/selftests/exec` (`bpf_interp.bpf.c`,
//!   `transparent.bpf.c`, `loader.bpf.c`, `interp_bind.bpf.c`,
//!   `nix_origin.bpf.c`), with the verdicts `binfmt_misc_bpf.c` states on their
//!   `bpf_object__load`: `bpf_interp_match`, `bpf_interp_load`;
//!   `transparent_match`, `transparent_load`; `loader_match`, `loader_load`;
//!   `interp_bind_match`, `interp_bind_load`; `nix_origin_match`,
//!   `nix_origin_load`; and the `struct hid_bpf_ops` object
//!   `tools/testing/selftests/hid/progs/hid.c`, with the verdicts
//!   `tools/testing/selftests/hid/hid_bpf.c` states on its `hid__load`: the 24
//!   programs `hid_first_event` to `hid_test_infinite_loop_input_report`.
//!
//! The programs a source marks `__auxiliary` stand outside the family. The
//! argument array of a `struct_ops` program reads as its
//! [`BpfRawTracepointArgs`] of `BPF_PROG_TYPE_STRUCT_OPS`, 8 bytes per
//! argument of the member, a pointer argument as the [`Trusted`] pointer
//! [`trusted_argument`] reads, and a `__ref` argument (the `struct
//! task_struct *task` of `test_refcounted` and `test_return_ref_kptr`, the
//! `skb` of a `Qdisc_ops` `enqueue`) as the [`Referenced`] object
//! [`referenced_argument`] reads, which the program hands on through
//! [`Referenced::into_raw`] to [`bpf_task_release`], `bpf_qdisc_skb_drop`, a
//! kptr exchange or the return of the member; an exit that still holds it
//! (`Unreleased reference id=1 alloc_insn=0`) stands as the program spells
//! it, an exit whose
//! `r0` the member's return type leaves out (`R0 is not a known value`,
//! `dereference of modified trusted_ptr_`), a tail call of a program that
//! takes one (`program with __ref argument cannot tail call`), a load of it
//! after its release (`Reference may already be released`), a store
//! through a plain BTF pointer the program walks to (`only read is
//! supported`) and a member the struct keeps closed or non-sleepable
//! (`attach to unsupported member`) read as [`ended`]; the exit of a member
//! returning a kptr reads as [`bounded`] with `[0, 0]` for a scalar.
//! `struct st_ops_args` holds `a`, 8 bytes at 0. The arguments of a
//! `tcp_congestion_ops`, `Qdisc_ops` or `smc_hs_ctrl` operator read as the
//! parameters of its body, a field load through a pointer the kernel types
//! by BTF as the probe load ([`probe32`]) at the offset of the x86-64 kernel
//! BTF, and a write to a field the struct admits (`snd_cwnd`,
//! `sk_pacing_rate`, `icsk_ca_priv`, `q.qlen`, `limit`, `tstamp`) as the
//! plain store; a `struct sk_buff *` an operator returns reads as its
//! address, and the private sections of a qdisc as `&mut` byte arrays.

use core::{
    mem::MaybeUninit,
    ptr,
    sync::atomic::{AtomicU32, Ordering::SeqCst},
};

use super::*;

/// `progs/dummy_st_ops_fail.c:12` to `:20` and
/// `progs/bpf_qdisc_fail__untrusted_write.c:10` to `:28`: a
/// `struct_ops.s/test_2` program filling `test_2` of `struct
/// bpf_dummy_ops`, a member that takes no sleepable program; and `next->limit
/// = 1000` through `sch->next_sched` of the `enqueue` operator of a `struct
/// Qdisc_ops`. `__failure __msg("attach to unsupported member test_2 of
/// struct bpf_dummy_ops")` and `__failure __msg("only read is
/// supported")`: the kernel ends both programs.
const _: () = {
    #[inline(never)]
    fn test_unsupported_field_sleepable(
        _context: &BpfRawTracepointArgs<5, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        ended()
    }

    #[inline(never)]
    fn untrusted_write(
        _context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended();
        0
    }

    breaks!(test_unsupported_field_sleepable, untrusted_write, => [LinuxSafe, XDP]);
};

/// `progs/struct_ops_kptr_return_fail__*.c`, the `test_return_ref_kptr`
/// member, which returns a `struct task_struct *` reference or 0, with
/// `task` its `__ref` argument and `cgrp` a trusted cgroup: `task` released
/// and the scalar 1 returned; `task` released and an allocated `struct
/// task_struct` returned; `&task->jobctl` returned; and the cgroup
/// `bpf_cgroup_acquire(cgrp)` answers returned past the release of `task`.
/// `SEC("struct_ops/test_return_ref_kptr") __failure` with `__msg("At
/// program exit the register R0 has smin=1 smax=1 should have been in [0,
/// 0]")`, `__msg("At program exit the register R0 is not a known value
/// (ptr_or_null_)")`, `__msg("dereference of modified trusted_ptr_ ptr R0
/// off={{[0-9]+}} disallowed")` and `__msg("At program exit the register R0
/// is not a known value (trusted_ptr_or_null_)")`: the kernel ends the four
/// exits.
const _: () = {
    #[allow(non_snake_case)]
    #[inline(never)]
    fn kptr_return_fail__invalid_scalar(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let task = referenced_argument::<kernel::TaskStruct>(context, 1);
        bpf_task_release(task);
        bounded(1, 0, 0)
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn kptr_return_fail__local_kptr(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        local_type_id: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let task = referenced_argument::<kernel::TaskStruct>(context, 1);
        bpf_task_release(task);
        let _t = bpf_obj_new(local_type_id);
        ended()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn kptr_return_fail__nonzero_offset(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let _task = referenced_argument::<kernel::TaskStruct>(context, 1);
        ended()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn kptr_return_fail__wrong_type(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let task = referenced_argument::<kernel::TaskStruct>(context, 1);
        let cgrp = trusted_argument::<kernel::Cgroup>(context, 2);
        let _ret = bpf_cgroup_acquire(cgrp.get());
        bpf_task_release(task);
        ended()
    }

    breaks!(
        kptr_return_fail__invalid_scalar,
        kptr_return_fail__local_kptr,
        kptr_return_fail__nonzero_offset,
        kptr_return_fail__wrong_type,
        => [LinuxSafe, XDP]
    );
};

/// `progs/struct_ops_multi_args.c:17` to `:26` and
/// `progs/struct_ops_refcounted_fail__*.c`, the `__ref` task of
/// `test_refcounted_multi` (`ctx[2]`) and of `test_refcounted` (`ctx[1]`):
/// released, then a tail call of slot 0 of `prog_array`, in both members;
/// released, then the global `subprog_release` handed `ctx`, which loads
/// `ctx[1]` and releases it again; and kept to the exit.
/// `SEC("struct_ops/...") __failure` with `__msg("program with __ref
/// argument cannot tail call")` twice, `__msg("invalid bpf_context access
/// off=8. Reference may already be released")` and `__msg("Unreleased
/// reference id=1 alloc_insn=0")`: the kernel ends the four programs.
const _: () = {
    static PROG_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn test_refcounted_multi(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let _prog_array = &raw const PROG_ARRAY;
        let context = ptr::from_ref(context).cast::<u8>();
        let refcounted_task =
            referenced_argument::<kernel::TaskStruct>(context, 2);
        bpf_task_release(refcounted_task);
        ended();
        0
    }

    #[inline(never)]
    fn subprog_release(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> i32 {
        ended();
        0
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn refcounted_fail__global_subprog(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let task = referenced_argument::<kernel::TaskStruct>(
            ptr::from_ref(context).cast::<u8>(),
            1,
        );
        bpf_task_release(task);
        i64::from(subprog_release(context)).cast_unsigned()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn refcounted_fail__ref_leak(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let _task = referenced_argument::<kernel::TaskStruct>(context, 1);
        0
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn refcounted_fail__tail_call(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let _prog_array = &raw const PROG_ARRAY;
        let task = referenced_argument::<kernel::TaskStruct>(
            ptr::from_ref(context).cast::<u8>(),
            1,
        );
        bpf_task_release(task);
        ended();
        0
    }

    breaks!(
        test_refcounted_multi,
        refcounted_fail__global_subprog,
        refcounted_fail__ref_leak,
        refcounted_fail__tail_call,
        => [LinuxSafe, XDP]
    );
};

/// `progs/epilogue_exit.c:42` to `:82`: the `test_epilogue` member loads
/// `args` from its argument array and `a` from `args`, then stores 0 into
/// `a` and returns 0 where `a` reads nonzero, and stores 1, returns 1 and
/// clears `r1` where it reads zero (the `__xlated` lines spell the epilogue
/// the kernel appends, `a += 10000` and `r0 = a * 2`); and two `syscall`
/// programs hand `args` with `a` 1 and 0 to
/// `bpf_kfunc_st_ops_test_epilogue`. `__success`, `__retval(20000)` and
/// `__retval(20002)`: the kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn test_epilogue_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let r1 = trusted_argument::<kernel::StOpsArgs>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr()
        .cast_mut()
        .cast::<u8>();
        let r2 = load64(r1, 0);
        let r3: u64 = 0;
        let r4: u64 = 1;
        if r2 != 0 {
            store64(r1, 0, r3);
            return 0;
        }
        store64(r1, 0, r4);
        let _r1: u64 = 0;
        1
    }

    #[inline(never)]
    fn syscall_epilogue_exit0(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut args: u64 = 1;
        i64::from(
            low32(bpf_kfunc_st_ops_test_epilogue((&raw mut args).cast()))
                .cast_signed(),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn syscall_epilogue_exit1(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut args: u64 = 0;
        i64::from(
            low32(bpf_kfunc_st_ops_test_epilogue((&raw mut args).cast()))
                .cast_signed(),
        )
        .cast_unsigned()
    }

    pending!(
        test_epilogue_exit,
        syscall_epilogue_exit0,
        syscall_epilogue_exit1,
        => [LinuxSafe, XDP]
    );
};

/// `progs/pro_epilogue.c:15` to `:154` and `progs/pro_epilogue_with_kfunc.c:15`
/// to `:74`, `test_kfunc_pro_epilogue`:
/// the members `test_prologue`, `test_epilogue` and `test_pro_epilogue`
/// load `args` from their argument array, call `bpf_kfunc_st_ops_inc10`
/// on it and return the static `subprog`, which adds 1 to `a` and returns
/// it (the `__xlated` lines spell the prologue, `a += 1000`, and the
/// epilogue, `a += 10000` and `r0 = a * 2`, the kernel writes around them,
/// with kfunc calls in the `_with_kfunc` form); and `syscall` programs hand
/// a zeroed `args` to `bpf_kfunc_st_ops_test_prologue`, `_epilogue` and
/// `_pro_epilogue`. `__success` and `__retval(1011)`, `__retval(20022)` and
/// `__retval(22022)`: the kernel loads the seven programs.
const _: () = {
    #[inline(never)]
    fn subprog(args: *mut u8) -> i32 {
        store64(args, 0, load64(args, 0).wrapping_add(1));
        low32(load64(args, 0)).cast_signed()
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro member($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>) -> u64 {
                let r1 = trusted_argument::<kernel::StOpsArgs>(
                    ptr::from_ref(context).cast::<u8>(),
                    0,
                )
                .as_ptr()
                .cast_mut()
                .cast::<u8>();
                let r6 = r1;
                bpf_kfunc_st_ops_inc10(r1);
                let r1 = r6;
                i64::from(subprog(r1)).cast_unsigned()
            }
        )+

        pending!($($name,)+ => [LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro run($($name:ident: $kfunc:ident;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
                sleepable();
                let mut args: u64 = 0;
                i64::from(low32($kfunc((&raw mut args).cast())).cast_signed())
                    .cast_unsigned()
            }
        )+

        pending!($($name,)+ => [LinuxSafe, XDP]);
    }

    member!(
        test_prologue,
        test_epilogue,
        test_pro_epilogue,
        test_kfunc_pro_epilogue
    );
    run!(
        syscall_prologue: bpf_kfunc_st_ops_test_prologue;
        syscall_epilogue: bpf_kfunc_st_ops_test_epilogue;
        syscall_pro_epilogue: bpf_kfunc_st_ops_test_pro_epilogue;
    );
};

/// `progs/pro_epilogue_with_kfunc.c:76` to `:81`, `syscall_pro_epilogue`:
/// a zeroed `args` handed to `bpf_kfunc_st_ops_test_pro_epilogue`.
/// `__retval(22022)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn syscall_pro_epilogue(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let mut args: u64 = 0;
        i64::from(
            low32(bpf_kfunc_st_ops_test_pro_epilogue((&raw mut args).cast()))
                .cast_signed(),
        )
        .cast_unsigned()
    }

    pending!(syscall_pro_epilogue => [LinuxSafe, XDP]);
};

/// `progs/pro_epilogue_goto_start.c:27` to `:149`: the members
/// `test_prologue_goto_start`, `test_epilogue_goto_start` and
/// `test_pro_epilogue_goto_start`, each the jumps `if r1 == 0 goto +5; if
/// r1 == 1 goto +2; r1 = 1; goto -3; r1 = 0; goto -6; r0 = 0; exit` on the
/// context pointer, which cross back to the first instruction the kernel
/// writes its prologue in front of (the `__xlated` lines); and `syscall`
/// programs handing a zeroed `args` to `bpf_kfunc_st_ops_test_prologue`,
/// `_epilogue` and `_pro_epilogue`. `__success` and `__retval(0)`,
/// `__retval(20000)` and `__retval(22000)`: the kernel loads the six programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro goto_start($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>) -> u64 {
                let mut r1 = address(ptr::from_ref(context).cast::<u8>());
                let mut pc = 0;
                loop {
                    match pc {
                        0 => pc = if r1 == 0 { 6 } else { 1 },
                        1 => pc = if r1 == 1 { 4 } else { 2 },
                        2 => {
                            r1 = 1;
                            pc = 3;
                        }
                        3 => pc = 1,
                        4 => {
                            r1 = 0;
                            pc = 5;
                        }
                        5 => pc = 0,
                        _ => return 0,
                    }
                }
            }
        )+

        pending!($($name,)+ => [LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro run($($name:ident: $kfunc:ident;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
                sleepable();
                let mut args: u64 = 0;
                i64::from(low32($kfunc((&raw mut args).cast())).cast_signed())
                    .cast_unsigned()
            }
        )+

        pending!($($name,)+ => [LinuxSafe, XDP]);
    }

    goto_start!(
        test_prologue_goto_start,
        test_epilogue_goto_start,
        test_pro_epilogue_goto_start
    );
    run!(
        syscall_prologue_goto_start: bpf_kfunc_st_ops_test_prologue;
        syscall_epilogue_goto_start: bpf_kfunc_st_ops_test_epilogue;
        syscall_pro_epilogue_goto_start: bpf_kfunc_st_ops_test_pro_epilogue;
    );
};

/// `progs/bad_struct_ops.c:10` to `:25` and `progs/bad_struct_ops2.c:13`:
/// `test_1` stands in the `test_1` member of `testmod_1` (`struct
/// bpf_testmod_ops`) and of `testmod_2` (`struct bpf_testmod_ops2`), beside
/// `test_2` in `testmod_1`; `foo` stands in no `struct_ops` map, so the
/// loader hands it to the kernel without the type and member it attaches
/// to. `prog_tests/bad_struct_ops.c` states `ASSERT_ERR(err,
/// "bad_struct_ops__load should fail")` with "struct_ops init_kern
/// testmod_2 func ptr test_1: invalid reuse of prog test_1", the loader
/// ending the object before its programs reach the kernel, and
/// `ASSERT_ERR(err, "bad_struct_ops2__load should fail")` with "prog 'foo':
/// failed to load": the loads of both objects end.
const _: () = {
    #[inline(never)]
    fn test_1(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn foo(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended()
    }

    breaks!(test_1, foo => [LinuxSafe, XDP]);
};

/// `progs/struct_ops_arena_fail.c`, `progs/struct_ops_maybe_null_fail.c`
/// and `progs/tcp_ca_untrusted_btf_write.c`: `test_arena_no_arena` stands in
/// the `test_arena` member of `struct bpf_testmod_ops3`, which takes an
/// arena pointer, in an object without an arena map, which the kernel ends
/// before it walks the program; `test_maybe_null_struct_ptr`, the
/// `test_maybe_null` member of `struct bpf_testmod_ops`, stores `task->tgid`
/// into the global `tgid` before any null check of `task`, which the member
/// passes as `__nullable` (`invalid mem access 'trusted_ptr_or_null_'`); and
/// `untrusted_btf_write_init`, the `init` member of `struct
/// tcp_congestion_ops`, stores 1 into `snd_cwnd` of the `struct tcp_sock`
/// that `bpf_rdonly_cast` answers for the address of a frame local (`only
/// read is supported`), the type id `bpf_core_type_id_kernel(struct
/// tcp_sock)` the loader writes an argument of the body.
/// `prog_tests/test_struct_ops_arena.c`, `prog_tests/
/// test_struct_ops_maybe_null.c` and `prog_tests/bpf_tcp_ca.c`
/// state `ASSERT_ERR_PTR` on `struct_ops_arena_fail__open_and_load`,
/// `struct_ops_module_fail__open_and_load` and
/// `tcp_ca_untrusted_btf_write__open_and_load`: the kernel ends the three
/// loads. The load before the null check and the store through the
/// untrusted pointer read as [`ended`].
const _: () = {
    #[inline(never)]
    fn test_arena_no_arena(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn test_maybe_null_struct_ptr(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn untrusted_btf_write_init(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        tcp_sock_id: u32,
    ) -> u64 {
        let v: i32 = 1;
        let p = bpf_rdonly_cast((&raw const v).cast(), 0);
        let _tp = bpf_rdonly_cast(p, u64::from(tcp_sock_id));
        ended();
        0
    }

    breaks!(
        test_arena_no_arena,
        test_maybe_null_struct_ptr,
        untrusted_btf_write_init,
        => [LinuxSafe, XDP]
    );
};

/// `progs/bpf_tcp_nogpl.c` and `progs/tcp_ca_unsupp_cong_op.c`:
/// `nogpltcp_init`, the empty `init` member of a `struct
/// tcp_congestion_ops` in an object of the license `"X"`; and
/// `unsupp_cong_op_get_info`, the `get_info` member returning 0, a member the
/// struct keeps closed to BPF programs. "invalid_license" and
/// "unsupp_cong_op" of `prog_tests/bpf_tcp_ca.c` state
/// `ASSERT_NULL(bpf_tcp_nogpl__open_and_load())` with "struct ops programs
/// must have a GPL compatible license" and
/// `ASSERT_NULL(tcp_ca_unsupp_cong_op__open_and_load())` with "attach to
/// unsupported member get_info": the kernel ends both loads before it walks
/// the programs.
const _: () = {
    #[inline(never)]
    fn nogpltcp_init(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn unsupp_cong_op_get_info(
        _context: &BpfRawTracepointArgs<4, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended()
    }

    breaks!(
        nogpltcp_init,
        unsupp_cong_op_get_info,
        => [LinuxSafe, XDP]
    );
};

/// `progs/struct_ops_maybe_null.c:8` to `:16`, `test_maybe_null`: a
/// `struct_ops/test_maybe_null` program that stores `task->tgid` into the
/// `.bss` `tgid` where its `task` argument, which the member marks nullable,
/// stands non-null. `prog_tests/test_struct_ops_maybe_null.c` states
/// `ASSERT_OK_PTR(skel, "struct_ops_module_open_and_load")`: the kernel
/// loads the program.
const _: () = {
    #[inline(never)]
    fn test_maybe_null(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        tgid: &mut i32,
    ) -> u64 {
        if let Some(task) = nullable_argument::<kernel::TaskStruct>(
            ptr::from_ref(context).cast::<u8>(),
            1,
        ) {
            *tgid = task.tgid;
        }
        0
    }

    pending!(test_maybe_null => [LinuxSafe, XDP]);
};

/// `progs/struct_ops_kptr_return.c:10` to `:23` and
/// `progs/struct_ops_refcounted.c:12` to `:21`: `kptr_return`, a
/// `struct_ops/test_return_ref_kptr` program that releases its `__ref` task
/// and returns null for an odd `dummy` and returns the task otherwise; and
/// `refcounted`, a `struct_ops/test_refcounted` program that releases its
/// `__ref` task on both sides of `dummy == 1`. `RUN_TESTS` of
/// `prog_tests/test_struct_ops_kptr_return.c` and
/// `prog_tests/test_struct_ops_refcounted.c` loads each with the success it
/// takes by default: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn kptr_return(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let dummy = low32(load64(context, 0)).cast_signed();
        let task = referenced_argument::<kernel::TaskStruct>(context, 1);
        let _cgrp = trusted_argument::<kernel::Cgroup>(context, 2);
        if dummy % 2 != 0 {
            bpf_task_release(task);
            return bounded(0, 0, 0);
        }
        address(task.into_raw())
    }

    #[inline(never)]
    fn refcounted(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let dummy = low32(load64(context, 0)).cast_signed();
        let task = referenced_argument::<kernel::TaskStruct>(context, 1);
        if dummy == 1 {
            bpf_task_release(task);
        } else {
            bpf_task_release(task);
        }
        0
    }

    pending!(kptr_return, refcounted => [LinuxSafe, XDP]);
};

/// `progs/struct_ops_autocreate.c:6` to `:52` and
/// `progs/struct_ops_autocreate2.c:6` to `:32`: `test_1` stores 42 into the
/// `.bss` `test_1_result`, and `foo` does the same. The subtest
/// `cant_load_full_object` of `prog_tests/struct_ops_autocreate.c` states
/// `ASSERT_ERR(err, "struct_ops_autocreate__load")` with `"libbpf:
/// struct_ops init_kern"` and `-ENOTSUP`, the map `testmod_2` whose BTF
/// (`struct bpf_testmod_ops___v2`) the loader leaves unmatched; the
/// subtests `can_load_partial_object` and `optional_maps` state
/// `ASSERT_OK(err, "struct_ops_autocreate__load")` with `testmod_2` left
/// uncreated, which loads `test_1` alone (`test_2` belongs to `testmod_2`);
/// and `autoload_and_shadow_vars` states it on
/// `struct_ops_autocreate2__load` with `foo` set into `testmod_1` (`bar`
/// stays unloaded): the loader ends the first load and the kernel loads
/// `test_1` and `foo`.
const _: () = {
    #[inline(never)]
    fn test_1(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
        test_1_result: &mut i32,
    ) -> u64 {
        *test_1_result = 42;
        0
    }

    #[inline(never)]
    fn foo(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
        test_1_result: &mut i32,
    ) -> u64 {
        *test_1_result = 42;
        0
    }

    #[inline(never)]
    fn cant_load_full_object(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended()
    }

    holds!(test_1, foo => [LinuxSafe, XDP]);
    breaks!(cant_load_full_object => [LinuxSafe, XDP]);
};

/// `progs/struct_ops_forgotten_cb.c:7` to `:16` and
/// `progs/struct_ops_nulled_out_cb.c:7` to `:20`: `test_1_forgotten`, a
/// `struct_ops/test_1` program that returns 0.
/// `prog_tests/test_struct_ops_module.c` states `ASSERT_ERR(err, "skel_load")`
/// with `"prog 'test_1_forgotten': SEC(\"struct_ops\") program isn't referenced
/// anywhere, did you forget to use it?"` on the first load, which the loader
/// ends (`test_1_forgotten_unreferenced`), and `ASSERT_OK(err, "skel_load")` on
/// the load that sets it into `ops`: the kernel loads the program.
/// `test_1_turn_off` of `progs/struct_ops_nulled_out_cb.c` stays unloaded
/// in its only load (`ASSERT_FALSE(bpf_program__autoload(...))`), and
/// `progs/struct_ops_detach.c` holds a `.text` function and an empty map
/// alone.
const _: () = {
    #[inline(never)]
    fn test_1_forgotten(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn test_1_forgotten_unreferenced(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended()
    }

    holds!(test_1_forgotten => [LinuxSafe, XDP]);
    breaks!(test_1_forgotten_unreferenced => [LinuxSafe, XDP]);
};

/// `progs/struct_ops_private_stack.c:9` to `:41`: `test_1` (400 frame
/// bytes) and `test_2` (200), `struct_ops` programs of `struct
/// bpf_testmod_ops3` that call the `__noinline` `subprog1` (200 bytes),
/// which calls `subprog2`, and store `val_i + a[10] + b[20]` into the `.bss`
/// `val_i` and `val_j`; `test_1` calls `bpf_testmod_ops3_call_test_2`.
/// `test_1` takes a private stack (`st_ops3_check_member` sets
/// `priv_stack_requested` for it), so its frames stand apart. The subtest
/// `private_stack` of `prog_tests/struct_ops_private_stack.c` states
/// `ASSERT_OK(err, "struct_ops_private_stack__load")`: the kernel loads
/// both programs.
const _: () = {
    #[inline(never)]
    fn subprog2(a: *const u8, b: *const u8, val_i: i32) -> i32 {
        val_i
            .wrapping_add(low32(load32(a, 40)).cast_signed())
            .wrapping_add(low32(load32(b, 80)).cast_signed())
    }

    #[inline(never)]
    fn subprog1(a: *const u8, val_i: i32) -> i32 {
        let mut b = [0_i32; 50];
        b[20] = 2;
        subprog2(a, b.as_ptr().cast(), val_i)
    }

    #[inline(never)]
    fn test_1(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
        val_i: &mut i32,
    ) -> u64 {
        let mut a = [0_i32; 100];
        a[10] = 1;
        *val_i = subprog1(a.as_ptr().cast(), *val_i);
        bpf_testmod_ops3_call_test_2();
        0
    }

    #[inline(never)]
    fn test_2(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
        val_i: &i32,
        val_j: &mut i32,
    ) -> u64 {
        let mut a = [0_i32; 50];
        a[10] = 3;
        *val_j = subprog1(a.as_ptr().cast(), *val_i);
        0
    }

    holds!(test_2 => [LinuxSafe, XDP]);
    pending!(test_1 => [LinuxSafe, XDP]);
};

/// `progs/struct_ops_private_stack_fail.c:9` to `:41`: the programs of
/// `progs/struct_ops_private_stack.c` with the frames of `test_1` (100
/// bytes) and `test_2` (400 bytes) exchanged. `test_2` takes the shared
/// stack, so its chain through `subprog1` holds 600 bytes past the 512 of
/// `MAX_BPF_STACK` (`combined stack size of 2 calls is`). The subtest
/// `private_stack_fail` of `prog_tests/struct_ops_private_stack.c` states
/// `ASSERT_ERR(err, "struct_ops_private_stack_fail__load")`: the kernel
/// loads `test_1` and ends `test_2`.
const _: () = {
    #[inline(never)]
    fn subprog2(a: *const u8, b: *const u8, val_i: i32) -> i32 {
        val_i
            .wrapping_add(low32(load32(a, 40)).cast_signed())
            .wrapping_add(low32(load32(b, 80)).cast_signed())
    }

    #[inline(never)]
    fn subprog1(a: *const u8, val_i: i32) -> i32 {
        let mut b = [0_i32; 50];
        b[20] = 2;
        subprog2(a, b.as_ptr().cast(), val_i)
    }

    #[inline(never)]
    fn test_1(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
        val_i: &mut i32,
    ) -> u64 {
        let mut a = [0_i32; 25];
        a[10] = 1;
        *val_i = subprog1(a.as_ptr().cast(), *val_i);
        bpf_testmod_ops3_call_test_2();
        0
    }

    #[inline(never)]
    fn test_2(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
        val_i: &i32,
        val_j: &mut i32,
    ) -> u64 {
        let mut a = [0_i32; 100];
        a[10] = 3;
        *val_j = subprog1(a.as_ptr().cast(), *val_i);
        0
    }

    holds!(test_1 => [LinuxSafe, XDP]);
    breaks!(test_2 => [LinuxSafe, XDP]);
};

/// `progs/struct_ops_private_stack_recur.c:9` to `:34`, `test_1`: a
/// `struct_ops` program of `struct bpf_testmod_ops3` with 20 frame bytes
/// that adds `subprog1` (400 bytes, calling `subprog2` on `a[1]` and
/// `b[20]`) to the `.bss` `val_j` and calls `bpf_testmod_ops3_call_test_1`.
/// The subtest `private_stack_recur` of
/// `prog_tests/struct_ops_private_stack.c` states `ASSERT_OK(err,
/// "struct_ops_private_stack_recur__load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn subprog2(a: *const u8, b: *const u8, val_i: i32) -> i32 {
        val_i
            .wrapping_add(low32(load32(a, 4)).cast_signed())
            .wrapping_add(low32(load32(b, 80)).cast_signed())
    }

    #[inline(never)]
    fn subprog1(a: *const u8, val_i: i32) -> i32 {
        let mut b = [0_i32; 100];
        b[20] = 2;
        subprog2(a, b.as_ptr().cast(), val_i)
    }

    #[inline(never)]
    fn test_1(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
        val_i: &i32,
        val_j: &mut i32,
    ) -> u64 {
        let mut a = [0_i32; 5];
        a[1] = 1;
        *val_j = val_j.wrapping_add(subprog1(a.as_ptr().cast(), *val_i));
        bpf_testmod_ops3_call_test_1();
        0
    }

    holds!(test_1 => [LinuxSafe, XDP]);
};

/// `progs/struct_ops_multi_pages.c:7` to `:98`, `tramp_1` to `tramp_40`:
/// forty `struct_ops/tramp_<n>` programs of the `TRAMP` macro that return
/// their `int` argument. `prog_tests/test_struct_ops_multi_pages.c` states
/// `ASSERT_OK_PTR(skel, "struct_ops_multi_pages_open_and_load")`: the kernel
/// loads the forty programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro tramp($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(
                context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
            ) -> u64 {
                let a = low32(load32(ptr::from_ref(context).cast::<u8>(), 0))
                    .cast_signed();
                i64::from(a).cast_unsigned()
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    tramp!(
        tramp_1, tramp_2, tramp_3, tramp_4, tramp_5, tramp_6, tramp_7, tramp_8,
        tramp_9, tramp_10, tramp_11, tramp_12, tramp_13, tramp_14, tramp_15,
        tramp_16, tramp_17, tramp_18, tramp_19, tramp_20, tramp_21, tramp_22,
        tramp_23, tramp_24, tramp_25, tramp_26, tramp_27, tramp_28, tramp_29,
        tramp_30, tramp_31, tramp_32, tramp_33, tramp_34, tramp_35, tramp_36,
        tramp_37, tramp_38, tramp_39, tramp_40,
    );
};

/// `progs/struct_ops_id_ops_mapping1.c:9` to `:59` and
/// `progs/struct_ops_id_ops_mapping2.c:9` to `:59`, one object per magic
/// (`MAP1_MAGIC` 1234, `MAP2_MAGIC` 4567): `test_1`, a `struct_ops`
/// program that returns the magic; `sys_enter`, a `tp_btf/sys_enter`
/// program that, for the task of the `.bss` `test_pid`, calls
/// `bpf_kfunc_multi_st_ops_test_1(&args, st_ops_id)` on the zeroed 8-byte
/// `struct st_ops_args` and counts `test_err` where the answer differs from
/// the magic; and `syscall_prog`, a `syscall` program that does the same
/// for every task. `prog_tests/test_struct_ops_id_ops_mapping.c` states
/// `ASSERT_OK_PTR` on both `__open_and_load`: the kernel loads the six
/// programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro mapping($($magic:literal;)+) {
        $(
            const _: () = {
                #[inline(never)]
                fn test_1(
                    _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
                ) -> u64 {
                    $magic
                }

                #[inline(never)]
                fn sys_enter(_context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP>, test_pid: &i32, st_ops_id: &i32, test_err: &mut i32) -> u64 {
                    let mut args = [0_u8; 8];
                    let task = bpf_get_current_task_btf();
                    if *test_pid == 0 || task.pid != *test_pid {
                        return 0;
                    }
                    let ret = low32(bpf_kfunc_multi_st_ops_test_1(
                        args.as_mut_ptr(),
                        u64::from(st_ops_id.cast_unsigned()),
                    )).cast_signed();
                    if ret != $magic {
                        *test_err = test_err.wrapping_add(1);
                    }
                    0
                }

                #[inline(never)]
                fn syscall_prog(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>, st_ops_id: &i32, test_err: &mut i32) -> u64 {
                    sleepable();
                    let mut args = [0_u8; 8];
                    let ret = low32(bpf_kfunc_multi_st_ops_test_1(
                        args.as_mut_ptr(),
                        u64::from(st_ops_id.cast_unsigned()),
                    )).cast_signed();
                    if ret != $magic {
                        *test_err = test_err.wrapping_add(1);
                    }
                    0
                }

                holds!(test_1 => [LinuxSafe, XDP]);
                pending!(sys_enter, syscall_prog => [LinuxSafe, XDP]);
            };
        )+
    }

    mapping! {
        1234;
        4567;
    }
};

/// `progs/struct_ops_module.c:7` to `:90`: `test_1` stores `0xdeadbeef`
/// into the `.bss` `test_1_result`; `test_2`, `test_3` and `test_2_v2`
/// store `a + b`, `a + b + 3` (returning it) and `a * b` into
/// `test_2_result`; `zeroed_op` returns 1.
/// `prog_tests/test_struct_ops_module.c` states `ASSERT_OK(err,
/// "struct_ops_module_load")` on the load of `test_1`, `test_3` and `test_2_v2`
/// (`test_3` set into `testmod_1`, `testmod_zeroed` left uncreated), on the
/// load with `zeroed_op` cleared, and `ASSERT_OK(err, "skel_load")` on the load
/// that adds `test_2` for `testmod_incompatible`; and `ASSERT_ERR(err,
/// "struct_ops_module_load_not_zeroed")` and `ASSERT_ERR(err,
/// "struct_ops_module_load_not_zeroed_op")` on the loads whose
/// `testmod_zeroed` sets the `zeroed` field and the `zeroed_op` member
/// outside the kernel's `struct bpf_testmod_ops`, which the loader ends: the
/// kernel loads the four programs, and `zeroed_op` stays with the loader in
/// every load.
const _: () = {
    #[inline(never)]
    fn test_1(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
        test_1_result: &mut i32,
    ) -> u64 {
        *test_1_result = 0xdead_beef_u32.cast_signed();
        0
    }

    #[inline(never)]
    fn test_2(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        test_2_result: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let a = low32(load32(context, 0)).cast_signed();
        let b = low32(load32(context, 8)).cast_signed();
        *test_2_result = a.wrapping_add(b);
        0
    }

    #[inline(never)]
    fn test_3(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        test_2_result: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let a = low32(load32(context, 0)).cast_signed();
        let b = low32(load32(context, 8)).cast_signed();
        *test_2_result = a.wrapping_add(b).wrapping_add(3);
        i64::from(a.wrapping_add(b).wrapping_add(3)).cast_unsigned()
    }

    #[inline(never)]
    fn test_2_v2(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        test_2_result: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let a = low32(load32(context, 0)).cast_signed();
        let b = low32(load32(context, 8)).cast_signed();
        *test_2_result = a.wrapping_mul(b);
        0
    }

    #[inline(never)]
    fn struct_ops_module_load_not_zeroed(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn struct_ops_module_load_not_zeroed_op(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended()
    }

    holds!(test_1 => [LinuxSafe, XDP]);
    holds!(test_3, test_2_v2 => [LinuxSafe, XDP]);
    holds!(test_2 => [LinuxSafe, XDP]);
    breaks!(
        struct_ops_module_load_not_zeroed,
        struct_ops_module_load_not_zeroed_op,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dummy_st_ops_success.c:8` to `:50` and
/// `progs/trace_dummy_st_ops.c:8` to `:19`: `test_1`, a
/// `struct_ops/test_1` program that returns `0xf2f3f4f5` for a null `state`
/// (its asm check) and otherwise returns `state->val` and stores `0x5a`
/// into it; `test_2`, which stores `state->val` and its four scalar
/// arguments (`int`, `unsigned short`, `char`, `unsigned long`) into the
/// `.bss` `test_2_args`; `test_sleepable`, a `struct_ops.s` program that
/// returns 0; and `fentry_test_1`, an `fentry/test_1` program that probes
/// the first argument of the traced program and the 4 bytes of `val` it
/// points to into the `.bss` `val`. The `struct_ops` programs take the
/// arguments of their `struct bpf_dummy_ops` member as their context: `test_1`
/// and `test_sleepable` the one `struct bpf_dummy_ops_state *`, `test_2`
/// the 5 of `test_2(struct bpf_dummy_ops_state *cb, int a1, unsigned short
/// a2, char a3, unsigned long a4)` at 0, 8, 16, 24 and 32.
/// `prog_tests/dummy_st_ops.c` states
/// `ASSERT_OK_PTR(skel, "dummy_st_ops_load")` on
/// `dummy_st_ops_success__open_and_load()` and `ASSERT_OK(err,
/// "load(trace_skel)")` on `trace_dummy_st_ops__load`: the kernel loads the
/// four programs.
const _: () = {
    #[inline(never)]
    fn test_1(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let state = nullable_argument::<kernel::BpfDummyOpsState>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .map_or(ptr::null_mut(), |state| {
            state.as_ptr().cast_mut().cast::<u8>()
        });
        if state.is_null() {
            return i64::from(0xf2f3_f4f5_u32.cast_signed()).cast_unsigned();
        }
        let ret = low32(load32(state, 0)).cast_signed();
        store32(state, 0, 0x5a);
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn test_2(
        context: &BpfRawTracepointArgs<5, BPF_PROG_TYPE_STRUCT_OPS>,
        test_2_args: &mut [u64; 5],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let state = trusted_argument::<kernel::BpfDummyOpsState>(context, 0);
        let a1 = low32(load32(context, 8)).cast_signed();
        let a2 = low16(load16(context, 16));
        let a3 = low8(load8(context, 24)).cast_signed();
        let a4 = load64(context, 32);
        test_2_args[0] = i64::from(state.val).cast_unsigned();
        test_2_args[1] = i64::from(a1).cast_unsigned();
        test_2_args[2] = u64::from(a2);
        test_2_args[3] = i64::from(a3).cast_unsigned();
        test_2_args[4] = a4;
        0
    }

    #[inline(never)]
    fn test_sleepable(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        0
    }

    #[inline(never)]
    fn fentry_test_1(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        val: &mut i32,
    ) -> u64 {
        let st_ops_ctx = kernel_pointer::<u8>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let mut state: u64 = 0;
        bpf_probe_read_kernel((&raw mut state).cast(), 8, st_ops_ctx);
        bpf_probe_read_kernel(
            ptr::from_mut(val).cast(),
            4,
            kernel_pointer::<u8>(state),
        );
        0
    }

    holds!(test_sleepable, fentry_test_1 => [LinuxSafe, XDP]);
    pending!(test_1, test_2 => [LinuxSafe, XDP]);
};

/// `progs/struct_ops_assoc.c:9` to `:105`, the programs of the two maps
/// `st_ops_map_a` and `st_ops_map_b` (magic 1234 and 5678): `test_1_a` and
/// `test_1_b` return their magic; `sys_enter_prog_a` and `sys_enter_prog_b`
/// (`tp_btf/sys_enter`, for the task of the `.bss` `test_pid`) and
/// `syscall_prog_a` and `syscall_prog_b` count `test_err_a` or `test_err_b`
/// where `bpf_kfunc_multi_st_ops_test_1_assoc` on a zeroed 8-byte `struct
/// st_ops_args` answers another number. `prog_tests/test_struct_ops_assoc.c`
/// states `ASSERT_OK_PTR(skel, "struct_ops_assoc__open")` on
/// `struct_ops_assoc__open_and_load()`: the kernel loads the six programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro assoc($($test_1:ident, $sys_enter:ident, $syscall:ident => $magic:literal;)+) {
        $(
            #[inline(never)]
            fn $test_1(
                _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
            ) -> u64 {
                $magic
            }

            #[inline(never)]
            fn $sys_enter(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP>,
                test_pid: &i32,
                test_err: &mut i32,
            ) -> u64 {
                let mut args = [0_u8; 8];
                let task = bpf_get_current_task_btf();
                if *test_pid == 0 || task.pid != *test_pid {
                    return 0;
                }
                let ret = low32(bpf_kfunc_multi_st_ops_test_1_assoc(args.as_mut_ptr())).cast_signed();
                if ret != $magic {
                    *test_err = test_err.wrapping_add(1);
                }
                0
            }

            #[inline(never)]
            fn $syscall(
                _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
                test_err: &mut i32,
            ) -> u64 {
                sleepable();
                let mut args = [0_u8; 8];
                let ret = low32(bpf_kfunc_multi_st_ops_test_1_assoc(args.as_mut_ptr())).cast_signed();
                if ret != $magic {
                    *test_err = test_err.wrapping_add(1);
                }
                0
            }

            holds!($test_1 => [LinuxSafe, XDP]);
            pending!($sys_enter, $syscall => [LinuxSafe, XDP]);
        )+
    }

    assoc! {
        test_1_a, sys_enter_prog_a, syscall_prog_a => 1234;
        test_1_b, sys_enter_prog_b, syscall_prog_b => 5678;
    }
};

/// `progs/struct_ops_assoc_reuse.c:9` to `:75`: `test_1_a`, a `struct_ops`
/// program both maps reuse, which once per nesting (the `.bss` `recur`)
/// counts `test_err_a` where `bpf_kfunc_multi_st_ops_test_1_assoc(args)`
/// answers another number than -1 and returns 1234; and `syscall_prog_a`
/// and `syscall_prog_b`, which count `test_err_a` and `test_err_b` where it
/// answers another number than 1234. `prog_tests/test_struct_ops_assoc.c`
/// states `ASSERT_OK_PTR(skel, "struct_ops_assoc_reuse__open")` on
/// `struct_ops_assoc_reuse__open_and_load()`: the kernel loads the three
/// programs.
const _: () = {
    #[inline(never)]
    fn test_1_a(
        args: &mut BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        recur: &mut i32,
        test_err_a: &mut i32,
    ) -> u64 {
        if *recur == 0 {
            *recur = recur.wrapping_add(1);
            let ret = low32(bpf_kfunc_multi_st_ops_test_1_assoc(
                ptr::from_mut(args).cast::<u8>(),
            ))
            .cast_signed();
            if ret != -1 {
                *test_err_a = test_err_a.wrapping_add(1);
            }
            *recur = recur.wrapping_sub(1);
        }
        1234
    }

    #[inline(never)]
    fn syscall_prog_a(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        test_err_a: &mut i32,
    ) -> u64 {
        sleepable();
        let mut args = [0_u8; 8];
        let ret = low32(bpf_kfunc_multi_st_ops_test_1_assoc(args.as_mut_ptr()))
            .cast_signed();
        if ret != 1234 {
            *test_err_a = test_err_a.wrapping_add(1);
        }
        0
    }

    #[inline(never)]
    fn syscall_prog_b(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        test_err_b: &mut i32,
    ) -> u64 {
        sleepable();
        let mut args = [0_u8; 8];
        let ret = low32(bpf_kfunc_multi_st_ops_test_1_assoc(args.as_mut_ptr()))
            .cast_signed();
        if ret != 1234 {
            *test_err_b = test_err_b.wrapping_add(1);
        }
        0
    }

    pending!(test_1_a, syscall_prog_a, syscall_prog_b => [LinuxSafe, XDP]);
};

/// `progs/struct_ops_assoc_in_timer.c:9` to `:77`: `test_1`, a
/// `struct_ops` program that, outside a nesting (the `.bss` `recur`), arms
/// the `bpf_timer` of `array_map` (16 bytes at 0 of its value) with the
/// `__noinline` callback `timer_cb`, which stores the answer of
/// `bpf_kfunc_multi_st_ops_test_1_assoc` into `timer_test_1_ret` and counts
/// `timer_cb_run`, and returns 1234; and `syscall_prog`, which counts
/// `test_err` where the kfunc answers another number. The globals the
/// callback reaches read as `static mut` items of the block.
/// `prog_tests/test_struct_ops_assoc.c` states `ASSERT_OK_PTR(skel,
/// "struct_ops_assoc_in_timer__open")` on both
/// `struct_ops_assoc_in_timer__open_and_load()`: the kernel loads both
/// programs.
const _: () = {
    /// `struct elem` (`progs/struct_ops_assoc_in_timer.c`, 16 bytes): the
    /// timer `timer` 0, the value BTF of `array_map`.
    #[repr(C)]
    struct Elem {
        timer: BpfTimer,
    }

    static ARRAY_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<Elem>();

    static mut RECUR: i32 = 0;
    static mut TIMER_TEST_1_RET: i32 = 0;
    static mut TIMER_CB_RUN: i32 = 0;

    #[inline(never)]
    extern "C" fn timer_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let mut args = [0_u8; 8];
        // SAFETY: the program runs on one CPU at a time.
        unsafe {
            *(&raw mut RECUR) = (*(&raw const RECUR)).wrapping_add(1);
            *(&raw mut TIMER_TEST_1_RET) =
                low32(bpf_kfunc_multi_st_ops_test_1_assoc(args.as_mut_ptr()))
                    .cast_signed();
            *(&raw mut RECUR) = (*(&raw const RECUR)).wrapping_sub(1);
            *(&raw mut TIMER_CB_RUN) =
                (*(&raw const TIMER_CB_RUN)).wrapping_add(1);
        }
        0
    }

    #[inline(never)]
    fn test_1(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        timer: Option<&mut [u8; 16]>,
        timer_ns: &i32,
    ) -> u64 {
        let array_map = &raw const ARRAY_MAP;
        // SAFETY: the program runs on one CPU at a time.
        if unsafe { *(&raw const RECUR) } == 0 {
            let _key: i32 = 0;
            let Some(timer) = timer else {
                return 0;
            };
            bpf_timer_init(timer.as_mut_ptr(), array_map, 1);
            bpf_timer_set_callback(timer.as_mut_ptr(), timer_cb);
            bpf_timer_start(
                timer.as_mut_ptr(),
                i64::from(*timer_ns).cast_unsigned(),
                0,
            );
        }
        1234
    }

    #[inline(never)]
    fn syscall_prog(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        test_err: &mut i32,
    ) -> u64 {
        sleepable();
        let mut args = [0_u8; 8];
        let ret = low32(bpf_kfunc_multi_st_ops_test_1_assoc(args.as_mut_ptr()))
            .cast_signed();
        if ret != 1234 {
            *test_err = test_err.wrapping_add(1);
        }
        0
    }

    pending!(test_1, syscall_prog => [LinuxSafe, XDP]);
};

/// `progs/struct_ops_arena.c:26` to `:139`, an object with an arena of 2
/// pages and the arena globals `arena_touch` and `cb_ptr_val`, arguments
/// of the bodies under their own names: the four members of `struct
/// bpf_testmod_ops3` that take an `__arena` pointer, each reading its
/// context, the argument array of the member (`u64 *ptr` 8 bytes;
/// `test_arena_stack`, eight leading `u64` and `ptr`, 72 bytes;
/// `test_arena_multislot`, the 16 bytes of `struct bpf_testmod_arena_pair`
/// and `ptr`, 24 bytes), adding 1 to `arena_touch` and to the `u64` at the
/// arena pointer `ptr`: `test_arena_cb` (`ctx[0]`, stored into
/// `cb_ptr_val` too), `test_arena_nullable_cb` (`ctx[0]`, 0xbee at a null
/// `ptr`), `test_arena_stack_cb` (`ctx[8]`, 0xbad where `ctx[0]` holds
/// other than 1 or `ctx[7]` other than 8) and `test_arena_multislot_cb`
/// (`ctx[2]`, 0xbad where `ctx[0]` holds other than 11 or `ctx[1]` other
/// than 22); and the `syscall` program `trigger`, under
/// `__BPF_FEATURE_ADDR_SPACE_CAST`, which allocates a page, stores 41 into
/// it and drives the four members through the `bpf_testmod` kfuncs
/// `bpf_testmod_ops3_call_test_arena`, `_nullable` (with the page and with
/// `NULL`), `_stack` and `_multislot`, the cast `(u64 *)val` handing the
/// low 32 bits of the page address, checking the value 42 to 45 after each
/// call and `cb_ptr_val` against `(u32)(u64)val` (2 to 11 at an answer off
/// the expected one), and frees the page. `arena_arg` and `arena_arg_attach`
/// of `prog_tests/test_struct_ops_arena.c` state
/// `ASSERT_OK_PTR(skel, "struct_ops_arena__open_and_load")`: the kernel
/// loads the five programs.
const _: () = {
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE);

    #[inline(never)]
    fn test_arena_cb(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        arena_touch: u64,
        cb_ptr_val: u64,
    ) -> u64 {
        let ptr = load64(ptr::from_ref(context).cast::<u8>(), 0);
        arena_store(arena_touch, 8, arena_load(arena_touch, 8).wrapping_add(1));
        arena_store(
            cb_ptr_val,
            8,
            load64(ptr::from_ref(context).cast::<u8>(), 0),
        );
        arena_store(ptr, 8, arena_load(ptr, 8).wrapping_add(1));
        0
    }

    #[inline(never)]
    fn test_arena_nullable_cb(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        arena_touch: u64,
    ) -> u64 {
        let ptr = load64(ptr::from_ref(context).cast::<u8>(), 0);
        arena_store(arena_touch, 8, arena_load(arena_touch, 8).wrapping_add(1));
        if ptr == 0 {
            return 0xbee;
        }
        arena_store(ptr, 8, arena_load(ptr, 8).wrapping_add(1));
        0
    }

    #[inline(never)]
    fn test_arena_stack_cb(
        context: &BpfRawTracepointArgs<9, BPF_PROG_TYPE_STRUCT_OPS>,
        arena_touch: u64,
    ) -> u64 {
        let ptr = load64(ptr::from_ref(context).cast::<u8>(), 64);
        arena_store(arena_touch, 8, arena_load(arena_touch, 8).wrapping_add(1));
        if load64(ptr::from_ref(context).cast::<u8>(), 0) != 1
            || load64(ptr::from_ref(context).cast::<u8>(), 56) != 8
        {
            return 0xbad;
        }
        arena_store(ptr, 8, arena_load(ptr, 8).wrapping_add(1));
        0
    }

    #[inline(never)]
    fn test_arena_multislot_cb(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        arena_touch: u64,
    ) -> u64 {
        let ptr = load64(ptr::from_ref(context).cast::<u8>(), 16);
        arena_store(arena_touch, 8, arena_load(arena_touch, 8).wrapping_add(1));
        if load64(ptr::from_ref(context).cast::<u8>(), 0) != 11
            || load64(ptr::from_ref(context).cast::<u8>(), 8) != 22
        {
            return 0xbad;
        }
        arena_store(ptr, 8, arena_load(ptr, 8).wrapping_add(1));
        0
    }

    #[inline(never)]
    fn trigger(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, cb_ptr_val: u64) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let val =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        if val == 0 {
            return 1;
        }
        arena_store(val, 8, 41);
        let ret =
            low32(bpf_testmod_ops3_call_test_arena(u64::from(low32(val))))
                .cast_signed();
        if ret != 0 {
            return 2;
        }
        if arena_load(val, 8) != 42 {
            return 3;
        }
        if arena_load(cb_ptr_val, 8) != u64::from(low32(val)) {
            return 4;
        }
        let ret = low32(bpf_testmod_ops3_call_test_arena_nullable(u64::from(
            low32(val),
        )))
        .cast_signed();
        if ret != 0 {
            return 5;
        }
        if arena_load(val, 8) != 43 {
            return 6;
        }
        let ret =
            low32(bpf_testmod_ops3_call_test_arena_nullable(0)).cast_signed();
        if ret != 0xbee {
            return 7;
        }
        let ret = low32(bpf_testmod_ops3_call_test_arena_stack(u64::from(
            low32(val),
        )))
        .cast_signed();
        if ret != 0 {
            return 8;
        }
        if arena_load(val, 8) != 44 {
            return 9;
        }
        let ret = low32(bpf_testmod_ops3_call_test_arena_multislot(u64::from(
            low32(val),
        )))
        .cast_signed();
        if ret != 0 {
            return 10;
        }
        if arena_load(val, 8) != 45 {
            return 11;
        }
        bpf_arena_free_pages(arena, val, 1);
        0
    }

    holds!(
        test_arena_cb,
        test_arena_nullable_cb,
        test_arena_stack_cb,
        test_arena_multislot_cb,
        => [LinuxSafe, XDP]
    );
    pending!(trigger => [LinuxSafe, XDP]);
};

/// `progs/struct_ops_arena_attach.c:8` to `:26`: `fentry_test_arena`,
/// `fexit_test_arena` and `freplace_test_arena`, each loaded alone against
/// the `struct_ops` program `test_arena_cb` of `progs/struct_ops_arena.c`.
/// The subtest `arena_arg_attach` of `prog_tests/test_struct_ops_arena.c`
/// states `ASSERT_EQ(err, -EOPNOTSUPP, prog_name)` with `"Cannot attach to a
/// target with arena context arguments"` for each: the kernel ends the three
/// loads at their attach target.
const _: () = {
    #[inline(never)]
    fn fentry_test_arena(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn fexit_test_arena(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn freplace_test_arena(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended()
    }

    breaks!(
        fentry_test_arena,
        fexit_test_arena,
        freplace_test_arena,
        => [LinuxSafe, XDP]
    );
};

/// `*(u8 *)(pointer + off)` through a pointer the kernel types by BTF (the
/// socket of a `tcp_congestion_ops` operator, the `struct Qdisc` and `struct
/// sk_buff` of a `Qdisc_ops` operator): the probe load of 1 byte the kernel
/// translates it to, zero where the address faults.
#[inline(always)]
fn probe8<T>(object: *const T, off: isize) -> u8 {
    let mut byte = 0_u8;
    bpf_probe_read_kernel(
        &raw mut byte,
        1,
        object.cast::<u8>().wrapping_offset(off),
    );
    byte
}

/// [`probe8`] of 2 bytes.
#[inline(always)]
fn probe16<T>(object: *const T, off: isize) -> u16 {
    let mut half = 0_u16;
    bpf_probe_read_kernel(
        (&raw mut half).cast(),
        2,
        object.cast::<u8>().wrapping_offset(off),
    );
    half
}

/// [`probe8`] of 4 bytes.
#[inline(always)]
fn probe32<T>(object: *const T, off: isize) -> u32 {
    let mut word = 0_u32;
    bpf_probe_read_kernel(
        (&raw mut word).cast(),
        4,
        object.cast::<u8>().wrapping_offset(off),
    );
    word
}

/// [`probe8`] of 8 bytes.
#[inline(always)]
fn probe64<T>(object: *const T, off: isize) -> u64 {
    let mut word = 0_u64;
    bpf_probe_read_kernel(
        (&raw mut word).cast(),
        8,
        object.cast::<u8>().wrapping_offset(off),
    );
    word
}

/// The offsets the `tcp_congestion_ops` programs reach through `tcp_sk(sk)`,
/// `inet_csk(sk)` and `sk`, each the [`field`] of its member in the
/// [`kernel::TcpSock`] the kernel promotes the socket argument to
/// (`bpf_tcp_ca_is_valid_access`, `struct tcp_sock`, `struct
/// inet_connection_sock` and `struct sock` sharing their start), read as the
/// signed instruction offset.
mod tcp {
    use super::*;

    pub(super) const REORDERING: isize =
        field!(TcpSock, reordering).cast_signed();
    pub(super) const MSS_CACHE: isize =
        field!(TcpSock, mss_cache).cast_signed();
    pub(super) const SND_CWND: isize = field!(TcpSock, snd_cwnd).cast_signed();
    pub(super) const PRR_OUT: isize = field!(TcpSock, prr_out).cast_signed();
    pub(super) const LOST_OUT: isize = field!(TcpSock, lost_out).cast_signed();
    pub(super) const SACKED_OUT: isize =
        field!(TcpSock, sacked_out).cast_signed();
    pub(super) const IS_CWND_LIMITED: isize =
        field!(TcpSock, is_cwnd_limited).cast_signed();
    pub(super) const RETRANS_OUT: isize =
        field!(TcpSock, retrans_out).cast_signed();
    pub(super) const SND_SSTHRESH: isize =
        field!(TcpSock, snd_ssthresh).cast_signed();
    pub(super) const LSNDTIME: isize = field!(TcpSock, lsndtime).cast_signed();
    pub(super) const ECN_FLAGS: isize =
        field!(TcpSock, ecn_flags).cast_signed();
    pub(super) const TCP_MSTAMP: isize =
        field!(TcpSock, tcp_mstamp).cast_signed();
    pub(super) const RCV_NXT: isize = field!(TcpSock, rcv_nxt).cast_signed();
    pub(super) const SND_NXT: isize = field!(TcpSock, snd_nxt).cast_signed();
    pub(super) const SND_UNA: isize = field!(TcpSock, snd_una).cast_signed();
    pub(super) const SRTT_US: isize = field!(TcpSock, srtt_us).cast_signed();
    pub(super) const PACKETS_OUT: isize =
        field!(TcpSock, packets_out).cast_signed();
    pub(super) const DELIVERED: isize =
        field!(TcpSock, delivered).cast_signed();
    pub(super) const DELIVERED_CE: isize =
        field!(TcpSock, delivered_ce).cast_signed();
    pub(super) const APP_LIMITED: isize =
        field!(TcpSock, app_limited).cast_signed();
    pub(super) const MAX_PACKETS_OUT: isize =
        field!(TcpSock, max_packets_out).cast_signed();
    pub(super) const SND_CWND_STAMP: isize =
        field!(TcpSock, snd_cwnd_stamp).cast_signed();
    pub(super) const PRIOR_CWND: isize =
        field!(TcpSock, prior_cwnd).cast_signed();
    pub(super) const PRR_DELIVERED: isize =
        field!(TcpSock, prr_delivered).cast_signed();
    pub(super) const HIGH_SEQ: isize = field!(TcpSock, high_seq).cast_signed();
    pub(super) const ICSK_CA_STATE: isize =
        field!(TcpSock, inet_conn.icsk_ca_state).cast_signed();
    pub(super) const ICSK_ACK_PENDING: isize =
        field!(TcpSock, inet_conn.icsk_ack.pending).cast_signed();
    pub(super) const ICSK_CA_PRIV: isize =
        field!(TcpSock, inet_conn.icsk_ca_priv).cast_signed();
    pub(super) const SK_PACING_RATE: isize =
        field!(TcpSock, inet_conn.icsk_inet.sk.sk_pacing_rate).cast_signed();
    pub(super) const SK_PACING_STATUS: isize =
        field!(TcpSock, inet_conn.icsk_inet.sk.sk_pacing_status).cast_signed();
    pub(super) const SK_MAX_PACING_RATE: isize =
        field!(TcpSock, inet_conn.icsk_inet.sk.sk_max_pacing_rate)
            .cast_signed();
}

/// `before(seq1, seq2)` of `progs/bpf_tracing_net.h:161`: the sign of `seq1
/// - seq2` read as `__s32`.
#[inline(always)]
fn before(seq1: u32, seq2: u32) -> bool {
    seq1.wrapping_sub(seq2).cast_signed() < 0
}

/// `tcp_in_slow_start(tp)` of `progs/bpf_tracing_net.h:183`: `snd_cwnd`
/// below `snd_ssthresh`.
#[inline(always)]
fn tcp_in_slow_start(tp: *const u8) -> bool {
    low32(load32(tp, tcp::SND_CWND)) < low32(load32(tp, tcp::SND_SSTHRESH))
}

/// `tcp_is_cwnd_limited(sk)` of `progs/bpf_tracing_net.h:188`: in slow start
/// `snd_cwnd` below twice `max_packets_out`, otherwise the bit 3 of the byte
/// that holds the bitfield `is_cwnd_limited`, read through
/// `BPF_CORE_READ_BITFIELD`.
#[inline(always)]
fn tcp_is_cwnd_limited(sk: *const u8) -> bool {
    if tcp_in_slow_start(sk) {
        return low32(load32(sk, tcp::SND_CWND))
            < 2_u32.wrapping_mul(low32(load32(sk, tcp::MAX_PACKETS_OUT)));
    }
    (low8(load8(sk, tcp::IS_CWND_LIMITED)) >> 3) & 1 != 0
}

/// `progs/bpf_dctcp_release.c:11` to `:16`, `dctcp_nouse_release`: the
/// `release` operator of a `struct tcp_congestion_ops`, which calls
/// `bpf_setsockopt(sk, SOL_TCP, TCP_CONGESTION, "cubic", 6)`, a helper the
/// kernel leaves out of the `release` operator. "rel_setsockopt" of
/// `prog_tests/bpf_tcp_ca.c` states `ASSERT_ERR_PTR(rel_skel)` with
/// "program of this type cannot use helper bpf_setsockopt": the kernel ends
/// the load, which reads as [`ended`] at the call.
const _: () = {
    #[inline(never)]
    fn dctcp_nouse_release(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended();
        0
    }

    breaks!(dctcp_nouse_release => [LinuxSafe, XDP]);
};

/// `progs/tcp_ca_incompl_cong_ops.c:9` to `:22`, `progs/tcp_ca_update.c:9`
/// to `:43` and `progs/tcp_ca_write_sk_pacing.c:9` to `:60`: the `ssthresh`
/// and `undo_cwnd` operators of three `struct tcp_congestion_ops`, which
/// return `snd_ssthresh` and `snd_cwnd` of `tcp_sk(sk)`
/// (`incompl_cong_ops_ssthresh`, `incompl_cong_ops_undo_cwnd`,
/// `ca_update_ssthresh`, `ca_update_undo_cwnd`, `write_sk_pacing_ssthresh`,
/// `write_sk_pacing_undo_cwnd`); `ca_update_1_init` and `ca_update_2_init`,
/// which add 1 to the globals `ca1_cnt` and `ca2_cnt`, and the empty
/// `ca_update_cong_control`; `write_sk_pacing_init`, which turns
/// `sk_pacing_status` from `SK_PACING_NONE` (0) into `SK_PACING_NEEDED` (1)
/// through `__sync_bool_compare_and_swap` (`ENABLE_ATOMICS_TESTS`, which the
/// selftests define); and `write_sk_pacing_cong_control`, which writes
/// `sk_pacing_rate` with the least of `((snd_cwnd * mss_cache *
/// USEC_PER_SEC) << 3) / (srtt_us ?: 1U << 3)` and `sk_max_pacing_rate`, and
/// `app_limited` with `delivered` plus the packets in flight (`packets_out -
/// (sacked_out + lost_out) + retrans_out`), or 1 where that sum stands zero.
/// "incompl_cong_ops", "update_ca" and "write_sk_pacing" of
/// `prog_tests/bpf_tcp_ca.c` state `ASSERT_OK_PTR` on
/// `tcp_ca_incompl_cong_ops__open_and_load()`,
/// `tcp_ca_update__open_and_load()` and
/// `tcp_ca_write_sk_pacing__open_and_load()`: the kernel loads the eleven
/// programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro window($($name:ident: $field:ident;)+) {
        $(
            #[inline(never)]
            fn $name(
                context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
            ) -> u64 {
                let sk = trusted_argument::<kernel::TcpSock>(
                    ptr::from_ref(context).cast::<u8>(),
                    0,
                );
                u64::from(sk.$field)
            }
        )+

        pending!($($name,)+ => [LinuxSafe, XDP]);
    }

    window!(
        incompl_cong_ops_ssthresh: snd_ssthresh;
        incompl_cong_ops_undo_cwnd: snd_cwnd;
        ca_update_ssthresh: snd_ssthresh;
        ca_update_undo_cwnd: snd_cwnd;
        write_sk_pacing_ssthresh: snd_ssthresh;
        write_sk_pacing_undo_cwnd: snd_cwnd;
    );

    #[inline(never)]
    fn ca_update_1_init(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        ca1_cnt: &mut i32,
    ) -> u64 {
        *ca1_cnt = ca1_cnt.wrapping_add(1);
        0
    }

    #[inline(never)]
    fn ca_update_2_init(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        ca2_cnt: &mut i32,
    ) -> u64 {
        *ca2_cnt = ca2_cnt.wrapping_add(1);
        0
    }

    #[inline(never)]
    fn ca_update_cong_control(
        _context: &BpfRawTracepointArgs<4, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn write_sk_pacing_init(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        // SAFETY: `sk + 516` addresses the 4-byte `sk_pacing_status` of the
        // trusted socket the operator receives, which the kernel admits
        // atomics on.
        let status = unsafe {
            AtomicU32::from_ptr(
                sk.wrapping_offset(tcp::SK_PACING_STATUS).cast(),
            )
        };
        let _ = status.compare_exchange(0, 1, SeqCst, SeqCst);
        0
    }

    #[inline(never)]
    fn write_sk_pacing_cong_control(
        context: &BpfRawTracepointArgs<4, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let tp = sk;
        let cwnd_mss = low32(load32(tp, tcp::SND_CWND))
            .wrapping_mul(low32(load32(tp, tcp::MSS_CACHE)));
        let srtt = match low32(load32(tp, tcp::SRTT_US)) {
            0 => 1 << 3,
            srtt => srtt,
        };
        let rate = div64(
            u64::from(cwnd_mss).wrapping_mul(1_000_000) << 3,
            u64::from(srtt),
        );
        let max_rate = load64(sk, tcp::SK_MAX_PACING_RATE);
        store64(
            sk,
            tcp::SK_PACING_RATE,
            if rate < max_rate { rate } else { max_rate },
        );
        let left_out = low32(load32(tp, tcp::SACKED_OUT))
            .wrapping_add(low32(load32(tp, tcp::LOST_OUT)));
        let in_flight = low32(load32(tp, tcp::PACKETS_OUT))
            .wrapping_sub(left_out)
            .wrapping_add(low32(load32(tp, tcp::RETRANS_OUT)));
        let limited =
            match low32(load32(tp, tcp::DELIVERED)).wrapping_add(in_flight) {
                0 => 1,
                limited => limited,
            };
        store32(tp, tcp::APP_LIMITED, u64::from(limited));
        0
    }

    holds!(
        ca_update_1_init,
        ca_update_2_init,
        ca_update_cong_control,
        => [LinuxSafe, XDP]
    );
    pending!(
        write_sk_pacing_init,
        write_sk_pacing_cong_control,
        => [LinuxSafe, XDP]
    );
};

/// `progs/tcp_ca_kfunc.c:7` to `:127`: the twelve operators of the `struct
/// tcp_congestion_ops` `tcp_ca_kfunc`, each calling the BBR, DCTCP and CUBIC
/// operators the kernel exports as kfuncs: `init` (`bbr_init`, `dctcp_init`,
/// `cubictcp_init`), `in_ack_event` (`dctcp_update_alpha`), `cong_control`
/// (`bbr_main`), `cong_avoid` (`cubictcp_cong_avoid`), `sndbuf_expand`
/// (`bbr_sndbuf_expand`), `undo_cwnd` (`bbr_undo_cwnd`, `dctcp_cwnd_undo`),
/// `cwnd_event` (`dctcp_cwnd_event`), `cwnd_event_tx_start` (the three
/// `*_cwnd_event_tx_start`), `ssthresh` (`bbr_ssthresh`, `dctcp_ssthresh`,
/// `cubictcp_recalc_ssthresh`), `min_tso_segs` (`bbr_min_tso_segs`),
/// `set_state` (the three `*_state`) and `pkts_acked` (`cubictcp_acked`),
/// returning the answer of the last call where the operator returns `u32`.
/// "tcp_ca_kfunc" of `prog_tests/bpf_tcp_ca.c` states
/// `ASSERT_OK_PTR(skel, "tcp_ca_kfunc__open_and_load")`: the kernel loads the
/// twelve programs.
const _: () = {
    #[inline(never)]
    fn init(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        bbr_init(sk);
        dctcp_init(sk);
        cubictcp_init(sk);
        0
    }

    #[inline(never)]
    fn in_ack_event(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let flags = low32(load32(context, 8));
        dctcp_update_alpha(sk, u64::from(flags));
        0
    }

    #[inline(never)]
    fn cong_control(
        context: &BpfRawTracepointArgs<4, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let ack = low32(load32(context, 8));
        let flag = low32(load32(context, 16)).cast_signed();
        let rs = trusted_argument::<kernel::RateSample>(context, 3)
            .as_ptr()
            .cast::<u8>();
        bbr_main(sk, u64::from(ack), i64::from(flag).cast_unsigned(), rs);
        0
    }

    #[inline(never)]
    fn cong_avoid(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let ack = low32(load32(context, 8));
        let acked = low32(load32(context, 16));
        cubictcp_cong_avoid(sk, u64::from(ack), u64::from(acked));
        0
    }

    #[inline(never)]
    fn sndbuf_expand(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        bbr_sndbuf_expand(sk)
    }

    #[inline(never)]
    fn undo_cwnd(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        bbr_undo_cwnd(sk);
        dctcp_cwnd_undo(sk)
    }

    #[inline(never)]
    fn cwnd_event(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let event = low32(load32(context, 8));
        dctcp_cwnd_event(sk, u64::from(event));
        0
    }

    #[inline(never)]
    fn cwnd_event_tx_start(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        bbr_cwnd_event_tx_start(sk);
        dctcp_cwnd_event_tx_start(sk);
        cubictcp_cwnd_event_tx_start(sk);
        0
    }

    #[inline(never)]
    fn ssthresh(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        bbr_ssthresh(sk);
        dctcp_ssthresh(sk);
        cubictcp_recalc_ssthresh(sk)
    }

    #[inline(never)]
    fn min_tso_segs(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        bbr_min_tso_segs(sk)
    }

    #[inline(never)]
    fn set_state(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let new_state = low8(load8(context, 8));
        bbr_set_state(sk, u64::from(new_state));
        dctcp_state(sk, u64::from(new_state));
        cubictcp_state(sk, u64::from(new_state));
        0
    }

    #[inline(never)]
    fn pkts_acked(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let sample = trusted_argument::<kernel::AckSample>(context, 1)
            .as_ptr()
            .cast::<u8>();
        cubictcp_acked(sk, sample);
        0
    }

    pending!(
        init,
        in_ack_event,
        cong_control,
        cong_avoid,
        sndbuf_expand,
        undo_cwnd,
        cwnd_event,
        cwnd_event_tx_start,
        ssthresh,
        min_tso_segs,
        set_state,
        pkts_acked,
        => [LinuxSafe, XDP]
    );
};

/// `progs/bpf_cc_cubic.c:20` to `:178`: the seven operators of the `struct
/// tcp_congestion_ops` `cc_cubic`, `bpf_cubic_init`,
/// `bpf_cubic_cwnd_event_tx_start`, `bpf_cubic_recalc_ssthresh`,
/// `bpf_cubic_state`, `bpf_cubic_acked` and `bpf_cubic_undo_cwnd` calling the
/// CUBIC and Reno kfuncs, and `bpf_cubic_cong_control`, which in the states
/// `TCP_CA_CWR` (2) and `TCP_CA_Recovery` (3) of `icsk_ca_state` runs
/// `tcp_cwnd_reduction` (the proportional rate reduction over `prr_delivered`
/// and `prr_out`, writing `snd_cwnd`) with `rs->acked_sacked` (52) and
/// `rs->losses` (48) and, past `high_seq` with `snd_ssthresh` below
/// `TCP_INFINITE_SSTHRESH` (0x7fffffff) in `TCP_CA_CWR`, writes `snd_cwnd`
/// and `snd_cwnd_stamp`; otherwise, where `tcp_may_raise_cwnd` holds
/// (`FLAG_FORWARD_PROGRESS` 0x2004 for a `reordering` past 12,
/// `FLAG_DATA_ACKED` 0x4 otherwise), it calls `cubictcp_cong_avoid` and
/// writes `snd_cwnd_stamp`; last `tcp_update_pacing_rate` writes
/// `sk_pacing_rate` with the least of `mss_cache * ((USEC_PER_SEC / 100) <<
/// 3)`, times 200 below half `snd_ssthresh` and 120 otherwise, times the
/// larger of `snd_cwnd` and `packets_out`, divided by a nonzero `srtt_us`,
/// and `sk_max_pacing_rate`. "cc_cubic" of `prog_tests/bpf_tcp_ca.c` states
/// `ASSERT_OK_PTR(cc_cubic_skel, "bpf_cc_cubic__open_and_load")`: the kernel
/// loads the seven programs.
const _: () = {
    #[inline(always)]
    fn tcp_update_pacing_rate(sk: *mut u8) {
        let tp = sk;
        let mut rate = u64::from(low32(load32(tp, tcp::MSS_CACHE)))
            .wrapping_mul((1_000_000 / 100) << 3);
        if low32(load32(tp, tcp::SND_CWND))
            < low32(load32(tp, tcp::SND_SSTHRESH)) / 2
        {
            rate = rate.wrapping_mul(200);
        } else {
            rate = rate.wrapping_mul(120);
        }
        let cwnd = low32(load32(tp, tcp::SND_CWND));
        let packets_out = low32(load32(tp, tcp::PACKETS_OUT));
        rate = rate.wrapping_mul(u64::from(if cwnd > packets_out {
            cwnd
        } else {
            packets_out
        }));
        if low32(load32(tp, tcp::SRTT_US)) != 0 {
            rate = div64(rate, u64::from(low32(load32(tp, tcp::SRTT_US))));
        }
        let max_rate = load64(sk, tcp::SK_MAX_PACING_RATE);
        store64(
            sk,
            tcp::SK_PACING_RATE,
            if rate < max_rate { rate } else { max_rate },
        );
    }

    #[inline(always)]
    fn tcp_cwnd_reduction(
        sk: *mut u8,
        newly_acked_sacked: i32,
        newly_lost: i32,
        flag: i32,
    ) {
        let tp = sk;
        let mut sndcnt: i32;
        let pkts_in_flight = low32(load32(tp, tcp::PACKETS_OUT))
            .wrapping_sub(
                low32(load32(tp, tcp::SACKED_OUT))
                    .wrapping_add(low32(load32(tp, tcp::LOST_OUT))),
            )
            .wrapping_add(low32(load32(tp, tcp::RETRANS_OUT)));
        let delta = low32(load32(tp, tcp::SND_SSTHRESH))
            .wrapping_sub(pkts_in_flight)
            .cast_signed();
        if newly_acked_sacked <= 0 || low32(load32(tp, tcp::PRIOR_CWND)) == 0 {
            return;
        }
        let prr_delivered = low32(load32(tp, tcp::PRR_DELIVERED))
            .wrapping_add(newly_acked_sacked.cast_unsigned());
        if delta < 0 {
            let dividend = u64::from(low32(load32(tp, tcp::SND_SSTHRESH)))
                .wrapping_mul(u64::from(prr_delivered))
                .wrapping_add(u64::from(low32(load32(tp, tcp::PRIOR_CWND))))
                .wrapping_sub(1);
            sndcnt = low32(div64(
                dividend,
                u64::from(low32(load32(tp, tcp::PRIOR_CWND))),
            ))
            .wrapping_sub(low32(load32(tp, tcp::PRR_OUT)))
            .cast_signed();
        } else {
            let fresh =
                prr_delivered.wrapping_sub(low32(load32(tp, tcp::PRR_OUT)));
            sndcnt = if fresh > newly_acked_sacked.cast_unsigned() {
                fresh
            } else {
                newly_acked_sacked.cast_unsigned()
            }
            .cast_signed();
            if flag & 0x400 != 0 && newly_lost == 0 {
                sndcnt = sndcnt.wrapping_add(1);
            }
            sndcnt = if delta < sndcnt { delta } else { sndcnt };
        }
        let floor = i32::from(low32(load32(tp, tcp::PRR_OUT)) == 0);
        sndcnt = if sndcnt > floor { sndcnt } else { floor };
        store32(
            tp,
            tcp::SND_CWND,
            u64::from(pkts_in_flight.wrapping_add(sndcnt.cast_unsigned())),
        );
    }

    #[inline(never)]
    fn bpf_cubic_init(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        cubictcp_init(sk);
        0
    }

    #[inline(never)]
    fn bpf_cubic_cwnd_event_tx_start(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        cubictcp_cwnd_event_tx_start(sk);
        0
    }

    #[inline(never)]
    fn bpf_cubic_cong_control(
        context: &BpfRawTracepointArgs<4, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let ack = low32(load32(context, 8));
        let flag = low32(load32(context, 16)).cast_signed();
        let rs = trusted_argument::<kernel::RateSample>(context, 3);
        let tp = sk;
        let state = u32::from(low8(load8(sk, tcp::ICSK_CA_STATE)) & 0x1f);
        if ((1 << 2) | (1 << 3)) & 1_u32.wrapping_shl(state) != 0 {
            tcp_cwnd_reduction(
                sk,
                rs.acked_sacked.cast_signed(),
                rs.losses,
                flag,
            );
            if !before(
                low32(load32(tp, tcp::SND_UNA)),
                low32(load32(tp, tcp::HIGH_SEQ)),
            ) && low32(load32(tp, tcp::SND_SSTHRESH)) < 0x7fffffff
                && u32::from(low8(load8(sk, tcp::ICSK_CA_STATE)) & 0x1f) == 2
            {
                store32(
                    tp,
                    tcp::SND_CWND,
                    u64::from(low32(load32(tp, tcp::SND_SSTHRESH))),
                );
                store32(tp, tcp::SND_CWND_STAMP, bpf_jiffies64());
            }
        } else if if low32(load32(tp, tcp::REORDERING)) > 12 {
            flag & 0x2004 != 0
        } else {
            flag & 0x4 != 0
        } {
            cubictcp_cong_avoid(sk, u64::from(ack), u64::from(rs.acked_sacked));
            store32(tp, tcp::SND_CWND_STAMP, bpf_jiffies64());
        }
        tcp_update_pacing_rate(sk);
        0
    }

    #[inline(never)]
    fn bpf_cubic_recalc_ssthresh(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        cubictcp_recalc_ssthresh(sk)
    }

    #[inline(never)]
    fn bpf_cubic_state(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let new_state = low8(load8(context, 8));
        cubictcp_state(sk, u64::from(new_state));
        0
    }

    #[inline(never)]
    fn bpf_cubic_acked(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let sample = trusted_argument::<kernel::AckSample>(context, 1)
            .as_ptr()
            .cast::<u8>();
        cubictcp_acked(sk, sample);
        0
    }

    #[inline(never)]
    fn bpf_cubic_undo_cwnd(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        tcp_reno_undo_cwnd(sk)
    }

    pending!(
        bpf_cubic_init,
        bpf_cubic_cwnd_event_tx_start,
        bpf_cubic_cong_control,
        bpf_cubic_recalc_ssthresh,
        bpf_cubic_state,
        bpf_cubic_acked,
        bpf_cubic_undo_cwnd,
        => [LinuxSafe, XDP]
    );
};

/// `progs/bpf_dctcp.c:13` to `:258`: the seven operators of the `struct
/// tcp_congestion_ops` `dctcp` and `dctcp_nouse` over `struct bpf_dctcp` in
/// `inet_csk_ca(sk)` (`old_delivered` 0, `old_delivered_ce` 4,
/// `prior_rcv_nxt` 8, `dctcp_alpha` 12, `next_seq` 16, `ce_state` 20,
/// `loss_cwnd` 24): `bpf_dctcp_init`, which without `TCP_ECN_OK` (1) in
/// `ecn_flags` and with a nonempty `const volatile` `fallback_cc` switches
/// `TCP_CONGESTION` (13 of `SOL_TCP` 6) to `fallback_cc`, `"bpf_dctcp"` and
/// `fallback_cc` again through `bpf_setsockopt`, adding 1 to `ebusy_cnt` for
/// each `-EBUSY` (-16), stores the answer for `"cdg"` into `tcp_cdg_res` and
/// reads the name back into `cc_res`; and otherwise writes `prior_rcv_nxt`,
/// `dctcp_alpha` (the least of `dctcp_alpha_on_init` 1024 and
/// `DCTCP_MAX_ALPHA` 1024), `loss_cwnd` and `ce_state`, moves the value
/// `sk_stg_map` (socket storage, an `int`) holds for the socket into
/// `stg_result`, deleting it, and runs `dctcp_reset`; `bpf_dctcp_ssthresh`;
/// `bpf_dctcp_update_alpha`, which past `next_seq` moves `dctcp_alpha` by
/// `g = 1/2^4` towards the share of CE-marked deliveries; `bpf_dctcp_state`,
/// which reacts to the loss on entering `TCP_CA_Recovery` (3) from another
/// `icsk_ca_state`; `bpf_dctcp_cwnd_event`, which for `CA_EVENT_ECN_IS_CE`
/// (5) and `CA_EVENT_ECN_NO_CE` (4) runs `dctcp_ece_ack_update` (an
/// acknowledgement through `bpf_tcp_send_ack` where `icsk_ack.pending` holds
/// `ICSK_ACK_TIMER` (2), `ICSK_ACK_NOW` (8) set, `TCP_ECN_DEMAND_CWR` (4) of
/// `ecn_flags` set or cleared) and for `CA_EVENT_LOSS` (3) reacts to the
/// loss; `bpf_dctcp_cwnd_undo`; and `bpf_dctcp_cong_avoid`, which calls
/// `tcp_reno_cong_avoid`. "dctcp" of `prog_tests/bpf_tcp_ca.c` states
/// `ASSERT_OK_PTR(dctcp_skel, "bpf_dctcp__open_and_load")`: the kernel loads
/// the seven programs.
const _: () = {
    static SK_STG_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 4, 0, BPF_F_NO_PREALLOC);

    const NEXT_SEQ: isize = 16;

    #[repr(C)]
    struct Bss {
        cc_res: [u8; 16],
        tcp_cdg_res: i32,
        stg_result: i32,
        ebusy_cnt: i32,
    }

    #[inline(always)]
    fn ca(sk: *mut u8) -> *mut u8 {
        sk.wrapping_offset(tcp::ICSK_CA_PRIV)
    }

    #[inline(always)]
    fn dctcp_reset(tp: *mut u8, ca: *mut u8) {
        store32(ca, NEXT_SEQ, u64::from(low32(load32(tp, tcp::SND_NXT))));
        store32(ca, 0, u64::from(low32(load32(tp, tcp::DELIVERED))));
        store32(ca, 4, u64::from(low32(load32(tp, tcp::DELIVERED_CE))));
    }

    #[inline(always)]
    fn dctcp_react_to_loss(sk: *mut u8) {
        let ca = ca(sk);
        let tp = sk;
        store32(ca, 24, u64::from(low32(load32(tp, tcp::SND_CWND))));
        let half = low32(load32(tp, tcp::SND_CWND)) >> 1;
        store32(
            tp,
            tcp::SND_SSTHRESH,
            u64::from(if half > 2 { half } else { 2 }),
        );
    }

    #[inline(always)]
    fn dctcp_ece_ack_cwr(sk: *mut u8, ce_state: u32) {
        let flags = low8(load8(sk, tcp::ECN_FLAGS));
        if ce_state == 1 {
            store8(sk, tcp::ECN_FLAGS, u64::from(flags | 4));
        } else {
            store8(sk, tcp::ECN_FLAGS, u64::from(flags & !4));
        }
    }

    #[inline(always)]
    fn dctcp_ece_ack_update(
        sk: *mut u8,
        evt: u32,
        prior_rcv_nxt: *mut u8,
        ce_state: *mut u8,
    ) {
        let new_ce_state = u32::from(evt == 5);
        if low32(load32(ce_state, 0)) != new_ce_state {
            if low8(load8(sk, tcp::ICSK_ACK_PENDING)) & 2 != 0 {
                dctcp_ece_ack_cwr(sk, low32(load32(ce_state, 0)));
                bpf_tcp_send_ack(
                    sk,
                    u64::from(low32(load32(prior_rcv_nxt, 0))),
                );
            }
            let pending = low8(load8(sk, tcp::ICSK_ACK_PENDING));
            store8(sk, tcp::ICSK_ACK_PENDING, u64::from(pending | 8));
        }
        store32(prior_rcv_nxt, 0, u64::from(low32(load32(sk, tcp::RCV_NXT))));
        store32(ce_state, 0, u64::from(new_ce_state));
        dctcp_ece_ack_cwr(sk, new_ce_state);
    }

    #[inline(never)]
    fn bpf_dctcp_init(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        fallback_cc: &[u8; 16],
        bss: &mut Bss,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let sk_stg_map = &raw const SK_STG_MAP;
        let tp = sk;
        let ca = ca(sk);
        if low8(load8(tp, tcp::ECN_FLAGS)) & 1 == 0 && fallback_cc[0] != 0 {
            if bpf_setsockopt(sk, 6, 13, fallback_cc.as_ptr(), 16).cast_signed()
                == -16
            {
                bss.ebusy_cnt = bss.ebusy_cnt.wrapping_add(1);
            }
            if bpf_setsockopt(sk, 6, 13, b"bpf_dctcp\0".as_ptr(), 10)
                .cast_signed()
                == -16
            {
                bss.ebusy_cnt = bss.ebusy_cnt.wrapping_add(1);
            }
            if bpf_setsockopt(sk, 6, 13, fallback_cc.as_ptr(), 16).cast_signed()
                == -16
            {
                bss.ebusy_cnt = bss.ebusy_cnt.wrapping_add(1);
            }
            bss.tcp_cdg_res =
                low32(bpf_setsockopt(sk, 6, 13, b"cdg\0".as_ptr(), 4))
                    .cast_signed();
            bpf_getsockopt(sk, 6, 13, bss.cc_res.as_mut_ptr(), 16);
            return 0;
        }
        store32(ca, 8, u64::from(low32(load32(tp, tcp::RCV_NXT))));
        store32(ca, 12, 1024);
        store32(ca, 24, 0);
        store32(ca, 20, 0);
        let stg = bpf_sk_storage_get(sk_stg_map, tp.cast(), ptr::null_mut(), 0);
        if !stg.is_null() {
            bss.stg_result = low32(load32(stg, 0)).cast_signed();
            bpf_sk_storage_delete(sk_stg_map, tp.cast());
        }
        dctcp_reset(tp, ca);
        0
    }

    #[inline(never)]
    fn bpf_dctcp_ssthresh(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let ca = ca(sk);
        let tp = sk;
        store32(ca, 24, u64::from(low32(load32(tp, tcp::SND_CWND))));
        let cwnd = low32(load32(tp, tcp::SND_CWND));
        let target =
            cwnd.wrapping_sub(cwnd.wrapping_mul(low32(load32(ca, 12))) >> 11);
        u64::from(if target > 2 { target } else { 2 })
    }

    #[inline(never)]
    fn bpf_dctcp_update_alpha(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let tp = sk;
        let ca = ca(sk);
        if !before(low32(load32(tp, tcp::SND_UNA)), low32(load32(ca, NEXT_SEQ)))
        {
            let mut delivered_ce = low32(load32(tp, tcp::DELIVERED_CE))
                .wrapping_sub(low32(load32(ca, 4)));
            let mut alpha = low32(load32(ca, 12));
            let x = alpha;
            let y = alpha >> 4;
            alpha = alpha.wrapping_sub(if x == 0 {
                y
            } else if y == 0 {
                x
            } else if x < y {
                x
            } else {
                y
            });
            if delivered_ce != 0 {
                let delivered = low32(load32(tp, tcp::DELIVERED))
                    .wrapping_sub(low32(load32(ca, 0)));
                delivered_ce <<= 10 - 4;
                delivered_ce = div32(
                    delivered_ce,
                    if 1 > delivered { 1 } else { delivered },
                );
                let sum = alpha.wrapping_add(delivered_ce);
                alpha = if sum < 1024 { sum } else { 1024 };
            }
            store32(ca, 12, u64::from(alpha));
            dctcp_reset(tp, ca);
        }
        0
    }

    #[inline(never)]
    fn bpf_dctcp_state(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let new_state = low8(load8(context, 8));
        if new_state == 3
            && new_state != low8(load8(sk, tcp::ICSK_CA_STATE)) & 0x1f
        {
            dctcp_react_to_loss(sk);
        }
        0
    }

    #[inline(never)]
    fn bpf_dctcp_cwnd_event(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let ev = low32(load32(context, 8));
        let ca = ca(sk);
        match ev {
            5 | 4 => dctcp_ece_ack_update(
                sk,
                ev,
                ca.wrapping_add(8),
                ca.wrapping_add(20),
            ),
            3 => dctcp_react_to_loss(sk),
            _ => {}
        }
        0
    }

    #[inline(never)]
    fn bpf_dctcp_cwnd_undo(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let ca = ca(sk);
        let cwnd = low32(load32(sk, tcp::SND_CWND));
        let loss_cwnd = low32(load32(ca, 24));
        u64::from(if cwnd > loss_cwnd { cwnd } else { loss_cwnd })
    }

    #[inline(never)]
    fn bpf_dctcp_cong_avoid(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let ack = low32(load32(context, 8));
        let acked = low32(load32(context, 16));
        tcp_reno_cong_avoid(sk, u64::from(ack), u64::from(acked));
        0
    }

    pending!(
        bpf_dctcp_init,
        bpf_dctcp_ssthresh,
        bpf_dctcp_update_alpha,
        bpf_dctcp_state,
        bpf_dctcp_cwnd_event,
        bpf_dctcp_cwnd_undo,
        bpf_dctcp_cong_avoid,
        => [LinuxSafe, XDP]
    );
};

/// `progs/bpf_qdisc_fail__incompl_ops.c:8` to `:41`: the four operators of
/// the `struct Qdisc_ops` `test`, which leaves out `init`:
/// `bpf_qdisc_test_enqueue`, which drops `skb` into `to_free` and returns
/// `NET_XMIT_DROP` (1); `bpf_qdisc_test_dequeue`, which returns null; and
/// the empty `bpf_qdisc_test_reset` and `bpf_qdisc_test_destroy`.
/// `prog_tests/bpf_qdisc.c` states `ASSERT_OK_PTR(skel, ...)` on
/// `bpf_qdisc_fail__incompl_ops__open_and_load()` and `ASSERT_ERR_PTR` on the
/// attach alone: the kernel loads the four programs.
const _: () = {
    #[inline(never)]
    fn bpf_qdisc_test_enqueue(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let skb = referenced_argument::<kernel::SkBuff>(context, 0);
        let to_free =
            trusted_argument::<kernel::BpfSkBuffPtr>(context, 2).get();
        bpf_qdisc_skb_drop(skb, to_free);
        1
    }

    #[inline(never)]
    fn bpf_qdisc_test_dequeue(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn bpf_qdisc_test_reset(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn bpf_qdisc_test_destroy(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    holds!(
        bpf_qdisc_test_dequeue,
        bpf_qdisc_test_reset,
        bpf_qdisc_test_destroy,
        => [LinuxSafe, XDP]
    );
    pending!(bpf_qdisc_test_enqueue => [LinuxSafe, XDP]);
};

/// `progs/bpf_smc.c:137` to `:267`: `bpf_smc_release`
/// (`fentry/smc_release`), which adds 1 to `smc_cnt` where
/// `sock->sk->__sk_common.skc_state` (`sk` 24 of `struct socket`,
/// `skc_state` 18) stands apart from `BPF_SMC_LISTEN` (10);
/// `bpf_smc_switch_to_fallback` (`fentry/smc_switch_to_fallback`), which
/// adds 1 to `fallback_cnt` for a non-null `smc` whose `listen_smc` stands
/// null; `smc_run` (`fmod_ret/update_socket_protocol`), which returns
/// `protocol` past a `family` apart from `AF_INET` (2) and `AF_INET6` (10),
/// a `type & 0xf` apart from `SOCK_STREAM` (1), a `protocol` apart from 0 and
/// `IPPROTO_TCP` (6), a null current task and a null `hs_ctrl` of
/// `task->nsproxy->net_ns`, and `IPPROTO_SMC` (256) otherwise; and the
/// `struct smc_hs_ctrl` operators `bpf_smc_set_tcp_option_cond` and
/// `bpf_smc_set_tcp_option`, which return `smc_check` of the addresses of
/// the request or the socket (`skc_daddr` 0, `skc_rcv_saddr` 4): the `mode`
/// `smc_policy_ip` (`BPF_MAP_TYPE_HASH`, an 8-byte key of `sip` and `dip`, a
/// 1-byte value) holds for them, or the global `default_ip_strat_value` at a
/// null answer. The `___local` flavours read at the offsets the loader
/// relocates them to: `listen_smc` 1584 of `struct smc_sock`, `nsproxy` 2352
/// of `struct task_struct`, `net_ns` 40 of `struct nsproxy` and `smc.hs_ctrl`
/// of `struct net` (`smc` 4208, `hs_ctrl` 56 of `struct netns_smc`), which
/// `bpf_core_field_exists` finds under `CONFIG_SMC`. `smc_run` takes the 3
/// arguments of `update_socket_protocol(int family, int type, int
/// protocol)` and the return slot as its context. `prog_tests/test_bpf_smc.c`
/// states `ASSERT_OK_PTR(skel, "bpf_smc__open_and_load")`: the kernel loads the
/// five programs.
const _: () = {
    static SMC_POLICY_IP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 8, 1, 128, BPF_F_NO_PREALLOC);

    #[inline(always)]
    fn smc_check(
        smc_policy_ip: &'static BpfMap,
        default_ip_strat_value: &bool,
        src: u32,
        dst: u32,
    ) -> u64 {
        let key: [u32; 2] = [src, dst];
        let value = bpf_map_lookup_elem(smc_policy_ip, key.as_ptr().cast());
        if value.is_null() {
            u64::from(*default_ip_strat_value)
        } else {
            load8(value, 0)
        }
    }

    #[inline(never)]
    fn bpf_smc_release(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        smc_cnt: &mut i32,
    ) -> u64 {
        let sock = kernel_pointer::<kernel::Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let sk = kernel_pointer::<kernel::Sock>(probe64(
            sock,
            field!(Socket, sk).cast_signed(),
        ));
        if probe8(sk, field!(Sock, __sk_common.skc_state).cast_signed()) == 10 {
            return 0;
        }
        *smc_cnt = smc_cnt.wrapping_add(1);
        0
    }

    #[inline(never)]
    fn bpf_smc_switch_to_fallback(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        fallback_cnt: &mut i32,
    ) -> u64 {
        let smc = kernel_pointer::<kernel::SmcSock>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        if !smc.is_null()
            && probe64(smc, field!(SmcSock, listen_smc).cast_signed()) == 0
        {
            *fallback_cnt = fallback_cnt.wrapping_add(1);
        }
        0
    }

    #[inline(never)]
    fn smc_run(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_MODIFY_RETURN,
        >,
        task: Option<&kernel::TaskStruct>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let family = low32(load32(context, 0)).cast_signed();
        let r#type = low32(load32(context, 8)).cast_signed();
        let protocol = low32(load32(context, 16)).cast_signed();
        let protocol_out = i64::from(protocol).cast_unsigned();
        if family != 2 && family != 10 {
            return protocol_out;
        }
        if r#type & 0xf != 1 {
            return protocol_out;
        }
        if protocol != 0 && protocol != 6 {
            return protocol_out;
        }
        let Some(task) = task else {
            return protocol_out;
        };
        let nsproxy = kernel_pointer::<kernel::Nsproxy>(task.nsproxy);
        let net = kernel_pointer::<kernel::Net>(probe64(
            nsproxy,
            field!(Nsproxy, net_ns).cast_signed(),
        ));
        if probe64(net, field!(Net, smc.hs_ctrl).cast_signed()) == 0 {
            return protocol_out;
        }
        256
    }

    #[inline(never)]
    fn bpf_smc_set_tcp_option_cond(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        default_ip_strat_value: &bool,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let ireq = trusted_argument::<kernel::InetRequestSock>(context, 1);
        let smc_policy_ip = &SMC_POLICY_IP;
        smc_check(
            smc_policy_ip,
            default_ip_strat_value,
            ireq.req.__req_common.skc_daddr,
            ireq.req.__req_common.skc_rcv_saddr,
        )
    }

    #[inline(never)]
    fn bpf_smc_set_tcp_option(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        default_ip_strat_value: &bool,
    ) -> u64 {
        let tp = trusted_argument::<kernel::TcpSock>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let smc_policy_ip = &SMC_POLICY_IP;
        let common = &tp.inet_conn.icsk_inet.sk.__sk_common;
        smc_check(
            smc_policy_ip,
            default_ip_strat_value,
            common.skc_rcv_saddr,
            common.skc_daddr,
        )
    }

    pending!(
        bpf_smc_release,
        bpf_smc_switch_to_fallback,
        smc_run,
        bpf_smc_set_tcp_option_cond,
        bpf_smc_set_tcp_option,
        => [LinuxSafe, XDP]
    );
};

/// `progs/bpf_cubic.c:17` to `:554`: the seven operators of the `struct
/// tcp_congestion_ops` `cubic` over `struct bpf_bictcp` in `inet_csk_ca(sk)`
/// (`cnt` 0, `last_max_cwnd` 4, `last_cwnd` 8, `last_time` 12,
/// `bic_origin_point` 16, `bic_K` 20, `delay_min` 24, `epoch_start` 28,
/// `ack_cnt` 32, `tcp_cwnd` 36, `sample_cnt` 42, `found` 43, `round_start`
/// 44, `end_seq` 48, `last_ack` 52, `curr_rtt` 56), with the `static`
/// tunables the program leaves unwritten read as their values
/// (`fast_convergence` 1, `beta` 717, `initial_ssthresh` 0, `bic_scale` 41,
/// `tcp_friendliness` 1, `hystart` 1, `hystart_detect` 3,
/// `hystart_low_window` 16, `hystart_ack_delta_us` 2000, `cube_rtt_scale`
/// 410, `beta_scale` 15, `cube_factor` `(1 << 40) / 410`): `bpf_cubic_init`,
/// which sets `TCP_NODELAY` (1 of `SOL_TCP` 6) through `bpf_setsockopt`,
/// setting `nodelay_init_reject` at `-EOPNOTSUPP` (-95), and resets the
/// state and the hybrid start; `bpf_cubic_cwnd_event_tx_start`, which sets
/// `TCP_NODELAY` the same way and moves `epoch_start` by the idle time past
/// `lsndtime`, capped at `tcp_jiffies32`; `bpf_cubic_cong_avoid`, which past
/// `tcp_is_cwnd_limited` runs the slow start through `tcp_slow_start`,
/// `bictcp_update` (the cubic root through the 64-entry table `v`, `fls64`
/// and one Newton step, the target window and the TCP friendliness) and
/// `tcp_cong_avoid_ai`; `bpf_cubic_recalc_ssthresh`; `bpf_cubic_state`, which
/// resets the state on `TCP_CA_Loss` (4); `bpf_cubic_acked`, which sets
/// `bpf_cubic_acked_called`, returns for a negative `sample->rtt_us` (4 of
/// `struct ack_sample`) and inside the first `HZ` of an epoch, keeps the least
/// delay and runs `hystart_update` (the ACK train and the delay detection,
/// `HYSTART_DELAY_THRESH` clamping `delay_min >> 3` into `4000..=16000`);
/// and `bpf_cubic_undo_cwnd`, which calls `tcp_reno_undo_cwnd`. `HZ` reads
/// as `CONFIG_HZ`, the `__kconfig` extern the loader fills, an argument.
/// "cubic" of `prog_tests/bpf_tcp_ca.c` states `ASSERT_OK_PTR(cubic_skel,
/// "bpf_cubic__open_and_load")`: the kernel loads the seven programs.
const _: () = {
    const CNT: isize = 0;
    const LAST_MAX_CWND: isize = 4;
    const LAST_CWND: isize = 8;
    const LAST_TIME: isize = 12;
    const BIC_ORIGIN_POINT: isize = 16;
    const BIC_K: isize = 20;
    const DELAY_MIN: isize = 24;
    const EPOCH_START: isize = 28;
    const ACK_CNT: isize = 32;
    const TCP_CWND: isize = 36;
    const SAMPLE_CNT: isize = 42;
    const FOUND: isize = 43;
    const ROUND_START: isize = 44;
    const END_SEQ: isize = 48;
    const LAST_ACK: isize = 52;
    const CURR_RTT: isize = 56;
    const BETA: u32 = 717;
    const CUBE_RTT_SCALE: u32 = 41 * 10;
    const BETA_SCALE: u32 = 8 * (1024 + BETA) / 3 / (1024 - BETA);
    const CUBE_FACTOR: u64 = (1_u64 << (10 + 3 * 10)) / (41 * 10);
    const V: [u8; 64] = [
        0, 54, 54, 54, 118, 118, 118, 118, 123, 129, 134, 138, 143, 147, 151,
        156, 157, 161, 164, 168, 170, 173, 176, 179, 181, 185, 187, 190, 192,
        194, 197, 199, 200, 202, 204, 206, 209, 211, 213, 215, 217, 219, 221,
        222, 224, 225, 227, 229, 231, 232, 234, 236, 237, 239, 240, 242, 244,
        245, 246, 248, 250, 251, 252, 254,
    ];

    #[inline(always)]
    fn get(ca: *const u8, off: isize) -> u32 {
        low32(load32(ca, off))
    }

    #[inline(always)]
    fn set(ca: *mut u8, off: isize, value: u32) {
        store32(ca, off, u64::from(value));
    }

    #[inline(always)]
    fn ca(sk: *mut u8) -> *mut u8 {
        sk.wrapping_offset(tcp::ICSK_CA_PRIV)
    }

    #[inline(always)]
    fn jiffies32() -> u32 {
        low32(bpf_jiffies64())
    }

    #[inline(always)]
    fn bictcp_reset(ca: *mut u8) {
        set(ca, CNT, 0);
        set(ca, LAST_MAX_CWND, 0);
        set(ca, LAST_CWND, 0);
        set(ca, LAST_TIME, 0);
        set(ca, BIC_ORIGIN_POINT, 0);
        set(ca, BIC_K, 0);
        set(ca, DELAY_MIN, 0);
        set(ca, EPOCH_START, 0);
        set(ca, ACK_CNT, 0);
        set(ca, TCP_CWND, 0);
        store8(ca, FOUND, 0);
    }

    #[inline(always)]
    fn fls64(mut x: u64) -> i32 {
        let mut num: i32 = 64 - 1;
        if x == 0 {
            return 0;
        }
        if x & (!0_u64 << (64 - 32)) == 0 {
            num -= 32;
            x <<= 32;
        }
        if x & (!0_u64 << (64 - 16)) == 0 {
            num -= 16;
            x <<= 16;
        }
        if x & (!0_u64 << (64 - 8)) == 0 {
            num -= 8;
            x <<= 8;
        }
        if x & (!0_u64 << (64 - 4)) == 0 {
            num -= 4;
            x <<= 4;
        }
        if x & (!0_u64 << (64 - 2)) == 0 {
            num -= 2;
            x <<= 2;
        }
        if x & (!0_u64 << (64 - 1)) == 0 {
            num -= 1;
        }
        num + 1
    }

    #[inline(always)]
    fn bictcp_clock_us(sk: *const u8) -> u32 {
        low32(load64(sk, tcp::TCP_MSTAMP))
    }

    #[inline(always)]
    fn bictcp_hystart_reset(sk: *mut u8) {
        let tp = sk;
        let ca = ca(sk);
        let now = bictcp_clock_us(sk);
        set(ca, LAST_ACK, now);
        set(ca, ROUND_START, now);
        set(ca, END_SEQ, low32(load32(tp, tcp::SND_NXT)));
        set(ca, CURR_RTT, !0);
        store8(ca, SAMPLE_CNT, 0);
    }

    #[inline(always)]
    fn cubic_root(a: u64) -> u32 {
        if a < 64 {
            return (u32::from(V[offset(a)]) + 35) >> 6;
        }
        let b = fls64(a).cast_unsigned();
        let b = ((b * 84) >> 8) - 1;
        let shift = low32(a.wrapping_shr(b * 3));
        if shift >= 64 {
            return 0;
        }
        let mut x = ((u32::from(V[offset(u64::from(shift))]) + 10)
            .wrapping_shl(b))
            >> 6;
        x = (2_u32.wrapping_mul(x)).wrapping_add(low32(div64(
            a,
            u64::from(x).wrapping_mul(u64::from(x.wrapping_sub(1))),
        )));
        x = x.wrapping_mul(341) >> 10;
        x
    }

    #[inline(always)]
    fn bictcp_update(ca: *mut u8, cwnd: u32, acked: u32, config_hz: u64) {
        let mut delta: u32;
        set(ca, ACK_CNT, get(ca, ACK_CNT).wrapping_add(acked));
        if get(ca, LAST_CWND) == cwnd
            && i64::from(
                jiffies32().wrapping_sub(get(ca, LAST_TIME)).cast_signed(),
            )
            .cast_unsigned()
                <= config_hz / 32
        {
            return;
        }
        'tcp_friendliness: {
            if get(ca, EPOCH_START) != 0 && jiffies32() == get(ca, LAST_TIME) {
                break 'tcp_friendliness;
            }
            set(ca, LAST_CWND, cwnd);
            set(ca, LAST_TIME, jiffies32());
            if get(ca, EPOCH_START) == 0 {
                set(ca, EPOCH_START, jiffies32());
                set(ca, ACK_CNT, acked);
                set(ca, TCP_CWND, cwnd);
                if get(ca, LAST_MAX_CWND) <= cwnd {
                    set(ca, BIC_K, 0);
                    set(ca, BIC_ORIGIN_POINT, cwnd);
                } else {
                    set(
                        ca,
                        BIC_K,
                        cubic_root(CUBE_FACTOR.wrapping_mul(u64::from(
                            get(ca, LAST_MAX_CWND).wrapping_sub(cwnd),
                        ))),
                    );
                    set(ca, BIC_ORIGIN_POINT, get(ca, LAST_MAX_CWND));
                }
            }
            let mut t = i64::from(
                jiffies32().wrapping_sub(get(ca, EPOCH_START)).cast_signed(),
            )
            .cast_unsigned()
            .wrapping_mul(div64(1_000_000, config_hz));
            t = t.wrapping_add(u64::from(get(ca, DELAY_MIN)));
            t <<= 10;
            t /= 1_000_000;
            let bic_k = u64::from(get(ca, BIC_K));
            let offs = if t < bic_k { bic_k - t } else { t - bic_k };
            delta = low32(
                u64::from(CUBE_RTT_SCALE)
                    .wrapping_mul(offs)
                    .wrapping_mul(offs)
                    .wrapping_mul(offs)
                    >> (10 + 3 * 10),
            );
            let bic_target = if t < bic_k {
                get(ca, BIC_ORIGIN_POINT).wrapping_sub(delta)
            } else {
                get(ca, BIC_ORIGIN_POINT).wrapping_add(delta)
            };
            if bic_target > cwnd {
                set(ca, CNT, cwnd / (bic_target - cwnd));
            } else {
                set(ca, CNT, 100_u32.wrapping_mul(cwnd));
            }
            if get(ca, LAST_MAX_CWND) == 0 && get(ca, CNT) > 20 {
                set(ca, CNT, 20);
            }
        }
        let scale = BETA_SCALE;
        delta = cwnd.wrapping_mul(scale) >> 3;
        if get(ca, ACK_CNT) > delta && delta != 0 {
            let n = get(ca, ACK_CNT) / delta;
            set(
                ca,
                ACK_CNT,
                get(ca, ACK_CNT).wrapping_sub(n.wrapping_mul(delta)),
            );
            set(ca, TCP_CWND, get(ca, TCP_CWND).wrapping_add(n));
        }
        if get(ca, TCP_CWND) > cwnd {
            delta = get(ca, TCP_CWND) - cwnd;
            let max_cnt = cwnd / delta;
            if get(ca, CNT) > max_cnt {
                set(ca, CNT, max_cnt);
            }
        }
        let cnt = get(ca, CNT);
        set(ca, CNT, if cnt > 2 { cnt } else { 2 });
    }

    #[inline(always)]
    fn hystart_ack_delay(sk: *const u8) -> u32 {
        let rate = load64(sk, tcp::SK_PACING_RATE);
        if rate == 0 {
            return 0;
        }
        let delay = div64(65536 * 4 * 1_000_000, rate);
        low32(if 1000 < delay { 1000 } else { delay })
    }

    #[inline(always)]
    fn hystart_update(sk: *mut u8, delay: u32) {
        let tp = sk;
        let ca = ca(sk);
        let now = bictcp_clock_us(sk);
        if now.wrapping_sub(get(ca, LAST_ACK)).cast_signed() <= 2000 {
            set(ca, LAST_ACK, now);
            let mut threshold =
                get(ca, DELAY_MIN).wrapping_add(hystart_ack_delay(sk));
            if low32(load32(sk, tcp::SK_PACING_STATUS)) == 0 {
                threshold >>= 1;
            }
            if now.wrapping_sub(get(ca, ROUND_START)) > threshold {
                store8(ca, FOUND, 1);
                store32(
                    tp,
                    tcp::SND_SSTHRESH,
                    u64::from(low32(load32(tp, tcp::SND_CWND))),
                );
            }
        }
        if get(ca, CURR_RTT) > delay {
            set(ca, CURR_RTT, delay);
        }
        let sample_cnt = low8(load8(ca, SAMPLE_CNT));
        if sample_cnt < 8 {
            store8(ca, SAMPLE_CNT, u64::from(sample_cnt.wrapping_add(1)));
        } else {
            let low = get(ca, DELAY_MIN) >> 3;
            let low = if low > 4000 { low } else { 4000 };
            let thresh = if low < 16000 { low } else { 16000 };
            if get(ca, CURR_RTT) > get(ca, DELAY_MIN).wrapping_add(thresh) {
                store8(ca, FOUND, 1);
                store32(
                    tp,
                    tcp::SND_SSTHRESH,
                    u64::from(low32(load32(tp, tcp::SND_CWND))),
                );
            }
        }
    }

    #[inline(never)]
    fn bpf_cubic_init(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        nodelay_init_reject: &mut bool,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let ca = ca(sk);
        let true_val: i32 = 1;
        let ret = bpf_setsockopt(sk, 6, 1, (&raw const true_val).cast(), 4)
            .cast_signed();
        if ret == -95 {
            *nodelay_init_reject = true;
        }
        bictcp_reset(ca);
        bictcp_hystart_reset(sk);
        0
    }

    #[inline(never)]
    fn bpf_cubic_cwnd_event_tx_start(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        nodelay_cwnd_event_tx_start_reject: &mut bool,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let ca = ca(sk);
        let now = jiffies32();
        let true_val: i32 = 1;
        let ret = bpf_setsockopt(sk, 6, 1, (&raw const true_val).cast(), 4)
            .cast_signed();
        if ret == -95 {
            *nodelay_cwnd_event_tx_start_reject = true;
        }
        let delta = now
            .wrapping_sub(low32(load32(sk, tcp::LSNDTIME)))
            .cast_signed();
        if get(ca, EPOCH_START) != 0 && delta > 0 {
            set(
                ca,
                EPOCH_START,
                get(ca, EPOCH_START).wrapping_add(delta.cast_unsigned()),
            );
            if before(now, get(ca, EPOCH_START)) {
                set(ca, EPOCH_START, now);
            }
        }
        0
    }

    #[inline(never)]
    fn bpf_cubic_cong_avoid(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        config_hz: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let ack = low32(load32(context, 8));
        let mut acked = low32(load32(context, 16));
        let tp = sk;
        let ca = ca(sk);
        if !tcp_is_cwnd_limited(sk) {
            return 0;
        }
        if tcp_in_slow_start(tp) {
            if before(get(ca, END_SEQ), ack) {
                bictcp_hystart_reset(sk);
            }
            acked = low32(tcp_slow_start(tp, u64::from(acked)));
            if acked == 0 {
                return 0;
            }
        }
        bictcp_update(ca, low32(load32(tp, tcp::SND_CWND)), acked, config_hz);
        tcp_cong_avoid_ai(tp, u64::from(get(ca, CNT)), u64::from(acked));
        0
    }

    #[inline(never)]
    fn bpf_cubic_recalc_ssthresh(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let tp = sk;
        let ca = ca(sk);
        set(ca, EPOCH_START, 0);
        let cwnd = low32(load32(tp, tcp::SND_CWND));
        if cwnd < get(ca, LAST_MAX_CWND) {
            set(
                ca,
                LAST_MAX_CWND,
                cwnd.wrapping_mul(1024 + BETA) / (2 * 1024),
            );
        } else {
            set(ca, LAST_MAX_CWND, cwnd);
        }
        let ssthresh = cwnd.wrapping_mul(BETA) / 1024;
        u64::from(if ssthresh > 2 { ssthresh } else { 2 })
    }

    #[inline(never)]
    fn bpf_cubic_state(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let new_state = low8(load8(context, 8));
        if new_state == 4 {
            bictcp_reset(ca(sk));
            bictcp_hystart_reset(sk);
        }
        0
    }

    #[inline(never)]
    fn bpf_cubic_acked(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        config_hz: u64,
        bpf_cubic_acked_called: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        let sample = trusted_argument::<kernel::AckSample>(context, 1)
            .as_ptr()
            .cast::<u8>();
        let tp = sk;
        let ca = ca(sk);
        *bpf_cubic_acked_called = 1;
        let rtt_us =
            low32(load32(sample, field!(AckSample, rtt_us).cast_signed()))
                .cast_signed();
        if rtt_us < 0 {
            return 0;
        }
        if get(ca, EPOCH_START) != 0
            && i64::from(
                jiffies32().wrapping_sub(get(ca, EPOCH_START)).cast_signed(),
            )
            .cast_unsigned()
                < config_hz
        {
            return 0;
        }
        let mut delay = rtt_us.cast_unsigned();
        if delay == 0 {
            delay = 1;
        }
        if get(ca, DELAY_MIN) == 0 || get(ca, DELAY_MIN) > delay {
            set(ca, DELAY_MIN, delay);
        }
        if low8(load8(ca, FOUND)) == 0
            && tcp_in_slow_start(tp)
            && low32(load32(tp, tcp::SND_CWND)) >= 16
        {
            hystart_update(sk, delay);
        }
        0
    }

    #[inline(never)]
    fn bpf_cubic_undo_cwnd(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::TcpSock>(context, 0)
            .as_ptr()
            .cast_mut()
            .cast::<u8>();
        tcp_reno_undo_cwnd(sk)
    }

    pending!(
        bpf_cubic_init,
        bpf_cubic_cwnd_event_tx_start,
        bpf_cubic_cong_avoid,
        bpf_cubic_recalc_ssthresh,
        bpf_cubic_state,
        bpf_cubic_acked,
        bpf_cubic_undo_cwnd,
        => [LinuxSafe, XDP]
    );
};

/// The offsets the `Qdisc_ops` programs reach, each the [`field`] of its
/// member: `q.qlen`, `limit`, `qstats.backlog` and `qstats.drops` of
/// [`kernel::Qdisc`]; `sk`, `tstamp` and `priority` of
/// [`kernel::SkBuff`], and `pkt_len` of the `struct qdisc_skb_cb` that
/// `qdisc_pkt_len` reads at the start of `cb`, read as the signed
/// instruction offset.
mod qdisc {
    use super::*;

    pub(super) const QLEN: isize = field!(Qdisc, q.qlen).cast_signed();
    pub(super) const LIMIT: isize = field!(Qdisc, limit).cast_signed();
    pub(super) const BACKLOG: isize =
        field!(Qdisc, qstats.backlog).cast_signed();
    pub(super) const DROPS: isize = field!(Qdisc, qstats.drops).cast_signed();
    pub(super) const SKB_TSTAMP: isize = field!(SkBuff, tstamp).cast_signed();
    pub(super) const SKB_PKT_LEN: isize =
        (field!(SkBuff, cb) + field!(QdiscSkbCb, pkt_len)).cast_signed();
}

/// `progs/bpf_qdisc_fifo.c:9` to `:125` with `progs/bpf_qdisc_common.h`: the
/// five operators of the `struct Qdisc_ops` `fifo` over a list `q_fifo`
/// of `struct skb_node` (the kptr `skb` at 0, the 24-byte `bpf_list_node`
/// `node` at 8) under `q_fifo_lock`, both in the private section `.data.A`:
/// `bpf_fifo_enqueue`, which drops at a full queue (`q.qlen == limit`) or a
/// null `bpf_obj_new`, adds 1 to `q.qlen`, exchanges `skb` into the node,
/// dropping an answer it gets back, pushes the node back inside the lock and
/// adds the packet length to `qstats.backlog`, returning
/// `NET_XMIT_SUCCESS` (0) or `NET_XMIT_DROP` (1); `bpf_fifo_dequeue`, which
/// pops the front node inside the lock, exchanges the `skb` out, drops the
/// node and, past the null checks, takes the packet length off the backlog,
/// updates the byte counters and takes 1 off `q.qlen`, returning the `skb`;
/// `bpf_fifo_init`, which sets `limit` to 1000 and `init_called`;
/// `bpf_fifo_reset`, which pops and frees `q.qlen` nodes through `bpf_for`
/// and zeroes `q.qlen`; and the empty `bpf_fifo_destroy`. "fifo" of
/// `prog_tests/bpf_qdisc.c` states `ASSERT_OK_PTR(fifo_skel,
/// "bpf_qdisc_fifo__open_and_load")`: the kernel loads the five programs.
const _: () = {
    /// `struct skb_node` (`progs/bpf_qdisc_fifo.c`, 32 bytes): the
    /// referenced kptr `skb` 0 and `node` 8.
    #[repr(C)]
    struct SkbNode {
        skb: Kptr<kernel::SkBuff>,
        node: BpfListNode,
    }

    /// The private section `.data.A` (24 bytes): `q_fifo_lock` 0 and the
    /// list `q_fifo` 8 of `struct skb_node` (`__contains(skb_node, node)`).
    #[repr(C)]
    struct DataA {
        q_fifo_lock: BpfSpinLock,
        q_fifo: BpfListHead<SkbNode, { core::mem::offset_of!(SkbNode, node) }>,
    }

    #[inline(never)]
    fn bpf_fifo_enqueue(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        data_a: &mut DataA,
        local_type_id: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let skb_ref = referenced_argument::<kernel::SkBuff>(context, 0);
        let skb = skb_ref.trusted().as_ptr().cast_mut().cast::<u8>();
        let sch_ref = trusted_argument::<kernel::Qdisc>(context, 1);
        let sch = sch_ref.as_ptr().cast_mut().cast::<u8>();
        let to_free =
            trusted_argument::<kernel::BpfSkBuffPtr>(context, 2).get();
        let q_fifo_lock = (&raw mut data_a.q_fifo_lock).cast::<u8>();
        'drop: {
            if sch_ref.q.qlen == sch_ref.limit {
                break 'drop;
            }
            let Some(skbn) = bpf_obj_new(local_type_id) else {
                break 'drop;
            };
            let skbn = skbn.cast::<SkbNode>();
            let pkt_len = low32(load32(skb, qdisc::SKB_PKT_LEN));
            store32(
                sch,
                qdisc::QLEN,
                u64::from(sch_ref.q.qlen.wrapping_add(1)),
            );
            let old = bpf_kptr_xchg(
                member!(skbn.as_ptr().cast_mut(), SkbNode, skb),
                Some(skb_ref),
            );
            if let Some(old) = old {
                bpf_qdisc_skb_drop(old, to_free);
            }
            bpf_spin_lock(q_fifo_lock);
            bpf_list_push_back(&raw mut data_a.q_fifo, skbn);
            bpf_spin_unlock(q_fifo_lock);
            store32(
                sch,
                qdisc::BACKLOG,
                u64::from(sch_ref.qstats.backlog.wrapping_add(pkt_len)),
            );
            return 0;
        }
        bpf_qdisc_skb_drop(skb_ref, to_free);
        1
    }

    #[inline(never)]
    fn bpf_fifo_dequeue(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        data_a: &mut DataA,
    ) -> u64 {
        let sch_ref = trusted_argument::<kernel::Qdisc>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let sch = sch_ref.as_ptr().cast_mut().cast::<u8>();
        let q_fifo_lock = (&raw mut data_a.q_fifo_lock).cast::<u8>();
        bpf_spin_lock(q_fifo_lock);
        let node = bpf_list_pop_front(&raw mut data_a.q_fifo);
        bpf_spin_unlock(q_fifo_lock);
        let Some(skbn) = node else {
            return 0;
        };
        let skb = bpf_kptr_xchg(
            member!(skbn.as_ptr().cast_mut(), SkbNode, skb),
            None,
        );
        bpf_obj_drop(skbn.cast());
        let Some(skb) = skb else {
            return 0;
        };
        store32(
            sch,
            qdisc::BACKLOG,
            u64::from(sch_ref.qstats.backlog.wrapping_sub(low32(load32(
                skb.as_ptr().cast(),
                qdisc::SKB_PKT_LEN,
            )))),
        );
        bpf_qdisc_bstats_update(sch_ref.get(), &skb);
        store32(sch, qdisc::QLEN, u64::from(sch_ref.q.qlen.wrapping_sub(1)));
        address(skb.into_raw())
    }

    #[inline(never)]
    fn bpf_fifo_init(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        init_called: &mut bool,
    ) -> u64 {
        let sch_ref = trusted_argument::<kernel::Qdisc>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let sch = sch_ref.as_ptr().cast_mut().cast::<u8>();
        store32(sch, qdisc::LIMIT, 1000);
        *init_called = true;
        0
    }

    #[inline(never)]
    fn bpf_fifo_reset(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        data_a: &mut DataA,
    ) -> u64 {
        let sch_ref = trusted_argument::<kernel::Qdisc>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let sch = sch_ref.as_ptr().cast_mut().cast::<u8>();
        let q_fifo_lock = (&raw mut data_a.q_fifo_lock).cast::<u8>();
        let end = sch_ref.q.qlen.cast_signed();
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, i64::from(end).cast_unsigned());
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if !(0..end).contains(&i) {
                break;
            }
            bpf_spin_lock(q_fifo_lock);
            let node = bpf_list_pop_front(&raw mut data_a.q_fifo);
            bpf_spin_unlock(q_fifo_lock);
            let Some(skbn) = node else {
                break;
            };
            let skb = bpf_kptr_xchg(
                member!(skbn.as_ptr().cast_mut(), SkbNode, skb),
                None,
            );
            if let Some(skb) = skb {
                bpf_kfree_skb(skb);
            }
            bpf_obj_drop(skbn.cast());
        }
        bpf_iter_num_destroy(it);
        store32(sch, qdisc::QLEN, 0);
        0
    }

    #[inline(never)]
    fn bpf_fifo_destroy(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    holds!(bpf_fifo_destroy => [LinuxSafe, XDP]);
    pending!(
        bpf_fifo_enqueue,
        bpf_fifo_dequeue,
        bpf_fifo_init,
        bpf_fifo_reset,
        => [LinuxSafe, XDP]
    );
};

/// `progs/bpf_qdisc_fq.c:35` to `:751` with `progs/bpf_qdisc_common.h`: the
/// five operators of the `struct Qdisc_ops` `fq`, a fair queue of flows `struct
/// fq_flow_node` (`credit` 0, `qlen` 4, `age` 8, `time_next_packet` 16,
/// `list_node` 24, `rb_node` 48, the rbtree `queue` 80 of `struct skb_node`
/// under `lock` 96, `refcount` 100), each stashed in the kptr of
/// `fq_nonprio_flows` (`BPF_MAP_TYPE_HASH` of `NUM_QUEUE` `1 << 20`) or
/// `fq_prio_flows` (`BPF_MAP_TYPE_HASH` of one), with the rbtree `fq_delayed`
/// (`.data.A`) and the lists `fq_new_flows` (`.data.B`) and `fq_old_flows`
/// (`.data.C`) under their locks and the state `q` (`.data.D`, `struct
/// fq_bpf_data`: `quantum` 0, `initial_quantum` 4, `flow_refill_delay` 8,
/// `flow_plimit` 12, `horizon` 16, `orphan_mask` 24, `timer_slack` 28,
/// `time_next_delayed_flow` 32, `unthrottle_latency_ns` 40, `horizon_drop` 48,
/// `new_flow_cnt` 52, `old_flow_cnt` 56, `ktime_cache` 64): `bpf_fq_enqueue`,
/// which classifies the packet into its flow (`TC_PRIO_CONTROL` 7 of `priority
/// & TC_PRIO_MAX` 15, the `skc_hash` of the socket, or `bpf_skb_get_hash` of
/// the packet and `orphan_mask` with bit 32 for a listener or a closed socket),
/// drops past the horizon, past `flow_plimit` and at the null answers, refills
/// a detached flow and moves it to `fq_new_flows`, and adds the packet to the
/// queue of the flow in timestamp order; `bpf_fq_dequeue`, which serves the
/// priority flow first, unthrottles the delayed flows through `bpf_loop`, walks
/// the new and old flows through `bpf_for` up to `limit` and schedules the
/// watchdog at the expiry; `bpf_fq_reset`, which deletes every stashed flow
/// through `bpf_for_each_map_elem`, recreates the priority flow and empties the
/// lists and the rbtree through `bpf_loop`; `bpf_fq_init`, which creates the
/// priority flow (`-ENOMEM` -12 at a failure) and sets `limit` 10000 and the
/// state from `psched_mtu`, the `mtu` (56) and `hard_header_len` (180) of
/// `sch->dev_queue->dev`; and the empty `bpf_fq_destroy`. The callbacks reach
/// the globals, the state and `CONFIG_HZ` (the `__kconfig` extern the loader
/// fills) as `static mut` items of the block, the sections `.data.A` to
/// `.data.C` as the `#[repr(C)]` structs of their lock and their tree or list,
/// and the local type ids of the two structs read as arguments. Each flow, node
/// and packet the program keeps in one register from its acquisition to its
/// hand-off reads as the owned [`Referenced`] object: the flow exchanged out of
/// `sflow->flow` and back, the flow a list or the tree answers and takes, the
/// new `struct skb_node` added to the queue of its flow and the `skb` exchanged
/// into and out of it; `flow_copy`, which the program writes past
/// `bpf_refcount_acquire` before any null check, keeps the raw form. "fq" of
/// `prog_tests/bpf_qdisc.c` states `ASSERT_OK_PTR(fq_skel,
/// "bpf_qdisc_fq__open_and_load")`: the kernel loads the five programs.
const _: () = {
    /// `struct skb_node` (`progs/bpf_qdisc_fq.c:70`, 48 bytes): `tstamp` 0,
    /// the referenced kptr `skb` 8 and `node` 16.
    #[repr(C)]
    struct SkbNode {
        tstamp: u64,
        skb: Kptr<kernel::SkBuff>,
        node: BpfRbNode,
    }

    /// `struct fq_flow_node` (`progs/bpf_qdisc_fq.c:76`, 104 bytes): `credit`
    /// 0, `qlen` 4, `age` 8, `time_next_packet` 16, `list_node` 24, `rb_node`
    /// 48, the tree `queue` of `struct skb_node` 80, `lock` 96 and `refcount`
    /// 100.
    #[repr(C)]
    struct FqFlowNode {
        credit: i32,
        qlen: u32,
        age: u64,
        time_next_packet: u64,
        list_node: BpfListNode,
        rb_node: BpfRbNode,
        queue: BpfRbRoot<SkbNode, { core::mem::offset_of!(SkbNode, node) }>,
        lock: BpfSpinLock,
        refcount: BpfRefcount,
    }

    /// `struct fq_stashed_flow` (`progs/bpf_qdisc_fq.c`, 8 bytes): the
    /// referenced kptr `flow` 0, the value BTF of `fq_prio_flows` and
    /// `fq_nonprio_flows`.
    #[repr(C)]
    struct FqStashedFlow {
        flow: Kptr<FqFlowNode>,
    }

    /// The list `fq_new_flows` and `fq_old_flows` hold
    /// (`__contains(fq_flow_node, list_node)`).
    type FlowList = BpfListHead<
        FqFlowNode,
        { core::mem::offset_of!(FqFlowNode, list_node) },
    >;

    /// The tree `fq_delayed` holds (`__contains(fq_flow_node, rb_node)`).
    type FlowTree =
        BpfRbRoot<FqFlowNode, { core::mem::offset_of!(FqFlowNode, rb_node) }>;

    /// The private section `.data.A` (24 bytes): `fq_delayed_lock` 0 and the
    /// tree `fq_delayed` 8.
    #[repr(C)]
    struct DataA {
        fq_delayed_lock: BpfSpinLock,
        fq_delayed: FlowTree,
    }

    /// The private sections `.data.B` and `.data.C` (24 bytes each): the lock
    /// 0 and the list 8, `fq_new_flows_lock` and `fq_new_flows` in `.data.B`,
    /// `fq_old_flows_lock` and `fq_old_flows` in `.data.C`.
    #[repr(C)]
    struct DataFlows {
        lock: BpfSpinLock,
        flows: FlowList,
    }

    static FQ_PRIO_FLOWS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1, 0).value::<FqStashedFlow>();
    static FQ_NONPRIO_FLOWS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1048576, 0)
            .value::<FqStashedFlow>();

    const NUM_QUEUE: u32 = 1 << 20;
    const QUANTUM: isize = 0;
    const INITIAL_QUANTUM: isize = 4;
    const FLOW_REFILL_DELAY: isize = 8;
    const FLOW_PLIMIT: isize = 12;
    const HORIZON: isize = 16;
    const ORPHAN_MASK: isize = 24;
    const TIMER_SLACK: isize = 28;
    const TIME_NEXT_DELAYED_FLOW: isize = 32;
    const UNTHROTTLE_LATENCY_NS: isize = 40;
    const HORIZON_DROP: isize = 48;
    const NEW_FLOW_CNT: isize = 52;
    const OLD_FLOW_CNT: isize = 56;
    const KTIME_CACHE: isize = 64;

    static mut DATA_A: DataA = DataA {
        fq_delayed_lock: BpfSpinLock(0),
        fq_delayed: BpfRbRoot([0; 2], core::marker::PhantomData),
    };
    static mut DATA_B: DataFlows = DataFlows {
        lock: BpfSpinLock(0),
        flows: BpfListHead([0; 2], core::marker::PhantomData),
    };
    static mut DATA_C: DataFlows = DataFlows {
        lock: BpfSpinLock(0),
        flows: BpfListHead([0; 2], core::marker::PhantomData),
    };
    static mut Q: [u64; 9] = [0; 9];
    static mut CONFIG_HZ: u32 = 0;

    #[inline(always)]
    fn q() -> *mut u8 {
        (&raw mut Q).cast()
    }

    #[inline(always)]
    fn fq_delayed_lock() -> *mut u8 {
        // SAFETY: the place names the lock of the section through its
        // address alone.
        unsafe { (&raw mut DATA_A.fq_delayed_lock).cast() }
    }

    #[inline(always)]
    fn fq_delayed() -> *mut FlowTree {
        // SAFETY: the place names the tree of the section through its
        // address alone.
        unsafe { &raw mut DATA_A.fq_delayed }
    }

    #[inline(always)]
    fn fq_new_flows_lock() -> *mut u8 {
        // SAFETY: the place names the lock of the section through its
        // address alone.
        unsafe { (&raw mut DATA_B.lock).cast() }
    }

    #[inline(always)]
    fn fq_new_flows() -> *mut FlowList {
        // SAFETY: the place names the list of the section through its
        // address alone.
        unsafe { &raw mut DATA_B.flows }
    }

    #[inline(always)]
    fn fq_old_flows_lock() -> *mut u8 {
        // SAFETY: the place names the lock of the section through its
        // address alone.
        unsafe { (&raw mut DATA_C.lock).cast() }
    }

    #[inline(always)]
    fn fq_old_flows() -> *mut FlowList {
        // SAFETY: the place names the list of the section through its
        // address alone.
        unsafe { &raw mut DATA_C.flows }
    }

    #[inline(always)]
    fn bpf_kptr_xchg_back(
        map_val: *mut Kptr<FqFlowNode>,
        ptr: Referenced<'static, FqFlowNode>,
    ) {
        let ret = bpf_kptr_xchg(map_val, Some(ptr));
        if let Some(ret) = ret {
            bpf_obj_drop(ret.cast());
        }
    }

    #[inline(never)]
    extern "C" fn skbn_tstamp_less(a: *mut u8, b: *const u8) -> bool {
        let skbn_a = a.wrapping_sub(16);
        let skbn_b = b.wrapping_sub(16);
        load64(skbn_a, 0) < load64(skbn_b, 0)
    }

    #[inline(never)]
    extern "C" fn fn_time_next_packet_less(a: *mut u8, b: *const u8) -> bool {
        let flow_a = a.wrapping_sub(48);
        let flow_b = b.wrapping_sub(48);
        load64(flow_a, 16) < load64(flow_b, 16)
    }

    #[inline(always)]
    fn fq_flows_add_head(
        head: *mut FlowList,
        lock: *mut u8,
        flow: Referenced<'static, FqFlowNode>,
        flow_cnt: *mut u8,
    ) {
        bpf_spin_lock(lock);
        bpf_list_push_front(head, flow);
        bpf_spin_unlock(lock);
        store32(flow_cnt, 0, load32(flow_cnt, 0).wrapping_add(1));
    }

    #[inline(always)]
    fn fq_flows_add_tail(
        head: *mut FlowList,
        lock: *mut u8,
        flow: Referenced<'static, FqFlowNode>,
        flow_cnt: *mut u8,
    ) {
        bpf_spin_lock(lock);
        bpf_list_push_back(head, flow);
        bpf_spin_unlock(lock);
        store32(flow_cnt, 0, load32(flow_cnt, 0).wrapping_add(1));
    }

    #[inline(always)]
    fn fq_flows_remove_front(
        head: *mut FlowList,
        lock: *mut u8,
        flow_cnt: *mut u8,
    ) -> Option<Referenced<'static, FqFlowNode>> {
        bpf_spin_lock(lock);
        let node = bpf_list_pop_front(head);
        bpf_spin_unlock(lock);
        store32(flow_cnt, 0, load32(flow_cnt, 0).wrapping_sub(1));
        node
    }

    #[inline(always)]
    fn fq_flows_is_empty(head: *mut FlowList, lock: *mut u8) -> bool {
        bpf_spin_lock(lock);
        let empty = bpf_list_empty(head.cast()) != 0;
        bpf_spin_unlock(lock);
        empty
    }

    #[inline(always)]
    fn fq_flow_set_detached(flow: *mut u8) {
        store64(flow, 8, bpf_jiffies64());
    }

    #[inline(always)]
    fn fq_flow_is_detached(flow: *const u8) -> bool {
        load64(flow, 8) != 0 && load64(flow, 8) != !0
    }

    #[inline(always)]
    fn sk_listener(sk: *const kernel::Sock) -> bool {
        (1_u32.wrapping_shl(u32::from(probe8(
            sk,
            field!(Sock, __sk_common.skc_state).cast_signed(),
        )))) & ((1 << 10) | (1 << 12))
            != 0
    }

    #[inline(always)]
    fn fq_gc_candidate(flow: *const u8) -> bool {
        let jiffies = bpf_jiffies64();
        let hz = low32(load32((&raw const CONFIG_HZ).cast(), 0));
        fq_flow_is_detached(flow)
            && jiffies
                .wrapping_sub(
                    load64(flow, 8)
                        .wrapping_add(u64::from(3_u32.wrapping_mul(hz))),
                )
                .cast_signed()
                > 0
    }

    #[inline(never)]
    extern "C" fn fq_remove_flows(
        flow_map: *const BpfMap,
        hash: *const u8,
        sflow: *mut u8,
        ctx: *mut u8,
    ) -> i64 {
        let gc_only = load8(ctx, 0) != 0;
        if load64(sflow, 0) != 0
            && (!gc_only || fq_gc_candidate(load_kptr(sflow, 0)))
        {
            bpf_map_delete_elem(flow_map, hash);
            store32(ctx, 4, load32(ctx, 4).wrapping_add(1));
        }
        i64::from(load32(ctx, 4) >= load32(ctx, 8))
    }

    #[inline(always)]
    fn fq_gc() {
        let fq_nonprio_flows = &raw const FQ_NONPRIO_FLOWS;
        let mut cb_ctx = [0_u32; 3];
        cb_ctx[0] = 1;
        cb_ctx[1] = 0;
        cb_ctx[2] = 8;
        bpf_for_each_map_elem(
            fq_nonprio_flows,
            fq_remove_flows,
            cb_ctx.as_mut_ptr().cast(),
            0,
        );
    }

    #[inline(always)]
    fn fq_new_flow(
        flow_map: &'static BpfMap,
        hash: u64,
        flow_node_id: u64,
    ) -> (i32, *mut u8) {
        let tmp: u64 = 0;
        let Some(flow) = bpf_obj_new(flow_node_id) else {
            return (-12, ptr::null_mut());
        };
        let flow = flow.cast::<FqFlowNode>();
        let f = flow.as_ptr().cast_mut().cast::<u8>();
        store32(f, 0, load32(q(), INITIAL_QUANTUM));
        store32(f, 4, 0);
        store64(f, 8, 1);
        store64(f, 16, 0);
        let ret = bpf_map_update_elem(
            flow_map,
            (&raw const hash).cast(),
            (&raw const tmp).cast(),
            0,
        )
        .cast_signed();
        if ret == -12 || ret == -7 {
            fq_gc();
            let fq_nonprio_flows = &raw const FQ_NONPRIO_FLOWS;
            bpf_map_update_elem(
                fq_nonprio_flows,
                (&raw const hash).cast(),
                (&raw const tmp).cast(),
                0,
            );
        }
        let sflow = bpf_map_lookup_elem(flow_map, (&raw const hash).cast());
        if sflow.is_null() {
            bpf_obj_drop(flow.cast());
            return (-12, sflow);
        }
        bpf_kptr_xchg_back(member!(sflow, FqStashedFlow, flow), flow);
        (0, sflow)
    }

    #[inline(always)]
    fn fq_classify(skb: &kernel::SkBuff, flow_node_id: u64) -> (i32, *mut u8) {
        let sk = kernel_pointer::<kernel::Sock>(skb.sk);
        let mut ret = 1;
        let mut hash: u64 = 0;
        let mut sflow;
        if skb.priority & 15 == 7 {
            let fq_prio_flows = &raw const FQ_PRIO_FLOWS;
            sflow =
                bpf_map_lookup_elem(fq_prio_flows, (&raw const hash).cast());
            ret = 0;
        } else {
            if sk.is_null() || sk_listener(sk) {
                hash = u64::from(
                    low32(bpf_skb_get_hash(skb))
                        & low32(load32(q(), ORPHAN_MASK)),
                );
                hash |= 1 << 32;
            } else if probe8(
                sk,
                field!(Sock, __sk_common.skc_state).cast_signed(),
            ) == 7
            {
                hash = u64::from(
                    low32(bpf_skb_get_hash(skb))
                        & low32(load32(q(), ORPHAN_MASK)),
                );
                hash |= 1 << 32;
            } else {
                hash = u64::from(probe32(
                    sk,
                    field!(Sock, __sk_common.skc_hash).cast_signed(),
                ));
            }
            let fq_nonprio_flows = &raw const FQ_NONPRIO_FLOWS;
            sflow =
                bpf_map_lookup_elem(fq_nonprio_flows, (&raw const hash).cast());
        }
        if sflow.is_null() {
            let (err, created) =
                fq_new_flow(&FQ_NONPRIO_FLOWS, hash, flow_node_id);
            sflow = created;
            ret = if err < 0 { 2 } else { 1 };
        }
        (ret, sflow)
    }

    #[inline(always)]
    fn fq_packet_beyond_horizon(skb: &kernel::SkBuff) -> bool {
        skb.tstamp
            > load64(q(), KTIME_CACHE)
                .wrapping_add(load64(q(), HORIZON))
                .cast_signed()
    }

    #[inline(never)]
    fn bpf_fq_enqueue(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        flow_node_id: u64,
        skb_node_id: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let skb_ref = referenced_argument::<kernel::SkBuff>(context, 0);
        let skb = skb_ref.trusted().as_ptr().cast_mut().cast::<u8>();
        let sch_ref = trusted_argument::<kernel::Qdisc>(context, 1);
        let sch = sch_ref.as_ptr().cast_mut().cast::<u8>();
        let to_free =
            trusted_argument::<kernel::BpfSkBuffPtr>(context, 2).get();
        'drop: {
            if sch_ref.q.qlen >= sch_ref.limit {
                break 'drop;
            }
            let time_to_send;
            if skb_ref.tstamp == 0 {
                let now = bpf_ktime_get_ns();
                store64(q(), KTIME_CACHE, now);
                time_to_send = now;
            } else {
                if fq_packet_beyond_horizon(&skb_ref) {
                    store64(q(), KTIME_CACHE, bpf_ktime_get_ns());
                    if fq_packet_beyond_horizon(&skb_ref) {
                        if load8(q(), HORIZON_DROP) != 0 {
                            break 'drop;
                        }
                        store64(
                            skb,
                            qdisc::SKB_TSTAMP,
                            load64(q(), KTIME_CACHE)
                                .wrapping_add(load64(q(), HORIZON)),
                        );
                    }
                }
                time_to_send = skb_ref.tstamp.cast_unsigned();
            }
            let (ret, sflow) = fq_classify(&skb_ref, flow_node_id);
            if ret == 2 {
                break 'drop;
            }
            let Some(flow) =
                bpf_kptr_xchg(member!(sflow, FqStashedFlow, flow), None)
            else {
                break 'drop;
            };
            let f = flow.as_ptr().cast_mut().cast::<u8>();
            if ret == 1 {
                if load32(f, 4) >= load32(q(), FLOW_PLIMIT) {
                    bpf_kptr_xchg_back(
                        member!(sflow, FqStashedFlow, flow),
                        flow,
                    );
                    break 'drop;
                }
                if fq_flow_is_detached(f) {
                    let flow_copy = bpf_refcount_acquire(f)
                        .map_or(ptr::null_mut(), Referenced::into_raw)
                        .cast::<u8>();
                    let jiffies = bpf_jiffies64();
                    if jiffies
                        .wrapping_sub(
                            load64(flow_copy, 8)
                                .wrapping_add(load32(q(), FLOW_REFILL_DELAY)),
                        )
                        .cast_signed()
                        > 0
                        && low32(load32(flow_copy, 0))
                            < low32(load32(q(), QUANTUM))
                    {
                        store32(flow_copy, 0, load32(q(), QUANTUM));
                    }
                    store64(flow_copy, 8, 0);
                    fq_flows_add_tail(
                        fq_new_flows(),
                        fq_new_flows_lock(),
                        Referenced::from_raw(flow_copy.cast()),
                        q().wrapping_add(52),
                    );
                }
            }
            let Some(skbn) = bpf_obj_new(skb_node_id) else {
                bpf_kptr_xchg_back(member!(sflow, FqStashedFlow, flow), flow);
                break 'drop;
            };
            let skbn = skbn.cast::<SkbNode>();
            store64(skb, qdisc::SKB_TSTAMP, time_to_send);
            store64(skbn.as_ptr().cast_mut().cast(), 0, time_to_send);
            store32(
                sch,
                qdisc::BACKLOG,
                u64::from(
                    sch_ref
                        .qstats
                        .backlog
                        .wrapping_add(low32(load32(skb, qdisc::SKB_PKT_LEN))),
                ),
            );
            let old = bpf_kptr_xchg(
                member!(skbn.as_ptr().cast_mut(), SkbNode, skb),
                Some(skb_ref),
            );
            if let Some(old) = old {
                bpf_qdisc_skb_drop(old, to_free);
            }
            let lock = member!(f, FqFlowNode, lock).cast::<u8>();
            bpf_spin_lock(lock);
            bpf_rbtree_add(
                member!(f, FqFlowNode, queue),
                skbn,
                skbn_tstamp_less,
            );
            bpf_spin_unlock(lock);
            store32(f, 4, load32(f, 4).wrapping_add(1));
            bpf_kptr_xchg_back(member!(sflow, FqStashedFlow, flow), flow);
            store32(
                sch,
                qdisc::QLEN,
                u64::from(sch_ref.q.qlen.wrapping_add(1)),
            );
            return 0;
        }
        bpf_qdisc_skb_drop(skb_ref, to_free);
        store32(
            sch,
            qdisc::DROPS,
            u64::from(sch_ref.qstats.drops.wrapping_add(1)),
        );
        1
    }

    #[inline(never)]
    extern "C" fn fq_unset_throttled_flows(_index: u64, ctx: *mut u8) -> i64 {
        bpf_spin_lock(fq_delayed_lock());
        let flow = bpf_rbtree_first(fq_delayed());
        if flow.is_null() {
            bpf_spin_unlock(fq_delayed_lock());
            return 1;
        }
        let f = flow.cast::<u8>();
        if load8(ctx, 0) == 0 && load64(f, 16) > load64(ctx, 8) {
            store64(q(), TIME_NEXT_DELAYED_FLOW, load64(f, 16));
            bpf_spin_unlock(fq_delayed_lock());
            return 1;
        }
        let node = bpf_rbtree_remove(fq_delayed(), flow);
        bpf_spin_unlock(fq_delayed_lock());
        let Some(flow) = node else {
            return 1;
        };
        store64(flow.as_ptr().cast_mut().cast(), 8, 0);
        fq_flows_add_tail(
            fq_old_flows(),
            fq_old_flows_lock(),
            flow,
            q().wrapping_add(56),
        );
        0
    }

    #[inline(always)]
    fn fq_flow_set_throttled(flow: Referenced<'static, FqFlowNode>) {
        let f = flow.as_ptr().cast_mut().cast::<u8>();
        store64(f, 8, !0);
        if load64(q(), TIME_NEXT_DELAYED_FLOW) > load64(f, 16) {
            store64(q(), TIME_NEXT_DELAYED_FLOW, load64(f, 16));
        }
        bpf_spin_lock(fq_delayed_lock());
        bpf_rbtree_add(fq_delayed(), flow, fn_time_next_packet_less);
        bpf_spin_unlock(fq_delayed_lock());
    }

    #[inline(always)]
    fn fq_check_throttled(now: u64) {
        let mut ctx = [0_u64; 2];
        ctx[1] = now;
        if load64(q(), TIME_NEXT_DELAYED_FLOW) > now {
            return;
        }
        let sample = now.wrapping_sub(load64(q(), TIME_NEXT_DELAYED_FLOW));
        let latency = load64(q(), UNTHROTTLE_LATENCY_NS);
        store64(
            q(),
            UNTHROTTLE_LATENCY_NS,
            latency.wrapping_sub(latency >> 3),
        );
        store64(
            q(),
            UNTHROTTLE_LATENCY_NS,
            load64(q(), UNTHROTTLE_LATENCY_NS).wrapping_add(sample >> 3),
        );
        store64(q(), TIME_NEXT_DELAYED_FLOW, !0);
        bpf_loop(
            u64::from(NUM_QUEUE),
            fq_unset_throttled_flows,
            ctx.as_mut_ptr().cast(),
            0,
        );
    }

    #[inline(always)]
    fn fq_dequeue_nonprio_flows(
        _index: u32,
        ctx: &mut [u64; 3],
    ) -> Option<Referenced<'static, kernel::SkBuff>> {
        let mut skb = None;
        'break_loop: {
            let (head, lock, cnt) = if load32(q(), NEW_FLOW_CNT) != 0 {
                (fq_new_flows(), fq_new_flows_lock(), q().wrapping_add(52))
            } else if load32(q(), OLD_FLOW_CNT) != 0 {
                (fq_old_flows(), fq_old_flows_lock(), q().wrapping_add(56))
            } else {
                if load64(q(), TIME_NEXT_DELAYED_FLOW) != !0 {
                    ctx[1] = load64(q(), TIME_NEXT_DELAYED_FLOW);
                }
                break 'break_loop;
            };
            let Some(flow) = fq_flows_remove_front(head, lock, cnt) else {
                break 'break_loop;
            };
            let f = flow.as_ptr().cast_mut().cast::<u8>();
            'add_flow_and_break: {
                if low32(load32(f, 0)).cast_signed() <= 0 {
                    store32(
                        f,
                        0,
                        u64::from(
                            low32(load32(f, 0))
                                .wrapping_add(low32(load32(q(), QUANTUM))),
                        ),
                    );
                    fq_flows_add_tail(
                        fq_old_flows(),
                        fq_old_flows_lock(),
                        flow,
                        q().wrapping_add(56),
                    );
                    return None;
                }
                let flow_lock = member!(f, FqFlowNode, lock).cast::<u8>();
                let queue = member!(f, FqFlowNode, queue);
                bpf_spin_lock(flow_lock);
                let skbn = bpf_rbtree_first(queue);
                if skbn.is_null() {
                    bpf_spin_unlock(flow_lock);
                    let is_empty =
                        fq_flows_is_empty(fq_old_flows(), fq_old_flows_lock());
                    if head == fq_new_flows() && !is_empty {
                        fq_flows_add_tail(
                            fq_old_flows(),
                            fq_old_flows_lock(),
                            flow,
                            q().wrapping_add(56),
                        );
                    } else {
                        fq_flow_set_detached(f);
                        bpf_obj_drop(flow.cast());
                    }
                    return None;
                }
                let time_to_send = load64(skbn.cast::<u8>(), 0);
                let time_next_packet = if time_to_send > load64(f, 16) {
                    time_to_send
                } else {
                    load64(f, 16)
                };
                if ctx[2] < time_next_packet {
                    bpf_spin_unlock(flow_lock);
                    store64(f, 16, time_next_packet);
                    fq_flow_set_throttled(flow);
                    return None;
                }
                let skbn = bpf_rbtree_remove(queue, skbn);
                bpf_spin_unlock(flow_lock);
                let Some(skbn) = skbn else {
                    break 'add_flow_and_break;
                };
                skb = bpf_kptr_xchg(
                    member!(skbn.as_ptr().cast_mut(), SkbNode, skb),
                    None,
                );
                bpf_obj_drop(skbn.cast());
                let Some(packet) = &skb else {
                    break 'add_flow_and_break;
                };
                store32(
                    f,
                    0,
                    u64::from(low32(load32(f, 0)).wrapping_sub(low32(load32(
                        packet.as_ptr().cast(),
                        qdisc::SKB_PKT_LEN,
                    )))),
                );
                store32(f, 4, load32(f, 4).wrapping_sub(1));
            }
            fq_flows_add_head(head, lock, flow, cnt);
        }
        ctx[0] = 1;
        skb
    }

    #[inline(always)]
    fn fq_dequeue_prio() -> Option<Referenced<'static, kernel::SkBuff>> {
        let fq_prio_flows = &raw const FQ_PRIO_FLOWS;
        let hash: u64 = 0;
        let mut skb = None;
        let sflow =
            bpf_map_lookup_elem(fq_prio_flows, (&raw const hash).cast());
        if sflow.is_null() {
            return None;
        }
        let Some(flow) =
            bpf_kptr_xchg(member!(sflow, FqStashedFlow, flow), None)
        else {
            return None;
        };
        let f = flow.as_ptr().cast_mut().cast::<u8>();
        'out: {
            let flow_lock = member!(f, FqFlowNode, lock).cast::<u8>();
            let queue = member!(f, FqFlowNode, queue);
            bpf_spin_lock(flow_lock);
            let skbn = bpf_rbtree_first(queue);
            if skbn.is_null() {
                bpf_spin_unlock(flow_lock);
                break 'out;
            }
            let skbn = bpf_rbtree_remove(queue, skbn);
            bpf_spin_unlock(flow_lock);
            let Some(skbn) = skbn else {
                break 'out;
            };
            skb = bpf_kptr_xchg(
                member!(skbn.as_ptr().cast_mut(), SkbNode, skb),
                None,
            );
            bpf_obj_drop(skbn.cast());
        }
        bpf_kptr_xchg_back(member!(sflow, FqStashedFlow, flow), flow);
        skb
    }

    #[inline(never)]
    fn bpf_fq_dequeue(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let sch_ref = trusted_argument::<kernel::Qdisc>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let sch = sch_ref.as_ptr().cast_mut().cast::<u8>();
        let mut cb_ctx = [0_u64; 3];
        if sch_ref.q.qlen == 0 {
            return 0;
        }
        let mut skb = fq_dequeue_prio();
        if skb.is_none() {
            let now = bpf_ktime_get_ns();
            cb_ctx[2] = now;
            store64(q(), KTIME_CACHE, now);
            fq_check_throttled(load64(q(), KTIME_CACHE));
            let end = sch_ref.limit.cast_signed();
            let mut it = MaybeUninit::<u64>::uninit();
            let it = it.as_mut_ptr().cast::<u8>();
            bpf_iter_num_new(it, 0, i64::from(end).cast_unsigned());
            loop {
                let t = bpf_iter_num_next(it);
                if t.is_null() {
                    break;
                }
                let i = low32(load32(t, 0)).cast_signed();
                if !(0..end).contains(&i) {
                    break;
                }
                skb = fq_dequeue_nonprio_flows(i.cast_unsigned(), &mut cb_ctx);
                if cb_ctx[0] & 0xff != 0 {
                    break;
                }
            }
            bpf_iter_num_destroy(it);
        }
        let Some(skb) = skb else {
            if cb_ctx[1] != 0 {
                bpf_qdisc_watchdog_schedule(
                    sch_ref.get(),
                    cb_ctx[1],
                    load32(q(), TIMER_SLACK),
                );
            }
            return 0;
        };
        store32(sch, qdisc::QLEN, u64::from(sch_ref.q.qlen.wrapping_sub(1)));
        store32(
            sch,
            qdisc::BACKLOG,
            u64::from(sch_ref.qstats.backlog.wrapping_sub(low32(load32(
                skb.as_ptr().cast(),
                qdisc::SKB_PKT_LEN,
            )))),
        );
        bpf_qdisc_bstats_update(sch_ref.get(), &skb);
        address(skb.into_raw())
    }

    #[inline(never)]
    extern "C" fn fq_remove_flows_in_list(_index: u64, _ctx: *mut u8) -> i64 {
        bpf_spin_lock(fq_new_flows_lock());
        let mut flow = bpf_list_pop_front(fq_new_flows());
        bpf_spin_unlock(fq_new_flows_lock());
        if flow.is_none() {
            bpf_spin_lock(fq_old_flows_lock());
            flow = bpf_list_pop_front(fq_old_flows());
            bpf_spin_unlock(fq_old_flows_lock());
        }
        let Some(flow) = flow else {
            return 1;
        };
        bpf_obj_drop(flow.cast());
        0
    }

    #[inline(never)]
    fn bpf_fq_reset(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        flow_node_id: u64,
    ) -> u64 {
        let sch_ref = trusted_argument::<kernel::Qdisc>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let sch = sch_ref.as_ptr().cast_mut().cast::<u8>();
        let fq_prio_flows = &raw const FQ_PRIO_FLOWS;
        let fq_nonprio_flows = &raw const FQ_NONPRIO_FLOWS;
        let mut utf_ctx = [0_u64; 2];
        utf_ctx[0] = 1;
        let mut rf_ctx = [0_u32; 3];
        rf_ctx[0] = 0;
        rf_ctx[1] = 0;
        rf_ctx[2] = NUM_QUEUE;
        let hash: u64 = 0;
        store32(sch, qdisc::QLEN, 0);
        store32(sch, qdisc::BACKLOG, 0);
        bpf_for_each_map_elem(
            fq_nonprio_flows,
            fq_remove_flows,
            rf_ctx.as_mut_ptr().cast(),
            0,
        );
        rf_ctx[1] = 0;
        bpf_for_each_map_elem(
            fq_prio_flows,
            fq_remove_flows,
            rf_ctx.as_mut_ptr().cast(),
            0,
        );
        fq_new_flow(&FQ_PRIO_FLOWS, hash, flow_node_id);
        bpf_loop(
            u64::from(NUM_QUEUE),
            fq_remove_flows_in_list,
            ptr::null_mut(),
            0,
        );
        store32(q(), NEW_FLOW_CNT, 0);
        store32(q(), OLD_FLOW_CNT, 0);
        bpf_loop(
            u64::from(NUM_QUEUE),
            fq_unset_throttled_flows,
            utf_ctx.as_mut_ptr().cast(),
            0,
        );
        0
    }

    #[inline(never)]
    fn bpf_fq_init(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        flow_node_id: u64,
    ) -> u64 {
        let sch_ref = trusted_argument::<kernel::Qdisc>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let sch = sch_ref.as_ptr().cast_mut().cast::<u8>();
        let dev_queue =
            kernel_pointer::<kernel::NetdevQueue>(sch_ref.dev_queue);
        let dev = kernel_pointer::<kernel::NetDevice>(probe64(
            dev_queue,
            field!(NetdevQueue, dev).cast_signed(),
        ));
        let psched_mtu = probe32(dev, field!(NetDevice, mtu).cast_signed())
            .wrapping_add(u32::from(probe16(
                dev,
                field!(NetDevice, hard_header_len).cast_signed(),
            )));
        let hash: u64 = 0;
        if fq_new_flow(&FQ_PRIO_FLOWS, hash, flow_node_id).0 < 0 {
            return (-12_i64).cast_unsigned();
        }
        store32(sch, qdisc::LIMIT, 10000);
        store32(
            q(),
            INITIAL_QUANTUM,
            u64::from(10_u32.wrapping_mul(psched_mtu)),
        );
        store32(q(), QUANTUM, u64::from(2_u32.wrapping_mul(psched_mtu)));
        store32(q(), FLOW_REFILL_DELAY, 40);
        store32(q(), FLOW_PLIMIT, 100);
        store64(q(), HORIZON, 10 * 1_000_000_000);
        store8(q(), HORIZON_DROP, 1);
        store32(q(), ORPHAN_MASK, 1024 - 1);
        store32(q(), TIMER_SLACK, 10 * 1000);
        store64(q(), TIME_NEXT_DELAYED_FLOW, !0);
        store64(q(), UNTHROTTLE_LATENCY_NS, 0);
        store32(q(), NEW_FLOW_CNT, 0);
        store32(q(), OLD_FLOW_CNT, 0);
        0
    }

    #[inline(never)]
    fn bpf_fq_destroy(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    holds!(bpf_fq_destroy => [LinuxSafe, XDP]);
    pending!(
        bpf_fq_enqueue,
        bpf_fq_dequeue,
        bpf_fq_reset,
        bpf_fq_init,
        => [LinuxSafe, XDP]
    );
};

/// The bytes `bprm->buf[0..5]` of a `struct linux_binprm` (`buf` 216 on the
/// x86-64 kernel BTF) open an ELF64 header: `0x7f`, `'E'`, `'L'`, `'F'` and
/// `ELFCLASS64` (2) at `EI_CLASS` (4), each read through the probe load.
#[inline(always)]
fn binprm_is_elf64(bprm: Trusted<'_, kernel::LinuxBinprm>) -> bool {
    bprm.buf[0] == 0x7f
        && bprm.buf[1] == b'E'
        && bprm.buf[2] == b'L'
        && bprm.buf[3] == b'F'
        && bprm.buf[4] == 2
}

/// `e_machine`, the little-endian 16 bits at 18 of `bprm->buf`, read byte by
/// byte.
#[inline(always)]
fn binprm_machine(bprm: Trusted<'_, kernel::LinuxBinprm>) -> u16 {
    u16::from(bprm.buf[18]) | (u16::from(bprm.buf[19]) << 8)
}

/// `tools/testing/selftests/exec/bpf_interp.bpf.c:27` to `:54`,
/// `transparent.bpf.c:23` to `:50`, `loader.bpf.c:23` to `:49` and
/// `interp_bind.bpf.c:26` to `:69`: the sleepable `match` and `load`
/// operators of a `struct binfmt_misc_ops`. `bpf_interp_match` and
/// `transparent_match` answer whether `bprm->buf` opens an ELF64 header
/// whose `e_machine` reads `EM_AARCH64` (183) or `EM_RISCV` (243);
/// `loader_match` answers whether it opens one with `"LDRTST"` at `EI_PAD`
/// (9); `interp_bind_match` answers whether `elf_machine(bprm)` reads
/// `EM_AARCH64`, `EM_RISCV` or `EM_ARM` (40). `bpf_interp_load` returns
/// `bpf_binprm_set_interp` on the frame string `"/tmp/binfmt_bpf_interp"`
/// (23 bytes); `transparent_load` and `loader_load` first return a nonzero
/// answer of `bpf_binprm_set_flags` with `BPF_BINPRM_TRANSPARENT` and
/// `BPF_BINPRM_LOADER` and then set `"/tmp/binfmt_transparent_interp"` (31
/// bytes) and `"/tmp/binfmt_loader_interp"` (26 bytes); `interp_bind_load`
/// returns `bpf_binprm_select_interp` on the frame strings `"first"` (6),
/// `"second"` (7) or `"unbound"` (8) as `elf_machine(bprm)` reads
/// `EM_AARCH64`, `EM_RISCV` or another machine. `binfmt_misc_bpf.c` loads
/// each object through `bpf_case_start` (`bpf_object__load`, failing the case
/// with "load %s failed") and states `ASSERT_EQ(..., 0)` on it: the kernel
/// loads the eight programs.
const _: () = {
    #[inline(never)]
    fn bpf_interp_match(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        if !binprm_is_elf64(bprm) {
            return 0;
        }
        u64::from(binprm_machine(bprm) == 183)
    }

    #[inline(never)]
    fn bpf_interp_load(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let interp = *b"/tmp/binfmt_bpf_interp\0";
        i64::from(
            low32(bpf_binprm_set_interp(
                bprm.as_ptr().cast(),
                interp.as_ptr(),
                23,
            ))
            .cast_signed(),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn transparent_match(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        if !binprm_is_elf64(bprm) {
            return 0;
        }
        u64::from(binprm_machine(bprm) == 243)
    }

    #[inline(never)]
    fn transparent_load(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let interp = *b"/tmp/binfmt_transparent_interp\0";
        let err = low32(bpf_binprm_set_flags(
            bprm.as_ptr().cast(),
            u64::from(1_u32 << 3),
        ))
        .cast_signed();
        if err != 0 {
            return i64::from(err).cast_unsigned();
        }
        i64::from(
            low32(bpf_binprm_set_interp(
                bprm.as_ptr().cast(),
                interp.as_ptr(),
                31,
            ))
            .cast_signed(),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn loader_match(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        if !binprm_is_elf64(bprm) {
            return 0;
        }
        u64::from(
            bprm.buf[9] == b'L'
                && bprm.buf[9 + 1] == b'D'
                && bprm.buf[9 + 2] == b'R'
                && bprm.buf[9 + 3] == b'T'
                && bprm.buf[9 + 4] == b'S'
                && bprm.buf[9 + 5] == b'T',
        )
    }

    #[inline(never)]
    fn loader_load(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let interp = *b"/tmp/binfmt_loader_interp\0";
        let err = low32(bpf_binprm_set_flags(
            bprm.as_ptr().cast(),
            u64::from(1_u32 << 4),
        ))
        .cast_signed();
        if err != 0 {
            return i64::from(err).cast_unsigned();
        }
        i64::from(
            low32(bpf_binprm_set_interp(
                bprm.as_ptr().cast(),
                interp.as_ptr(),
                26,
            ))
            .cast_signed(),
        )
        .cast_unsigned()
    }

    #[inline(always)]
    fn elf_machine(bprm: Trusted<'_, kernel::LinuxBinprm>) -> u16 {
        if !binprm_is_elf64(bprm) {
            return 0;
        }
        binprm_machine(bprm)
    }

    #[inline(never)]
    fn interp_bind_match(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let machine = elf_machine(bprm);
        u64::from(machine == 183 || machine == 243 || machine == 40)
    }

    #[inline(never)]
    fn interp_bind_load(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let first = *b"first\0";
        let second = *b"second\0";
        let unbound = *b"unbound\0";
        let ret = match elf_machine(bprm) {
            183 => low32(bpf_binprm_select_interp(
                bprm.as_ptr().cast(),
                first.as_ptr(),
                6,
            ))
            .cast_signed(),
            243 => low32(bpf_binprm_select_interp(
                bprm.as_ptr().cast(),
                second.as_ptr(),
                7,
            ))
            .cast_signed(),
            _ => low32(bpf_binprm_select_interp(
                bprm.as_ptr().cast(),
                unbound.as_ptr(),
                8,
            ))
            .cast_signed(),
        };
        i64::from(ret).cast_unsigned()
    }

    pending!(
        bpf_interp_match,
        bpf_interp_load,
        transparent_match,
        transparent_load,
        loader_match,
        loader_load,
        interp_bind_match,
        interp_bind_load,
        => [LinuxSafe, XDP]
    );
};

/// `tools/testing/selftests/exec/nix_origin.bpf.c:43` to `:217`:
/// `nix_origin_match` and `nix_origin_load`, the sleepable operators of a
/// `struct binfmt_misc_ops` over the `BPF_MAP_TYPE_HASH` `scratch_map` (512
/// `__u64` keys of `struct scratch`: `interp` 0 and `path` 4096, 4096 bytes
/// each) and the zeroed `.rodata` `zero_scratch`. `find_pt_interp(dp, phdr)`
/// reads the 64-byte `struct elf64_hdr` through `bpf_dynptr_read`, answers
/// false unless `e_phentsize` (54) reads 56, and walks `bpf_for(i, 0,
/// ehdr.e_phnum)` (`e_phnum` 56) below `MAX_PHDRS` (64), reading each
/// 56-byte `struct elf64_phdr` at `e_phoff + i * 56` (`e_phoff` 32) and
/// answering true at the first `p_type` (0) `PT_INTERP` (3).
/// `nix_origin_match` answers false for a binary outside ELF64, and
/// otherwise creates the file dynptr of `bprm->file` (88 of `struct
/// linux_binprm`, trusted) and answers whether the `PT_INTERP` it finds
/// holds more than 8 bytes (`p_filesz` 32) opening with `"$ORIGIN/"` (8
/// bytes read at `p_offset` 8 into the frame `prefix`), discarding the
/// dynptr on every path. `nix_origin_load` returns `-ENOEXEC` (-8) unless
/// the `PT_INTERP` holds 9 to 4095 bytes, masks the size by 4095, writes
/// `zero_scratch` under the pid and tgid key (`goto out` at a failure),
/// reads the interpreter path into `interp` past the null check of the
/// lookup and checks its last byte and its `"$ORIGIN/"` prefix, then
/// returns `-ENOENT` (-2) unless `bpf_path_d_path(&bprm->file->f_path, ...)`
/// (`f_path` 64 of `struct file`) writes 1 to 4096 bytes opening with `/`,
/// finds the last `/` through `bpf_for(i, 1, len - 1)`, returns
/// `-ENAMETOOLONG` (-36) where the spliced size passes 4096, splices the
/// suffix through `bpf_for(i, 0, sfx)` and returns `bpf_binprm_set_interp`
/// on `path`, deleting the key at `out_del` and discarding the dynptr at
/// `out`. `binfmt_misc_bpf.c` states `EXPECT_EQ(run_case(self->obj,
/// "nix_origin", ...), 0)` on the object: the kernel loads both programs.
const _: () = {
    static SCRATCH_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8192, 512, 0);

    #[inline(always)]
    fn binprm_file(
        bprm: Trusted<'_, kernel::LinuxBinprm>,
    ) -> Trusted<'_, kernel::File> {
        trusted_pointer::<kernel::File>(bprm.file)
    }

    #[inline(always)]
    fn find_pt_interp(dp: *mut u8, phdr: *mut u8) -> bool {
        let mut ehdr = [0_u8; 64];
        let mut found = false;
        if bpf_dynptr_read(ehdr.as_mut_ptr(), 64, dp, 0, 0).cast_signed() != 0 {
            return false;
        }
        if load16(ehdr.as_ptr(), 54) != 56 {
            return false;
        }
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(
            it,
            0,
            i64::from(i32::from(low16(load16(ehdr.as_ptr(), 56))))
                .cast_unsigned(),
        );
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if i < 0 || i >= i32::from(low16(load16(ehdr.as_ptr(), 56))) {
                break;
            }
            if i >= 64 {
                break;
            }
            let at = load64(ehdr.as_ptr(), 32)
                .wrapping_add(i64::from(i).cast_unsigned().wrapping_mul(56));
            if bpf_dynptr_read(phdr, 56, dp, u64::from(low32(at)), 0)
                .cast_signed()
                != 0
            {
                bpf_iter_num_destroy(it);
                return false;
            }
            if load32(phdr, 0) == 3 {
                found = true;
                break;
            }
        }
        bpf_iter_num_destroy(it);
        found
    }

    #[inline(never)]
    fn nix_origin_match(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let mut prefix = [0_u8; 8];
        let mut phdr = [0_u8; 56];
        let mut dp = MaybeUninit::<[u8; 16]>::uninit();
        let dp = dp.as_mut_ptr().cast::<u8>();
        let mut ours = false;
        if !binprm_is_elf64(bprm) {
            return 0;
        }
        'out: {
            if low32(bpf_dynptr_from_file(binprm_file(bprm).get(), 0, dp))
                .cast_signed()
                != 0
            {
                break 'out;
            }
            if find_pt_interp(dp, phdr.as_mut_ptr())
                && load64(phdr.as_ptr(), 32) > 7 + 1
                && bpf_dynptr_read(
                    prefix.as_mut_ptr(),
                    8,
                    dp,
                    u64::from(low32(load64(phdr.as_ptr(), 8))),
                    0,
                )
                .cast_signed()
                    == 0
            {
                ours = bpf_strncmp(prefix.as_ptr(), 8, b"$ORIGIN/\0".as_ptr())
                    .cast_signed()
                    == 0;
            }
        }
        bpf_dynptr_file_discard(dp);
        u64::from(ours)
    }

    #[inline(never)]
    fn nix_origin_load(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        zero_scratch: &[u8; 8192],
        pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let scratch_map = &raw const SCRATCH_MAP;
        let mut phdr = [0_u8; 56];
        let mut dp = MaybeUninit::<[u8; 16]>::uninit();
        let dp = dp.as_mut_ptr().cast::<u8>();
        let mut ret: i32 = -8;
        let file = binprm_file(bprm);
        'out: {
            if low32(bpf_dynptr_from_file(file.get(), 0, dp)).cast_signed() != 0
            {
                break 'out;
            }
            if !find_pt_interp(dp, phdr.as_mut_ptr()) {
                break 'out;
            }
            let mut isz = low32(load64(phdr.as_ptr(), 32));
            if isz <= 7 + 1 || isz >= 4096 {
                break 'out;
            }
            isz &= 4096 - 1;
            let id = pid_tgid;
            if bpf_map_update_elem(
                scratch_map,
                (&raw const id).cast(),
                zero_scratch.as_ptr(),
                0,
            )
            .cast_signed()
                != 0
            {
                break 'out;
            }
            'out_del: {
                let sc =
                    bpf_map_lookup_elem(scratch_map, (&raw const id).cast());
                if sc.is_null() {
                    break 'out_del;
                }
                if bpf_dynptr_read(
                    sc,
                    u64::from(isz),
                    dp,
                    u64::from(low32(load64(phdr.as_ptr(), 8))),
                    0,
                )
                .cast_signed()
                    != 0
                {
                    break 'out_del;
                }
                let last = isize::try_from(isz - 1).unwrap_or(isize::MAX);
                if load8(sc, last) != 0 {
                    break 'out_del;
                }
                if load8(sc, 0) != u64::from(b'$')
                    || load8(sc, 1) != u64::from(b'O')
                    || load8(sc, 2) != u64::from(b'R')
                    || load8(sc, 3) != u64::from(b'I')
                    || load8(sc, 4) != u64::from(b'G')
                    || load8(sc, 5) != u64::from(b'I')
                    || load8(sc, 6) != u64::from(b'N')
                    || load8(sc, 7) != u64::from(b'/')
                {
                    break 'out_del;
                }
                ret = -2;
                let path = sc.wrapping_add(4096);
                let len = low32(bpf_path_d_path(
                    field_of(file.as_ptr(), 64),
                    path,
                    4096,
                ))
                .cast_signed();
                if len <= 0 || len.cast_unsigned() > 4096 {
                    break 'out_del;
                }
                if load8(path, 0) != u64::from(b'/') {
                    break 'out_del;
                }
                let mut slash: u32 = 0;
                let mut it = MaybeUninit::<u64>::uninit();
                let it = it.as_mut_ptr().cast::<u8>();
                bpf_iter_num_new(it, 1, i64::from(len - 1).cast_unsigned());
                loop {
                    let t = bpf_iter_num_next(it);
                    if t.is_null() {
                        break;
                    }
                    let i = low32(load32(t, 0)).cast_signed();
                    if i < 1 || i >= len - 1 {
                        break;
                    }
                    if i.cast_unsigned() >= 4096 {
                        break;
                    }
                    if load8(path, isize::try_from(i).unwrap_or(isize::MAX))
                        == u64::from(b'/')
                    {
                        slash = i.cast_unsigned();
                    }
                }
                bpf_iter_num_destroy(it);
                let sfx = isz.wrapping_sub(7);
                let rsz = slash.wrapping_add(sfx);
                if rsz > 4096 {
                    ret = -36;
                    break 'out_del;
                }
                let mut splice = MaybeUninit::<u64>::uninit();
                let splice = splice.as_mut_ptr().cast::<u8>();
                bpf_iter_num_new(
                    splice,
                    0,
                    i64::from(sfx.cast_signed()).cast_unsigned(),
                );
                loop {
                    let t = bpf_iter_num_next(splice);
                    if t.is_null() {
                        break;
                    }
                    let i = low32(load32(t, 0)).cast_signed();
                    if i < 0 || i.cast_unsigned() >= sfx {
                        break;
                    }
                    let s = 7_u32.wrapping_add(i.cast_unsigned());
                    let d = slash.wrapping_add(i.cast_unsigned());
                    if s >= 4096 || d >= 4096 {
                        break;
                    }
                    let byte =
                        load8(sc, isize::try_from(s).unwrap_or(isize::MAX));
                    store8(
                        path,
                        isize::try_from(d).unwrap_or(isize::MAX),
                        byte,
                    );
                }
                bpf_iter_num_destroy(splice);
                ret = low32(bpf_binprm_set_interp(
                    bprm.as_ptr().cast(),
                    path,
                    u64::from(rsz),
                ))
                .cast_signed();
            }
            bpf_map_delete_elem(scratch_map, (&raw const id).cast());
        }
        bpf_dynptr_file_discard(dp);
        i64::from(ret).cast_unsigned()
    }

    pending!(nix_origin_match, nix_origin_load => [LinuxSafe, XDP]);
};

/// `tools/testing/selftests/hid/progs/hid.c:14` to `:636`: the operators of
/// `struct hid_bpf_ops` objects over a `struct hid_bpf_ctx` (`hid`, `size`;
/// `name`, `phys`, `uniq` and `id` of `struct hid_device`, each reached by
/// name), each reaching the report through
/// `hid_bpf_get_data(ctx, offset, size)` past its null check:
/// `hid_first_event`, `hid_subprog_first_event` with the global function
/// `__hid_subprog_first_event`, `hid_second_event` and
/// `hid_change_report_id`, which rewrite bytes of the report and return its
/// size or 9; the `syscall` programs `hid_user_raw_request`,
/// `hid_user_output_report` and `hid_user_input_report`, which return
/// `-E2BIG` (-7) for a size past the 128 bytes of `data`, allocate a context
/// for `args->hid` (-1 for null), store the answer of the request into
/// `args->retval` and release the context (`struct
/// hid_hw_request_syscall_args`: `data` 0, `hid` 128, `retval` 132, `size`
/// 136, `type` 144, `request_type` 148); the sleepable `hid_rdesc_fixup`,
/// which copies `rdesc` (56 bytes) to `data[73]` of the 4096-byte report and
/// returns 129, `hid_rdesc_fixup_get_data_overflow`, which asks for `~0ULL`
/// bytes at 2 and sets `get_data_overflow_check` on null, and
/// `hid_rdesc_fixup_change_uniq_name_phys`, which copies three strings into
/// the device; `hid_test_insert1` to `hid_test_insert3`, which check and set
/// the bytes 1 to 3; `hid_test_filter_raw_request` and
/// `hid_test_filter_output_report`, which return -20 and -25; `hidraw_open`,
/// an `fentry/hidraw_open` program that stores `file` into the `static`
/// `.bss` `current_file`; the sleepable request and output operators that
/// forward a request from `current_file` or forward every request
/// (`hid_test_hidraw_raw_request`, `hid_test_infinite_loop_raw_request`,
/// `hid_test_hidraw_output_report`, `hid_test_infinite_loop_output_report`);
/// `hid_test_multiply_events_wq`, which arms the workqueue of `hmap` with
/// `wq_cb_sleepable` through `test_inject_input_report_callback`;
/// `hid_test_multiply_events`, which injects a copy of the report through
/// `hid_bpf_try_input_report`; and `hid_test_infinite_loop_input_report`,
/// which injects its report back. `hid_bpf.c` enables the programs of each
/// case through `bpf_program__set_autoload` and states `hid__load` as
/// succeeding (`ASSERT_OK(err) TH_LOG("hid_skel_load failed: %d", err)`): the
/// kernel loads the 24 programs. The `hid_hw_request` programs take the 5
/// arguments of the operation (`struct hid_bpf_ctx *ctx`, `unsigned char
/// reportnum` at 8, `enum hid_report_type rtype` at 16, `enum
/// hid_class_request reqtype` at 24, `u64 source` at 32) as their context.
const _: () = {
    const RDESC: [u8; 56] = [
        0x05, 0x01, 0x09, 0x32, 0x95, 0x01, 0x81, 0x06, 0x06, 0x00, 0xff, 0x19,
        0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x91,
        0x02, 0x95, 0x01, 0x75, 0x05, 0x91, 0x01, 0x06, 0x00, 0xff, 0x19, 0x06,
        0x29, 0x08, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0xb1, 0x02,
        0x95, 0x01, 0x75, 0x05, 0x91, 0x01, 0xc0, 0xc0,
    ];

    static mut HMAP: u8 = 0;

    #[inline(always)]
    fn ctx_size(hid_ctx: &kernel::HidBpfCtx) -> u64 {
        i64::from(hid_ctx.size).cast_unsigned()
    }

    #[inline(always)]
    fn copy_bytes(target: *mut u8, bytes: &[u8]) {
        let mut i = 0;
        while i < bytes.len() {
            store8(
                target,
                isize::try_from(i).unwrap_or(isize::MAX),
                u64::from(bytes[i]),
            );
            i += 1;
        }
    }

    #[inline(never)]
    fn hid_first_event(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        callback_check: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let hid_ctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let rw_data = hid_bpf_get_data(hid_ctx.get(), 0, 3);
        if rw_data.is_null() {
            return 0;
        }
        *callback_check = load8(rw_data, 1);
        store8(rw_data, 2, load8(rw_data, 1).wrapping_add(5));
        ctx_size(hid_ctx.get())
    }

    #[inline(never)]
    fn __hid_subprog_first_event(hid_ctx: *const u8, _type: u32) -> i32 {
        let rw_data = hid_bpf_get_data(kernel_object(hid_ctx.cast()), 0, 3);
        if rw_data.is_null() {
            return 0;
        }
        store8(rw_data, 2, load8(rw_data, 1).wrapping_add(5));
        low32(load32(hid_ctx, field!(HidBpfCtx, size).cast_signed()))
            .cast_signed()
    }

    #[inline(never)]
    fn hid_subprog_first_event(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let hid_ctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let ty = low32(load32(context, 8));
        i64::from(__hid_subprog_first_event(hid_ctx.as_ptr().cast(), ty))
            .cast_unsigned()
    }

    #[inline(never)]
    fn hid_second_event(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let hid_ctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let rw_data = hid_bpf_get_data(hid_ctx.get(), 0, 4);
        if rw_data.is_null() {
            return 0;
        }
        store8(rw_data, 3, load8(rw_data, 2).wrapping_add(5));
        ctx_size(hid_ctx.get())
    }

    #[inline(never)]
    fn hid_change_report_id(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let hid_ctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let rw_data = hid_bpf_get_data(hid_ctx.get(), 0, 3);
        if rw_data.is_null() {
            return 0;
        }
        store8(rw_data, 0, 2);
        9
    }

    #[inline(never)]
    fn hid_user_raw_request(args: &mut Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let args = ptr::from_mut(args).cast::<u8>();
        let size = load64(args, 136);
        if size > 128 {
            return (-7_i64).cast_unsigned();
        }
        let Some(ctx) =
            hid_bpf_allocate_context(u64::from(low32(load32(args, 128))))
        else {
            return (-1_i64).cast_unsigned();
        };
        let ret = low32(hid_bpf_hw_request(
            &ctx,
            args,
            size,
            u64::from(low32(load32(args, 144))),
            u64::from(low32(load8(args, 148))),
        ))
        .cast_signed();
        store32(args, 132, u64::from(ret.cast_unsigned()));
        hid_bpf_release_context(ctx);
        0
    }

    #[inline(never)]
    fn hid_user_output_report(
        args: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let args = ptr::from_mut(args).cast::<u8>();
        let size = load64(args, 136);
        if size > 128 {
            return (-7_i64).cast_unsigned();
        }
        let Some(ctx) =
            hid_bpf_allocate_context(u64::from(low32(load32(args, 128))))
        else {
            return (-1_i64).cast_unsigned();
        };
        let ret =
            low32(hid_bpf_hw_output_report(&ctx, args, size)).cast_signed();
        store32(args, 132, u64::from(ret.cast_unsigned()));
        hid_bpf_release_context(ctx);
        0
    }

    #[inline(never)]
    fn hid_user_input_report(args: &mut Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let args = ptr::from_mut(args).cast::<u8>();
        let size = load64(args, 136);
        if size > 128 {
            return (-7_i64).cast_unsigned();
        }
        let Some(ctx) =
            hid_bpf_allocate_context(u64::from(low32(load32(args, 128))))
        else {
            return (-1_i64).cast_unsigned();
        };
        let ret =
            low32(hid_bpf_input_report(&ctx, 0, args, size)).cast_signed();
        store32(args, 132, u64::from(ret.cast_unsigned()));
        hid_bpf_release_context(ctx);
        0
    }

    #[inline(never)]
    fn hid_rdesc_fixup(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        callback2_check: &mut u64,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        let hid_ctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let data = hid_bpf_get_data(hid_ctx.get(), 0, 4096);
        if data.is_null() {
            return 0;
        }
        *callback2_check = load8(data, 4);
        copy_bytes(data.wrapping_add(73), &RDESC);
        store8(data, 4, 0x42);
        56 + 73
    }

    #[inline(never)]
    fn hid_rdesc_fixup_get_data_overflow(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        get_data_overflow_check: &mut u64,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        let hid_ctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        if hid_bpf_get_data(hid_ctx.get(), 2, !0).is_null() {
            *get_data_overflow_check = 1;
        }
        0
    }

    #[inline(never)]
    fn hid_rdesc_fixup_change_uniq_name_phys(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        let hid_ctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let hid = kernel_pointer::<kernel::HidDevice>(hid_ctx.hid).cast_mut();
        copy_bytes(
            hid.cast::<u8>().wrapping_add(field!(HidDevice, name)),
            b"name coming from bpf\0",
        );
        copy_bytes(
            hid.cast::<u8>().wrapping_add(field!(HidDevice, uniq)),
            b"uniq:coming:from:bpf\0",
        );
        let mut i = 0;
        while i < 5 {
            if probe8(hid, field!(HidDevice, phys).cast_signed() + i) == 0 {
                copy_bytes(
                    hid.cast::<u8>()
                        .wrapping_add(field!(HidDevice, phys))
                        .wrapping_offset(i),
                    b" phys:coming:from:bpf\0",
                );
                break;
            }
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn hid_test_insert1(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let hid_ctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let data = hid_bpf_get_data(hid_ctx.get(), 0, 4);
        if data.is_null() {
            return 0;
        }
        if load8(data, 2) != 0 || load8(data, 3) != 0 {
            return (-1_i64).cast_unsigned();
        }
        store8(data, 1, 1);
        0
    }

    #[inline(never)]
    fn hid_test_insert2(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let hid_ctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let data = hid_bpf_get_data(hid_ctx.get(), 0, 4);
        if data.is_null() {
            return 0;
        }
        if load8(data, 1) == 0 || load8(data, 3) != 0 {
            return (-1_i64).cast_unsigned();
        }
        store8(data, 2, 2);
        0
    }

    #[inline(never)]
    fn hid_test_insert3(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let hid_ctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let data = hid_bpf_get_data(hid_ctx.get(), 0, 4);
        if data.is_null() {
            return 0;
        }
        if load8(data, 1) == 0 || load8(data, 2) == 0 {
            return (-1_i64).cast_unsigned();
        }
        store8(data, 3, 3);
        0
    }

    #[inline(never)]
    fn hid_test_filter_raw_request(
        _ctx: &BpfRawTracepointArgs<5, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        (-20_i64).cast_unsigned()
    }

    #[inline(never)]
    fn hidraw_open(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        current_file: &mut u64,
    ) -> u64 {
        let file = kernel_pointer::<kernel::File>(load64(
            ptr::from_ref(context).cast::<u8>(),
            8,
        ));
        *current_file = address(file);
        0
    }

    #[inline(never)]
    fn hid_test_hidraw_raw_request(
        context: &BpfRawTracepointArgs<5, BPF_PROG_TYPE_STRUCT_OPS>,
        current_file: &u64,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        let hctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let reportnum = low8(load8(context, 8));
        let rtype = low32(load32(context, 16));
        let reqtype = low32(load32(context, 24));
        let source = load64(context, 32);
        let data = hid_bpf_get_data(hctx.get(), 0, 3);
        if data.is_null() {
            return 0;
        }
        if source == *current_file {
            store8(data, 0, u64::from(reportnum));
            let ret = low32(hid_bpf_hw_request(
                hctx.get(),
                data,
                2,
                u64::from(rtype),
                u64::from(reqtype),
            ))
            .cast_signed();
            if ret != 2 {
                return (-1_i64).cast_unsigned();
            }
            store8(data, 0, u64::from(reportnum.wrapping_add(1)));
            store8(data, 1, u64::from(reportnum.wrapping_add(2)));
            store8(data, 2, u64::from(reportnum.wrapping_add(3)));
            return 3;
        }
        0
    }

    #[inline(never)]
    fn hid_test_infinite_loop_raw_request(
        context: &BpfRawTracepointArgs<5, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        let hctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let reportnum = low8(load8(context, 8));
        let rtype = low32(load32(context, 16));
        let reqtype = low32(load32(context, 24));
        let data = hid_bpf_get_data(hctx.get(), 0, 3);
        if data.is_null() {
            return 0;
        }
        store8(data, 0, u64::from(reportnum));
        if low32(hid_bpf_hw_request(
            hctx.get(),
            data,
            2,
            u64::from(rtype),
            u64::from(reqtype),
        ))
        .cast_signed()
            == 2
        {
            return 3;
        }
        0
    }

    #[inline(never)]
    fn hid_test_filter_output_report(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        (-25_i64).cast_unsigned()
    }

    #[inline(never)]
    fn hid_test_hidraw_output_report(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        current_file: &u64,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        let hctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let source = load64(context, 8);
        let data = hid_bpf_get_data(hctx.get(), 0, 3);
        if data.is_null() {
            return 0;
        }
        if source == *current_file {
            return i64::from(
                low32(hid_bpf_hw_output_report(hctx.get(), data, 2))
                    .cast_signed(),
            )
            .cast_unsigned();
        }
        0
    }

    #[inline(never)]
    fn hid_test_infinite_loop_output_report(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        let hctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let data = hid_bpf_get_data(hctx.get(), 0, 3);
        if data.is_null() {
            return 0;
        }
        if low32(hid_bpf_hw_output_report(hctx.get(), data, 2)).cast_signed()
            == 2
        {
            return 2;
        }
        0
    }

    #[inline(never)]
    extern "C" fn wq_cb_sleepable(
        _map: *const BpfMap,
        key: *mut i32,
        _work: *mut u8,
    ) -> i32 {
        let mut buf: [u8; 9] = [2, 3, 4, 5, 6, 7, 8, 9, 10];
        // SAFETY: `key` names the key of the map value the workqueue runs
        // for, 4 readable bytes.
        let Some(hid_ctx) = hid_bpf_allocate_context(u64::from(
            unsafe { key.read() }.cast_unsigned(),
        )) else {
            return 0;
        };
        hid_bpf_input_report(&hid_ctx, 0, buf.as_mut_ptr(), 9);
        hid_bpf_release_context(hid_ctx);
        0
    }

    #[inline(always)]
    fn test_inject_input_report_callback(key: &i32) -> i32 {
        let init = [0_u8; 16];
        let hmap = &raw const HMAP;
        if bpf_map_update_elem(
            hmap.cast(),
            ptr::from_ref(key).cast(),
            init.as_ptr(),
            0,
        )
        .cast_signed()
            != 0
        {
            return -1;
        }
        let val = bpf_map_lookup_elem(hmap.cast(), ptr::from_ref(key).cast());
        if val.is_null() {
            return -2;
        }
        let wq = val;
        if low32(bpf_wq_init(wq, hmap.cast(), 0)).cast_signed() != 0 {
            return -3;
        }
        if low32(bpf_wq_set_callback(wq, wq_cb_sleepable, 0)).cast_signed() != 0
        {
            return -4;
        }
        if low32(bpf_wq_start(wq, 0)).cast_signed() != 0 {
            return -5;
        }
        0
    }

    #[inline(never)]
    fn hid_test_multiply_events_wq(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let hid_ctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let data = hid_bpf_get_data(hid_ctx.get(), 0, 9);
        let hid = kernel_pointer::<kernel::HidDevice>(hid_ctx.hid);
        let hid_id =
            probe32(hid, field!(HidDevice, id).cast_signed()).cast_signed();
        if data.is_null() {
            return 0;
        }
        if load8(data, 0) != 1 {
            return 0;
        }
        let ret = test_inject_input_report_callback(&hid_id);
        if ret != 0 {
            return i64::from(ret).cast_unsigned();
        }
        store8(data, 1, load8(data, 1).wrapping_add(5));
        0
    }

    #[inline(never)]
    fn hid_test_multiply_events(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let hid_ctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let data = hid_bpf_get_data(hid_ctx.get(), 0, 9);
        if data.is_null() {
            return 0;
        }
        if load8(data, 0) != 1 {
            return 0;
        }
        let mut buf = [0_u8; 9];
        let mut i = 0;
        while i < 9 {
            buf[i] = low8(load8(data, isize::try_from(i).unwrap_or(0)));
            i += 1;
        }
        buf[0] = 2;
        buf[1] = buf[1].wrapping_add(5);
        let ret = low32(hid_bpf_try_input_report(
            hid_ctx.get(),
            0,
            buf.as_mut_ptr(),
            9,
        ))
        .cast_signed();
        if ret < 0 {
            return i64::from(ret).cast_unsigned();
        }
        store8(data, 1, load8(data, 1).wrapping_add(5));
        9
    }

    #[inline(never)]
    fn hid_test_infinite_loop_input_report(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let hctx = trusted_argument::<kernel::HidBpfCtx>(context, 0);
        let report_type = low32(load32(context, 8));
        let data = hid_bpf_get_data(hctx.get(), 0, 6);
        if data.is_null() {
            return 0;
        }
        let mut buf = [0_u8; 6];
        let mut i = 0;
        while i < 6 {
            buf[i] = low8(load8(data, isize::try_from(i).unwrap_or(0)));
            i += 1;
        }
        hid_bpf_try_input_report(
            hctx.get(),
            u64::from(report_type),
            buf.as_mut_ptr(),
            6,
        );
        store8(data, 1, load8(data, 1).wrapping_add(1));
        0
    }

    holds!(
        hid_test_filter_raw_request,
        hid_test_filter_output_report,
        => [LinuxSafe, XDP]
    );
    pending!(
        hid_first_event,
        __hid_subprog_first_event,
        hid_subprog_first_event,
        hid_second_event,
        hid_change_report_id,
        hid_user_raw_request,
        hid_user_output_report,
        hid_user_input_report,
        hid_rdesc_fixup,
        hid_rdesc_fixup_get_data_overflow,
        hid_rdesc_fixup_change_uniq_name_phys,
        hid_test_insert1,
        hid_test_insert2,
        hid_test_insert3,
        hidraw_open,
        hid_test_hidraw_raw_request,
        hid_test_infinite_loop_raw_request,
        hid_test_hidraw_output_report,
        hid_test_infinite_loop_output_report,
        hid_test_multiply_events_wq,
        hid_test_multiply_events,
        hid_test_infinite_loop_input_report,
        => [LinuxSafe, XDP]
    );
};
