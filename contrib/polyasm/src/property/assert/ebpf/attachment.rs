//! Attachments: what the hook a program attaches to decides about it, the
//! kfuncs and helpers its program type and hook admit (`bpf_path_d_path`
//! for `lsm` programs, `bpf_d_path` for its allowlist, the spin lock and the
//! coarse clock outside the tracing programs), the arguments the hook
//! passes trusted, nullable or untrusted, the range its return value takes
//! (`[-4095, 0]` for an `lsm` hook returning an error, `[0, 1]` for a
//! `bool` hook and a session probe, any value for a `void` hook), the hooks
//! it keeps closed, and the argument slots a multi-function program reads.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_vfs_accept.c`:
//!   `get_task_exe_file_and_put_kfunc_from_current_sleepable`,
//!   `get_task_exe_file_and_put_kfunc_from_current_non_sleepable`,
//!   `get_task_exe_file_and_put_kfunc_from_argument`,
//!   `path_d_path_from_path_argument`, `path_d_path_from_file_argument`,
//!   `inode_rename`.
//! - `progs/verifier_vfs_reject.c`: `get_task_exe_file_kfunc_null`,
//!   `get_task_exe_file_kfunc_fp`, `get_task_exe_file_kfunc_untrusted`,
//!   `get_task_exe_file_kfunc_unreleased`, `put_file_kfunc_unacquired`,
//!   `path_d_path_kfunc_null`, `path_d_path_kfunc_untrusted_from_argument`,
//!   `path_d_path_kfunc_untrusted_from_current`,
//!   `path_d_path_kfunc_type_mismatch`, `path_d_path_kfunc_invalid_buf_sz`,
//!   `path_d_path_kfunc_non_lsm`, `inode_rename`.
//! - `progs/verifier_lsm.c`: "lsm bpf prog with -4095~0 retval. test 1", "test
//!   2", "test 4" to "test 6" (`errno_zero_retval_test1`,
//!   `errno_zero_retval_test2`, `errno_zero_retval_test4` to
//!   `errno_zero_retval_test6`), "lsm bpf prog with bool retval. test 1" to
//!   "test 4" (`bool_retval_test1` to `bool_retval_test4`), "lsm bpf prog with
//!   void retval. test 1" and "test 2" (`void_retval_test1`,
//!   `void_retval_test2`), "lsm disabled hook: getprocattr", "setprocattr" and
//!   "ismaclabel" (`disabled_hook_test1` to `disabled_hook_test3`), "not null
//!   checking nullable pointer in bpf_lsm_mmap_file" (`no_null_check`), "null
//!   checking nullable pointer in bpf_lsm_mmap_file" (`null_check`), "sleepable
//!   lsm_cgroup program is rejected" (`sleepable_lsm_cgroup`), "lsm retval load
//!   must reset stale register bounds" (`retval_load_resets_bounds`).
//! - `progs/verifier_d_path.c`: "d_path accept" (`d_path_accept`), "d_path
//!   reject" (`d_path_reject`).
//! - `progs/verifier_helper_restricted.c`: "bpf_ktime_get_coarse_ns is
//!   forbidden in BPF_PROG_TYPE_KPROBE", "... TRACEPOINT", "... PERF_EVENT",
//!   "... RAW_TRACEPOINT" (`in_bpf_prog_type_kprobe_1`,
//!   `in_bpf_prog_type_tracepoint_1`, `bpf_prog_type_perf_event_1`,
//!   `bpf_prog_type_raw_tracepoint_1`), "bpf_spin_lock is forbidden in
//!   BPF_PROG_TYPE_KPROBE", "... TRACEPOINT", "... PERF_EVENT", "...
//!   RAW_TRACEPOINT" (`in_bpf_prog_type_kprobe_3`,
//!   `in_bpf_prog_type_tracepoint_3`, `bpf_prog_type_perf_event_3`,
//!   `bpf_prog_type_raw_tracepoint_3`).
//! - `progs/kprobe_multi_verifier.c`: `kprobe_session_return_0` to
//!   `kprobe_session_return_2`.
//! - `progs/uprobe_multi_verifier.c`: `uprobe_sesison_return_0` to
//!   `uprobe_sesison_return_2`.
//! - `progs/tracing_multi_verifier.c`: `fentry_direct_access`,
//!   `fexit_direct_access`, `fsession_direct_access`.
//! - `progs/ksock_lsm_verifier.c`: "bpf_ksock_send is rejected from
//!   socket_sendmsg LSM hook" (`ksock_socket_sendmsg`).
//! - `prog_tests/cgroup_attach_autodetach.c`, `cgroup_attach_override.c` and
//!   `cgroup_attach_multi.c`: the `cgroup/skb` programs of `prog_load` and
//!   `prog_load_cnt` (`allow_prog`, `drop_prog`, the seven `allow_prog[i]`).
//! - `prog_tests/tc_opts.c`: the `tc` program of `generate_dummy_prog`
//!   (`ns_tc_opts_max`).
//! - `prog_tests/flow_dissector_reattach.c`: the `flow_dissector` and `socket`
//!   programs of `load_prog`.
//! - `prog_tests/fexit_bpf2bpf.c`: the `fentry` program of `load_fentry`
//!   (`fentry_to_cgroup_bpf`).
//! - `prog_tests/fexit_stress.c`: the `fexit` program of `fexit_stress`.
//! - `prog_tests/module_fentry_shadow.c`: the `fentry` programs on the
//!   `vmlinux` and the `bpf_testmod` function of one name.
//! - `prog_tests/xdp_dev_bound_only.c`: the `xdp` programs `dummy1` and
//!   `dummy2` of `xdp_dev_bound_only_offdev`.
//! - `progs/tracing_failure.c`, with the verdicts
//!   `prog_tests/tracing_failure.c` states on each load: `test_spin_lock`,
//!   `test_spin_unlock`, `tracing_deny`, `fexit_noreturns`, `fexit_int128_ret`.
//! - `progs/test_d_path_check_rdonly_mem.c` and
//!   `progs/test_d_path_check_types.c`, with the verdicts `prog_tests/d_path.c`
//!   states on their `__open_and_load`: `d_path_check_rdonly_mem` of each.
//! - `progs/test_sk_storage_trace_itself.c`, with the verdict
//!   `prog_tests/sk_storage_tracing.c` states on its `__open_and_load`:
//!   `trace_bpf_sk_storage_free`.
//! - `progs/test_autoload.c`, with the verdicts `prog_tests/autoload.c` states
//!   on its loads: `prog1`, `prog2`, `prog3`.
//! - `progs/tracing_multi_check.c` (`tracing_multi_arg_check`, linked into each
//!   object below), `progs/tracing_multi_attach.c`,
//!   `progs/tracing_multi_attach_module.c`,
//!   `progs/tracing_multi_intersect_attach.c`,
//!   `progs/tracing_multi_session_attach.c`, `progs/tracing_multi_bench.c`,
//!   `progs/tracing_multi_fail.c` and `progs/tracing_multi_rollback.c`, with
//!   the verdicts `prog_tests/tracing_multi.c` states: `test_fentry`,
//!   `test_fexit`, `test_fentry_s`, `test_fexit_s`, `fentry`, `fentry_1`,
//!   `fentry_2`, `fexit_1`, `fexit_2`, `test_session_1`, `test_fsession_s`,
//!   `test_session_2`, `bench`, `extra`, `filler`.
//! - `progs/uprobe_multi.c`, `progs/uprobe_multi_bench.c`,
//!   `progs/uprobe_multi_usdt.c`, `progs/uprobe_multi_consumers.c`,
//!   `progs/uprobe_multi_pid_filter.c`, `progs/uprobe_multi_session.c`,
//!   `progs/uprobe_multi_session_cookie.c`,
//!   `progs/uprobe_multi_session_recursive.c` and
//!   `progs/uprobe_multi_session_single.c`, with the verdicts
//!   `prog_tests/uprobe_multi_test.c` states: `uprobe`, `uretprobe`,
//!   `uprobe_sleep`, `uretprobe_sleep`, `uprobe_extra`, `usdt_pid`,
//!   `usdt_extra`, `uprobe_bench`, `usdt0`, `uprobe_0` to `uprobe_3`,
//!   `uprobe_multi_0` to `uprobe_multi_2`, `uprobe_sleepable`, `uprobe_1` to
//!   `uprobe_3`, `uprobe_recursive`.
//! - `progs/missed_kprobe.c`, `progs/missed_kprobe_recursion.c` and
//!   `progs/missed_tp_recursion.c`, with the verdicts `prog_tests/missed.c`
//!   states: `trigger`, `test1` to `test6`.
//! - `progs/test_attach_probe.c` and `progs/test_attach_probe_manual.c`, with
//!   the verdicts `prog_tests/attach_probe.c` states: `handle_kprobe_auto`,
//!   `handle_kretprobe_auto`, `handle_uprobe_ref_ctr`,
//!   `handle_uretprobe_ref_ctr`, `handle_uprobe_byname`,
//!   `handle_uretprobe_byname`, `handle_uprobe_byname2`,
//!   `handle_uretprobe_byname2`, `handle_uprobe_byname3_sleepable`,
//!   `handle_uprobe_byname3`, `handle_uretprobe_byname3_sleepable`,
//!   `handle_uretprobe_byname3`, `handle_kprobe`, `handle_kretprobe`,
//!   `handle_uprobe`, `handle_uretprobe`.
//! - `tools/lib/bpf/usdt.bpf.h` with `progs/test_usdt.c`,
//!   `progs/test_usdt_multispec.c` and `progs/test_urandom_usdt.c`, with the
//!   verdicts `prog_tests/usdt.c` states: `usdt0`, `usdt3`, `usdt12`,
//!   `usdt_sib`, `usdt_executed`, `usdt_check_arg`, `usdt_100`,
//!   `urand_read_without_sema`, `urand_read_with_sema`,
//!   `urandlib_read_without_sema`, `urandlib_read_with_sema`.
//! - `progs/test_uprobe.c`, `progs/test_uprobe_autoattach.c`,
//!   `progs/uprobe_syscall.c`, `progs/uprobe_syscall_executed.c` and
//!   `progs/uretprobe_stack.c`, with the verdicts `prog_tests/uprobe.c`,
//!   `prog_tests/uprobe_autoattach.c`, `prog_tests/uprobe_syscall.c` and
//!   `prog_tests/uretprobe_stack.c` state: `test1` to `test4`,
//!   `test_regs_change`, `test_regs_change_ip`, `handle_uprobe_noautoattach`,
//!   `handle_uprobe_byname`, `handle_uretprobe_byname`,
//!   `handle_uprobe_byname2`, `handle_uretprobe_byname2`, `probe`,
//!   `test_uprobe`, `test_uretprobe`, `test_uprobe_multi`,
//!   `test_uretprobe_multi`, `test_uprobe_session`, `test_usdt`, `uprobe_1`,
//!   `uretprobe_1`, `uprobe_2` to `uprobe_4`, `uretprobe_4`, `usdt_probe`.
//! - `progs/fexit_bpf2bpf_simple.c`, `progs/fexit_bpf2bpf.c`,
//!   `progs/freplace_connect4.c`, `progs/freplace_get_constant.c`,
//!   `progs/freplace_void.c`, `progs/freplace_attach_probe.c`,
//!   `progs/freplace_connect_v4_prog.c`, `progs/freplace_unreliable_prog.c`,
//!   `progs/freplace_int_with_void.c`, `progs/fmod_ret_freplace.c`,
//!   `progs/freplace_global_func.c` and `progs/freplace_progmap.c`, with the
//!   verdicts `prog_tests/fexit_bpf2bpf.c` states: `test_main2`, `test_main`,
//!   `test_subprog1` to `test_subprog3`, `new_get_skb_len`,
//!   `new_get_skb_ifindex`, `new_get_constant`,
//!   `new_test_pkt_write_access_subprog`, `new_do_bind`,
//!   `security_new_get_constant`, `test_freplace_void`, `new_handle_kprobe`,
//!   `new_connect_v4_prog`, `replace_btf_unreliable_kprobe`,
//!   `test_freplace_int_with_void`, `fmod_ret_test`, `new_test_pkt_access`,
//!   `xdp_drop_prog`, `xdp_cpumap_prog`.
//! - `progs/freplace_dead_global_func.c`, with the verdicts
//!   `prog_tests/global_func_dead_code.c` states: `freplace_prog` on
//!   `global_good` and on `global_dead`.
//! - `progs/test_trace_ext.c` and `progs/test_trace_ext_tracing.c`, with the
//!   verdicts `prog_tests/trace_ext.c` states: `test_pkt_md_access_new`,
//!   `fentry`, `fexit`.
//! - `progs/summarization.c` and `progs/summarization_freplace.c`, with the
//!   verdicts `prog_tests/summarization.c` states:
//!   `main_changes_with_subprogs`, `main_might_sleep_with_subprogs` and the
//!   eight extension loads named by their subtests.
//! - `progs/test_module_attach.c`, `progs/fentry_recursive.c`,
//!   `progs/fentry_recursive_target.c`, `progs/clone_attach_btf_id.c` and
//!   `progs/recursion.c`, with the verdicts `prog_tests/module_attach.c`,
//!   `prog_tests/recursive_attach.c`, `prog_tests/clone_attach_btf_id.c` and
//!   `prog_tests/recursion.c` state: `handle_raw_tp`, `handle_raw_tp_bare`,
//!   `handle_raw_tp_writable_bare`, `handle_tp_btf`, `handle_fentry`,
//!   `handle_fentry_manual`, `handle_fentry_explicit`,
//!   `handle_fentry_explicit_manual`, `handle_fexit`, `handle_fexit_ret`,
//!   `handle_fmod_ret`, `kprobe_multi`, `test1`, `fentry_target`,
//!   `recursive_attach` (twice), `fentry_handler`, `on_delete`.
//! - `progs/kfree_skb.c`, `progs/test_fill_link_info.c`,
//!   `progs/test_kernel_flag.c`, `progs/livepatch_trampoline.c` and
//!   `progs/tramp_prog_detach.c`, with the verdicts `prog_tests/kfree_skb.c`,
//!   `prog_tests/fill_link_info.c`, `prog_tests/kernel_flag.c`,
//!   `prog_tests/livepatch_trampoline.c` and `prog_tests/tramp_prog_detach.c`
//!   state: `trace_kfree_skb`, `fentry_eth_type_trans`, `fexit_eth_type_trans`,
//!   `kprobe_run`, `uprobe_run`, `tp_run`, `event_run`, `kmulti_run`,
//!   `umulti_run`, `tmulti_run`, `bpf`, `fentry_cmdline`, `fexit_cmdline`,
//!   `fentry_sleepable`, `fentry_victim`, `fexit_sleepable`, `fexit_victim`.
//! - `progs/lsm.c`, `progs/lsm_bdev.c`, `progs/lsm_cgroup.c`, `progs/ima.c`,
//!   `progs/bprm_opts.c` and `progs/test_deny_namespace.c`, with the verdicts
//!   `prog_tests/test_lsm.c`, `prog_tests/lsm_bdev.c`,
//!   `prog_tests/lsm_cgroup.c`, `prog_tests/test_ima.c`,
//!   `prog_tests/test_bprm_opts.c` and `prog_tests/deny_namespace.c` state:
//!   `test_int_hook`, `test_void_hook`, `test_task_free`,
//!   `test_sys_setdomainname`, `bdev_setintegrity`, `bdev_free_security`,
//!   `bdev_alloc_security`, `socket_post_create`, `socket_post_create2`,
//!   `socket_bind`, `socket_bind2`, `socket_alloc`, `socket_clone`,
//!   `skipcap_first`, `skipcap_second`, `socket_first`, `socket_second`,
//!   `bprm_committed_creds`, `bprm_creds_for_exec`, `kernel_read_file`,
//!   `secure_exec`, `test_userns_create`.
//! - `progs/test_helper_restricted.c`, with the verdict
//!   `prog_tests/helper_restricted.c` states: `raw_tp_timer`, `tp_timer`,
//!   `kprobe_timer`, `perf_event_timer`, `raw_tp_spin_lock`, `tp_spin_lock`,
//!   `kprobe_spin_lock`, `perf_event_spin_lock`.
//! - `progs/trigger_bench.c`, with the verdict `benchs/bench_trigger.c` states:
//!   the seventeen `bench_trigger_*`, `bench_*_empty` and `trigger_*` programs.
//! - `progs/bpf_mod_race.c`, `progs/ksym_race.c`, `progs/kfunc_call_race.c` and
//!   `progs/test_subprogs_extable.c`, with the verdicts
//!   `prog_tests/bpf_mod_race.c` and `prog_tests/subprogs_extable.c` state:
//!   `widen_race`, `fexit_init_module`, `fexit_module_get`, `ksym_fail`,
//!   `kfunc_call_fail`, `handle_fexit_ret_subprogs`,
//!   `handle_fexit_ret_subprogs2`, `handle_fexit_ret_subprogs3`.
//! - `progs/test_d_path.c`, `progs/security_bpf_map.c`, `progs/ksock_lsm.c`
//!   with `progs/ksock_common.h` and `progs/test_sk_storage_tracing.c`, with
//!   the verdicts `prog_tests/d_path.c`, `prog_tests/bpftool_maps_access.c`,
//!   `prog_tests/ksock.c` and `prog_tests/sk_storage_tracing.c` state:
//!   `prog_stat`, `prog_close`, `prog_fallocate`, `fmod_bpf_map`,
//!   `fentry_dummy1`, `ksock_setup`, `ksock_socket_bind`,
//!   `trace_inet_sock_set_state`, `trace_inet_csk_listen_start`,
//!   `trace_tcp_connect`, `inet_csk_accept`, `tcp_retransmit_synack`,
//!   `tcp_bad_csum`.
//! - `progs/test_tcp_estats.c`, with the verdict `prog_tests/tcp_estats.c`
//!   states on its `bpf_prog_test_load`: `_dummy_tracepoint`.
//! - outside `tools/testing/selftests/bpf`:
//!   `tools/testing/selftests/net/af_unix/scm_rights_denial_lsm.bpf.c`, with
//!   the verdict `scm_rights_denial_lsm.c` states on its `bpf_object__load`:
//!   `scm_rights_deny`.
//!
//! The trusted pointers a hook passes (`struct file`, `struct path`, `struct
//! inode`) read as raw pointer arguments of the body, the address of a
//! field a trusted object embeds (`&file->f_path`) as a raw pointer
//! argument under the name of the field, and a pointer field the kernel
//! holds trusted or null (`new_dentry->d_inode`, the `file` of
//! `mmap_file`) as a raw pointer argument the program checks with
//! `is_null`; a load through such a pointer before its null check (`invalid
//! mem access 'trusted_ptr_or_null_'`), a program attached to a hook the
//! kernel keeps closed (`points to disabled hook`), a program type that
//! takes no sleepable program (`Program of this type cannot be sleepable`)
//! and a direct access to the arguments of a multi-function program
//! (`doesn't have 1-th argument`, `invalid bpf_context access`) read as
//! [`ended`]. `struct inode` holds `i_ino` at 64 on x86-64.
//!
//! The arguments of a tracing program (`BPF_PROG`, the `struct pt_regs` of
//! `BPF_KPROBE` and `BPF_UPROBE`) read as the parameters of its body, a
//! pointer the kernel types by BTF as a raw pointer whose field loads read
//! [`bpf_probe_read_kernel`] at the offset of the x86-64 kernel BTF (the
//! probe load the kernel translates them to), and the `ret` argument of an
//! `lsm` hook as the `int` the kernel bounds to the range of the hook. The
//! globals of a program that reaches many read as the fields of one
//! `#[repr(C)]` struct (`Bss`), and the answer of a helper whose number the
//! program drops (`bpf_get_current_pid_tgid`, `bpf_ktime_get_ns`) as an
//! argument of the body, one per call that a path reaches.

use core::{
    mem::MaybeUninit,
    ptr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
};

use super::*;

/// `progs/verifier_vfs_accept.c:14` to `:101`: the executable file of the
/// current task taken and put in a sleepable and in a plain
/// `lsm/file_open` program; the executable file of the `task` argument of
/// `lsm.s/task_alloc` taken and put; the path of the `path` argument of
/// `lsm.s/inode_getattr` and of `&file->f_path` of `lsm.s/file_open`
/// written into the 64-byte global `buf` through `bpf_path_d_path`; and
/// `i_ino` of the `d_inode` of `new_dentry` past its null check, `-EACCES`
/// (`-13`) for 0. `__success`: the kernel loads the six programs.
const _: () = {
    #[inline(never)]
    fn get_task_exe_file_and_put_kfunc_from_current_sleepable(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
    ) -> u64 {
        sleepable();
        let Some(acquired) = bpf_get_task_exe_file(bpf_get_current_task_btf())
        else {
            return 0;
        };
        bpf_put_file(acquired);
        0
    }

    #[inline(never)]
    fn get_task_exe_file_and_put_kfunc_from_current_non_sleepable(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
    ) -> u64 {
        let Some(acquired) = bpf_get_task_exe_file(bpf_get_current_task_btf())
        else {
            return 0;
        };
        bpf_put_file(acquired);
        0
    }

    #[inline(never)]
    fn get_task_exe_file_and_put_kfunc_from_argument(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::TaskAlloc,
        >,
    ) -> u64 {
        sleepable();
        let task = trusted_argument::<kernel::TaskStruct>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let Some(acquired) = bpf_get_task_exe_file(task.get()) else {
            return 0;
        };
        bpf_put_file(acquired);
        0
    }

    #[inline(never)]
    fn path_d_path_from_path_argument(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::InodeGetattr,
        >,
        buf: &mut [u8; 64],
    ) -> u64 {
        sleepable();
        let path = trusted_argument::<kernel::Path>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let _ret =
            low32(bpf_path_d_path(path.as_ptr().cast(), buf.as_mut_ptr(), 64))
                .cast_signed();
        0
    }

    #[inline(never)]
    fn path_d_path_from_file_argument(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
        buf: &mut [u8; 64],
    ) -> u64 {
        sleepable();
        let file = trusted_argument::<kernel::File>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let path = field_of(file.as_ptr(), field!(File, f_path));
        let _ret =
            low32(bpf_path_d_path(path, buf.as_mut_ptr(), 64)).cast_signed();
        0
    }

    #[inline(never)]
    fn inode_rename(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::InodeRename,
        >,
    ) -> u64 {
        sleepable();
        let new_dentry = trusted_argument::<kernel::Dentry>(
            ptr::from_ref(context).cast::<u8>(),
            3,
        );
        let Some(inode) = nullable_pointer::<kernel::Inode>(new_dentry.d_inode)
        else {
            return 0;
        };
        let ino = inode.i_ino;
        if ino == 0 {
            return bounded((-13_i64).cast_unsigned(), -4095, 0);
        }
        0
    }

    holds!(inode_rename => [LinuxSafe, XDP]);
    pending!(get_task_exe_file_and_put_kfunc_from_current_sleepable, get_task_exe_file_and_put_kfunc_from_current_non_sleepable, get_task_exe_file_and_put_kfunc_from_argument, path_d_path_from_path_argument, path_d_path_from_file_argument => [LinuxSafe, XDP]);
};

/// `progs/verifier_vfs_reject.c:15` to `:176`, the file kfuncs of sleepable
/// `lsm` programs, `buf` the global of `PATH_MAX` (4096) bytes:
/// `bpf_get_task_exe_file` of `NULL`, of a frame address and of the
/// untrusted `current->parent`; an executable file taken and kept;
/// `bpf_put_file` of the `file` argument; `bpf_path_d_path` of `NULL`, of
/// the untrusted `&task->fs->root` and `&current->fs->pwd`, of
/// `&file->f_task_work` (a `struct file` member), with `PATH_MAX * 2` bytes
/// of `buf`, and from an `fentry/vfs_open` program; and `i_ino` of the
/// `d_inode` of `new_dentry` without a null check. `__failure` with
/// `__msg("Possibly NULL pointer passed to trusted R1")`, `__msg("R1 is fp
/// expected STRUCT task_struct")`, `__msg("R1 must be referenced or
/// trusted")`, `__msg("Unreleased reference")`, `__msg("release kfunc
/// bpf_put_file expects referenced PTR_TO_BTF_ID passed to R1")`,
/// `__msg("Possibly NULL pointer passed to trusted R1")`,
/// `__msg("dereference of modified untrusted_ptr_")` (twice),
/// `__msg("kernel function bpf_path_d_path R1 expected pointer to STRUCT
/// path but R1 has a pointer to STRUCT file")`, `__msg("invalid access to
/// map value, value_size=4096 off=0 size=8192")`, `__msg("calling kernel
/// function bpf_path_d_path is not allowed")` and `__msg("invalid mem
/// access 'trusted_ptr_or_null_'")`: the kernel ends the twelve programs.
const _: () = {
    #[inline(never)]
    fn get_task_exe_file_kfunc_null(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
    ) -> u64 {
        sleepable();
        ended();
        0
    }

    #[inline(never)]
    fn get_task_exe_file_kfunc_fp(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::InodeGetxattr,
        >,
    ) -> u64 {
        sleepable();
        let x = MaybeUninit::<u64>::uninit();
        let _task = ptr::from_ref(&x);
        ended();
        0
    }

    #[inline(never)]
    fn get_task_exe_file_kfunc_untrusted(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
    ) -> u64 {
        sleepable();
        let _current = bpf_get_current_task_btf();
        ended();
        0
    }

    #[inline(never)]
    fn get_task_exe_file_kfunc_unreleased(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
    ) -> u64 {
        sleepable();
        let Some(_acquired) = bpf_get_task_exe_file(bpf_get_current_task_btf())
        else {
            return 0;
        };
        0
    }

    #[inline(never)]
    fn put_file_kfunc_unacquired(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
        _file: *mut u8,
    ) -> u64 {
        sleepable();
        ended();
        0
    }

    #[inline(never)]
    fn path_d_path_kfunc_null(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
        buf: &mut [u8; 4096],
    ) -> u64 {
        sleepable();
        bpf_path_d_path(ptr::null(), buf.as_mut_ptr(), 4096);
        0
    }

    #[inline(never)]
    fn path_d_path_kfunc_untrusted_from_argument(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::TaskAlloc,
        >,
        _task: &kernel::TaskStruct,
    ) -> u64 {
        sleepable();
        ended();
        0
    }

    #[inline(never)]
    fn path_d_path_kfunc_untrusted_from_current(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
    ) -> u64 {
        sleepable();
        let _current = bpf_get_current_task_btf();
        ended();
        0
    }

    #[inline(never)]
    fn path_d_path_kfunc_type_mismatch(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
        _file: *const u8,
    ) -> u64 {
        sleepable();
        ended();
        0
    }

    #[inline(never)]
    fn path_d_path_kfunc_invalid_buf_sz(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
        f_path: *const u8,
        buf: &mut [u8; 4096],
    ) -> u64 {
        sleepable();
        bpf_path_d_path(f_path, buf.as_mut_ptr(), 4096 * 2);
        0
    }

    #[inline(never)]
    fn path_d_path_kfunc_non_lsm(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        _path: *const u8,
    ) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn inode_rename(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::InodeRename,
        >,
        d_inode: *const u8,
    ) -> u64 {
        sleepable();
        let _inode = d_inode;
        ended()
    }

    breaks!(
        get_task_exe_file_kfunc_null,
        get_task_exe_file_kfunc_fp,
        get_task_exe_file_kfunc_untrusted,
        get_task_exe_file_kfunc_unreleased,
        put_file_kfunc_unacquired,
        path_d_path_kfunc_null,
        path_d_path_kfunc_untrusted_from_argument,
        path_d_path_kfunc_untrusted_from_current,
        path_d_path_kfunc_type_mismatch,
        path_d_path_kfunc_invalid_buf_sz,
        path_d_path_kfunc_non_lsm,
        inode_rename,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_lsm.c:8` to `:128`, the return values of `lsm` hooks
/// through [`bounded`]: 0 and -4095 from `file_permission` and -4096, 4096
/// and 1 from `file_mprotect`, both of range `[-4095, 0]`; 1, 0, -1 and 2
/// from `audit_rule_known`, a `bool` hook of range `[0, 1]`; and -4096 and
/// 4096 from the `void` hook `file_free_security`, which takes any value.
/// `__success` twice, `__failure __msg("R0 has smin=-4096 smax=-4096 should
/// have been in [-4095, 0]")`, `__msg("R0 has smin=4096 smax=4096 ...")`,
/// `__msg("R0 has smin=1 smax=1 ...")`, `__success` twice, `__failure
/// __msg("R0 has smin=-1 smax=-1 should have been in [0, 1]")`,
/// `__msg("R0 has smin=2 smax=2 ...")` and `__success` twice: the kernel
/// loads seven programs and ends the other four exits.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro retval($(
        $name:ident @ $hook:ident($n:literal): $r0:literal in $min:literal, $max:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<$n, BPF_PROG_TYPE_LSM, BPF_LSM_MAC, lsm::$hook>,
            ) -> u64 {
                let r0 = i64::from($r0).cast_unsigned();
                bounded(r0, $min, $max)
            }
        )+
    }

    retval!(
        errno_zero_retval_test1 @ FilePermission(3): 0 in -4095, 0;
        errno_zero_retval_test2 @ FilePermission(3): -4095 in -4095, 0;
        errno_zero_retval_test4 @ FileMprotect(4): -4096 in -4095, 0;
        errno_zero_retval_test5 @ FileMprotect(4): 4096 in -4095, 0;
        errno_zero_retval_test6 @ FileMprotect(4): 1 in -4095, 0;
        bool_retval_test1 @ AuditRuleKnown(2): 1 in 0, 1;
        bool_retval_test2 @ AuditRuleKnown(2): 0 in 0, 1;
        bool_retval_test3 @ AuditRuleKnown(2): -1 in 0, 1;
        bool_retval_test4 @ AuditRuleKnown(2): 2 in 0, 1;
    );

    #[inline(never)]
    fn void_retval_test1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileFreeSecurity,
        >,
    ) -> u64 {
        i64::from(-4096_i32).cast_unsigned()
    }

    #[inline(never)]
    fn void_retval_test2(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileFreeSecurity,
        >,
    ) -> u64 {
        4096
    }

    holds!(
        errno_zero_retval_test1,
        errno_zero_retval_test2,
        bool_retval_test1,
        bool_retval_test2,
        void_retval_test1,
        void_retval_test2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        errno_zero_retval_test4,
        errno_zero_retval_test5,
        errno_zero_retval_test6,
        bool_retval_test3,
        bool_retval_test4,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_lsm.c:130` to `:213`: `r0 = 0` from the hooks
/// `getprocattr`, `setprocattr` and `ismaclabel`, which the kernel keeps
/// closed to `lsm` programs; `file->f_inode` of the nullable `file` of
/// `mmap_file` loaded without and with a null check (`f_inode` at 32 of
/// `struct file`); an `lsm_cgroup/file_open` program loaded with
/// `BPF_F_SLEEPABLE`; and the return value slot at 24 of the arguments of
/// `file_mprotect` loaded over `r6 = 0`, then `r6 /= 0` on the side where
/// it reads nonzero. `__failure __msg("points to disabled hook")` three
/// times, `__failure __msg("R1 invalid mem access 'trusted_ptr_or_null_'")`,
/// `__success`, `__failure __msg("Program of this type cannot be
/// sleepable") __flag(BPF_F_SLEEPABLE)` and `__failure __msg("div by
/// zero")`: the kernel loads `null_check` and ends the other six programs.
const _: () = {
    #[inline(never)]
    fn disabled_hook_test1(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Getprocattr,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn disabled_hook_test2(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Setprocattr,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn disabled_hook_test3(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Ismaclabel,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn no_null_check(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::MmapFile,
        >,
    ) -> u64 {
        let _file = nullable_argument::<kernel::File>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        ended();
        0
    }

    #[inline(never)]
    fn null_check(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::MmapFile,
        >,
    ) -> u64 {
        let file = nullable_argument::<kernel::File>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        if let Some(file) = file {
            let _inode = file.f_inode;
        }
        0
    }

    #[inline(never)]
    fn sleepable_lsm_cgroup(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_CGROUP,
            lsm::FileOpen,
        >,
    ) -> u64 {
        sleepable();
        ended()
    }

    #[inline(never)]
    fn retval_load_resets_bounds(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileMprotect,
        >,
    ) -> u64 {
        let _r6: u64 = 0;
        let r6 = load64(ptr::from_ref(context).cast::<u8>(), 24);
        if r6 != 0 {
            ended();
        }
        bounded(0, -4095, 0)
    }

    holds!(null_check => [LinuxSafe, XDP]);
    breaks!(
        disabled_hook_test1,
        disabled_hook_test2,
        disabled_hook_test3,
        no_null_check,
        sleepable_lsm_cgroup,
        retval_load_resets_bounds,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_d_path.c:8` to `:46`, "d_path accept" and "d_path
/// reject": the path of the first argument written by `bpf_d_path` into 8
/// zeroed frame bytes, from an `fentry/dentry_open` program, whose function
/// the helper allowlist holds, and from an `fentry/d_path` program, whose
/// function it leaves out. `__success __retval(0)` and `__failure
/// __msg("helper call is not allowed in probe")`: the kernel loads the
/// first program and ends the call of the second.
const _: () = {
    #[inline(never)]
    fn d_path_accept(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let r1: *const u8 = ptr::with_exposed_provenance(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2 = r10.wrapping_offset(-8);
        let r6: u64 = 0;
        store64(r2, 0, r6);
        let r3: u64 = 8;
        bpf_d_path(r1, r2, u64::from(low32(r3)));
        0
    }

    #[inline(never)]
    fn d_path_reject(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let _r1 = load64(ptr::from_ref(context).cast::<u8>(), 0);
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2 = r10.wrapping_offset(-8);
        let r6: u64 = 0;
        store64(r2, 0, r6);
        let _r3: u64 = 8;
        ended();
        0
    }

    pending!(d_path_accept => [LinuxSafe, XDP]);
    breaks!(d_path_reject => [LinuxSafe, XDP]);
};

/// `progs/verifier_helper_restricted.c:20` to `:166`: `call
/// bpf_ktime_get_coarse_ns` from a `kprobe`, a `tracepoint`, a `perf_event`
/// and a `raw_tracepoint` program; and `bpf_spin_lock` on the value of
/// `map_spin_lock` (8 bytes, `struct val`) past its null check, from the
/// same four program types. `__failure __msg("program of this type cannot
/// use helper bpf_ktime_get_coarse_ns")` and `__failure __msg("tracing
/// progs cannot use bpf_spin_lock yet")`, four times each: the kernel ends
/// the eight calls.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro coarse($($name:ident: $context:ty),+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                ended();
                0
            }
        )+

        breaks!($($name,)+ => [LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro spin_lock($($name:ident: $context:ty),+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context, value: Option<&mut [u8; 8]>) -> u64 {
                let _key: u64 = 0;
                let Some(value) = value else {
                    return 0;
                };
                let _r1 = value.as_mut_ptr();
                ended()
            }
        )+

        breaks!($($name,)+ => [LinuxSafe, XDP]);
    }

    coarse!(
        in_bpf_prog_type_kprobe_1: PtRegs<BPF_PROG_TYPE_KPROBE>,
        in_bpf_prog_type_tracepoint_1: TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        bpf_prog_type_perf_event_1: BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        bpf_prog_type_raw_tracepoint_1: BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>
    );
    spin_lock!(
        in_bpf_prog_type_kprobe_3: PtRegs<BPF_PROG_TYPE_KPROBE>,
        in_bpf_prog_type_tracepoint_3: TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        bpf_prog_type_perf_event_3: BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        bpf_prog_type_raw_tracepoint_3: BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>
    );
};

/// `progs/kprobe_multi_verifier.c:11` to `:31` and
/// `progs/uprobe_multi_verifier.c:11` to `:31`: 0, 1 and 2 returned from a
/// `kprobe.session` and from an `uprobe.session` program, whose return
/// value the kernel bounds to `[0, 1]` through [`bounded`]. `__success`
/// twice and `__failure __msg("At program exit the register R0 has smin=2
/// smax=2 should have been in [0, 1]")`, for each: the kernel loads four
/// programs and ends the exit of the other two.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro session($($name:ident: $context:ty => $r0:literal;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                bounded($r0, 0, 1)
            }
        )+
    }

    session!(
        kprobe_session_return_0: PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_SESSION> => 0;
        kprobe_session_return_1: PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_SESSION> => 1;
        kprobe_session_return_2: PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_SESSION> => 2;
        uprobe_sesison_return_0: PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION> => 0;
        uprobe_sesison_return_1: PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION> => 1;
        uprobe_sesison_return_2: PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION> => 2;
    );

    holds!(
        kprobe_session_return_0,
        kprobe_session_return_1,
        uprobe_sesison_return_0,
        uprobe_sesison_return_1,
        => [LinuxSafe, XDP]
    );
    breaks!(kprobe_session_return_2, uprobe_sesison_return_2, => [LinuxSafe, XDP]);
};

/// `progs/tracing_multi_verifier.c:9` to `:31` and
/// `progs/ksock_lsm_verifier.c:12` to `:33`: the first argument of an
/// `fentry.multi` program, the return value of an `fexit.multi` program at
/// offset 24 and the third argument of an `fsession.multi` program at
/// offset 16, each read through `BPF_PROG`, which the multi-function
/// context leaves typeless; and `bpf_ksock_send` of the kernel socket a
/// `lsm.s/socket_sendmsg` program swaps out of the value of
/// `__ksock_ctx_map` (8 bytes, the kptr `ctx` at 0) past its null check,
/// returning its `ret` argument, the `int` return slot at 24 past the 3
/// arguments of `socket_sendmsg(struct socket *sock, struct msghdr *msg, int
/// size)` in its context, at a null value and a null socket.
/// `__failure` with `__msg("func 'bpf_multi_func' doesn't have 1-th
/// argument")`, `__msg("invalid bpf_context access off=24 size=8")`,
/// `__msg("invalid bpf_context access off=16 size=8")` and
/// `__msg("calling kernel function bpf_ksock_send is not allowed")`: the
/// kernel ends the four programs.
const _: () = {
    /// `struct __ksock_ctx_value` (`progs/ksock_common.h`, 8 bytes): `ctx` 0,
    /// the value BTF of `__ksock_ctx_map`.
    #[repr(C)]
    struct KsockCtxValue {
        ctx: Kptr<kernel::BpfKsock>,
    }

    #[inline(never)]
    fn fentry_direct_access(
        _context: &BpfRawTracepointArgs<
            0,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY_MULTI,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn fexit_direct_access(
        _context: &BpfRawTracepointArgs<
            0,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT_MULTI,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn fsession_direct_access(
        _context: &BpfRawTracepointArgs<
            0,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FSESSION_MULTI,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn ksock_socket_sendmsg(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::SocketSendmsg,
        >,
        v: Option<&mut KsockCtxValue>,
    ) -> u64 {
        sleepable();
        let ret = low32(load32(ptr::from_ref(context).cast::<u8>(), 24))
            .cast_signed();
        let _key: u32 = 0;
        let Some(v) = v else {
            return i64::from(ret).cast_unsigned();
        };
        let Some(_ks) = bpf_kptr_xchg(&raw mut v.ctx, None) else {
            return i64::from(ret).cast_unsigned();
        };
        ended();
        0
    }

    breaks!(
        fentry_direct_access,
        fexit_direct_access,
        fsession_direct_access,
        ksock_socket_sendmsg,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/cgroup_attach_autodetach.c:11`,
/// `prog_tests/cgroup_attach_override.c:13` and `prog_tests/tc_opts.c:2379`:
/// `r0 = 1; exit` as the two `allow_prog` of `cgroup_attach_autodetach`; `r0 =
/// verdict; exit` with `verdict` 1 (`allow_prog`) and 0 (`drop_prog`),
/// `cgroup/skb` programs; and `r0 = 0; exit` as the `tc` program of
/// `generate_dummy_prog`, loaded 64 times for each target of `ns_tc_opts_max`
/// with `log_level` 0 and an empty log (`ASSERT_STREQ(log_buf, "")`).
/// `CHECK(allow_prog[i] < 0, "prog_load")`, `CHECK(allow_prog < 0,
/// "prog_load_allow")`, `CHECK(drop_prog < 0, "prog_load_drop")` and
/// `ASSERT_GE(fd, 0, "prog_fd")`: the kernel loads the four programs.
const _: () = {
    #[inline(never)]
    fn cgroup_attach_autodetach(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn cgroup_attach_override_allow_prog(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn cgroup_attach_override_drop_prog(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let r0: u64 = 0;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn ns_tc_opts_max(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r0: u64 = 0;
        r0
    }

    holds!(
        cgroup_attach_autodetach,
        cgroup_attach_override_allow_prog,
        cgroup_attach_override_drop_prog,
        ns_tc_opts_max,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/cgroup_attach_multi.c:13` to `:75`, `prog_load_cnt(1, 1 << i)`
/// for `i` 0 to 6, a `cgroup/skb` program: `w0 = 0` stored at `r10 - 4` as the
/// key, `bpf_map_lookup_elem` on the 8-byte array map and, past the null check,
/// `lock *(u64 *)(r0 + 0) += r1` with `r1 = val`; `bpf_get_local_storage` on
/// the cgroup storage map (`BPF_LD_MAP_FD` of the `BPF_MAP_TYPE_CGROUP_STORAGE`
/// of 8-byte values under the 16-byte `struct bpf_cgroup_storage_key` the
/// loader creates) and `lock *(u32 *)(r0 + 0) += w1` with `r1 = val`;
/// `bpf_get_local_storage` on the per-CPU cgroup storage map (the
/// `BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE` of the same sizes), a 4-byte load at 0,
/// `r3 += 1` and its 4-byte store back; then `r0 = verdict` (1) and `exit`.
/// Each row spells one load: its name and `val`. `CHECK(allow_prog[i] < 0,
/// "prog_load")`: the kernel loads the seven programs.
const _: () = {
    static CGROUP_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGROUP_STORAGE, 16, 8, 0, 0);
    static PERCPU_CGROUP_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE, 16, 8, 0, 0);

    #[rustc_macro_transparency = "semiopaque"]
    macro prog_load_cnt($($name:ident: $val:expr;)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
                value: Option<&mut [u8; 8]>,
            ) -> u64 {
                let mut frame = [0_u8; 4];
                let r10 = frame.len();
                let r0: u32 = 0;
                frame[r10 - 4..r10].copy_from_slice(&r0.to_le_bytes());
                if let Some(value) = value {
                    let r1: u64 = $val;
                    // SAFETY: the atomic adds to the 8 bytes of the value.
                    unsafe {
                        AtomicU64::from_ptr(value.as_mut_ptr().cast::<u64>())
                    }
                    .fetch_add(r1, Relaxed);
                }
                let r1 = &raw const CGROUP_STORAGE;
                let r2: u64 = 0;
                let r0 = bpf_get_local_storage(r1, r2);
                let r1: u64 = $val;
                // SAFETY: the atomic adds to the first 4 bytes of the 8-byte
                // value of the cgroup storage.
                unsafe { AtomicU32::from_ptr(r0.cast::<u32>()) }
                    .fetch_add(low32(r1), Relaxed);
                let r1 = &raw const PERCPU_CGROUP_STORAGE;
                let r2: u64 = 0;
                let r0 = bpf_get_local_storage(r1, r2);
                let mut r3 = load32(r0, 0);
                r3 = r3.wrapping_add(0x1);
                store32(r0, 0, r3);
                let r0: u64 = 1;
                bounded(r0, 0, 1)
            }
        )+

        pending!($($name),+ => [LinuxSafe, XDP]);
    }

    prog_load_cnt! {
        cgroup_attach_multi_allow_prog_0: 1 << 0;
        cgroup_attach_multi_allow_prog_1: 1 << 1;
        cgroup_attach_multi_allow_prog_2: 1 << 2;
        cgroup_attach_multi_allow_prog_3: 1 << 3;
        cgroup_attach_multi_allow_prog_4: 1 << 4;
        cgroup_attach_multi_allow_prog_5: 1 << 5;
        cgroup_attach_multi_allow_prog_6: 1 << 6;
    }
};

/// `prog_tests/flow_dissector_reattach.c:42`, `load_prog`: `r0 = BPF_OK` (0)
/// and `exit`, loaded as the two `flow_dissector` programs of `run_tests` and
/// as the `socket` program `prog3` of "link update invalid prog".
/// `CHECK_FAIL(fd < 0)`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn flow_dissector_reattach_flow_dissector(
        _context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR>,
    ) -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn flow_dissector_reattach_socket_filter(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        r0
    }

    holds!(
        flow_dissector_reattach_flow_dissector,
        flow_dissector_reattach_socket_filter,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/fexit_bpf2bpf.c:468`, `prog_tests/fexit_stress.c:20` and
/// `prog_tests/module_fentry_shadow.c:74`: `r0 = 0; exit` as the `fentry`
/// program `bind4_fentry` on the `cgroup/bind4` program `bind_v4_prog`
/// (`attach_prog_fd`, `fentry_to_cgroup_bpf`); as the `fexit` program on
/// `bpf_fentry_test1`, loaded `bpf_max_tramp_links` times; and as the
/// `fentry` programs on the `vmlinux` function and on the `bpf_testmod`
/// function of the same name (`attach_btf_obj_fd`). `ASSERT_GE(fentry_fd, 0,
/// "load_fentry")`, `ASSERT_GE(fexit_fd[i], 0, "fexit load")` and
/// `ASSERT_GE(prog_fd[i], 0, "bpf_prog_load")`: the kernel loads the four
/// programs.
const _: () = {
    #[inline(never)]
    fn fexit_bpf2bpf_fentry_to_cgroup_bpf(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let r0: u64 = 0;
        bounded(r0, 0, 0)
    }

    #[inline(never)]
    fn fexit_stress(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
    ) -> u64 {
        let r0: u64 = 0;
        bounded(r0, 0, 0)
    }

    #[inline(never)]
    fn module_fentry_shadow_vmlinux(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let r0: u64 = 0;
        bounded(r0, 0, 0)
    }

    #[inline(never)]
    fn module_fentry_shadow_bpf_testmod(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let r0: u64 = 0;
        bounded(r0, 0, 0)
    }

    holds!(
        fexit_bpf2bpf_fentry_to_cgroup_bpf,
        fexit_stress,
        module_fentry_shadow_vmlinux,
        module_fentry_shadow_bpf_testmod,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/xdp_dev_bound_only.c:8`, `load_dummy_prog`: `r0 = 0; exit`, an
/// `xdp` program bound to the `veth` device `eth42` (`prog_ifindex`), loaded
/// as `dummy1` with `BPF_F_XDP_DEV_BOUND_ONLY` and as `dummy2` with no flags,
/// which asks the device to offload the program; the `veth` device offloads
/// no program, so `bpf_prog_dev_bound_init` answers `-EINVAL` before the
/// kernel walks it. `ASSERT_GE(fd1, 0)` and `ASSERT_EQ(fd2, -EINVAL)`: the
/// kernel loads the first program and ends the load of the second.
const _: () = {
    #[inline(never)]
    fn xdp_dev_bound_only_offdev_dummy1(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn xdp_dev_bound_only_offdev_dummy2(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        ended()
    }

    holds!(xdp_dev_bound_only_offdev_dummy1 => [LinuxSafe, XDP]);
    breaks!(xdp_dev_bound_only_offdev_dummy2 => [LinuxSafe, XDP]);
};

/// `progs/tracing_failure.c:10` to `:38`: `fentry` programs on
/// `bpf_spin_lock`, `bpf_spin_unlock` and `__rcu_read_lock`, and `fexit`
/// programs on `do_exit` and `bpf_testmod_test_int128_ret`, each returning
/// 0. `prog_tests/tracing_failure.c` loads each program alone through
/// `bpf_program__set_autoload` and states `ASSERT_OK(err,
/// "tracing_failure__load")` for the first two, whose attach the kernel ends
/// past the load, and `ASSERT_ERR(err, "tracing_failure__load")` with
/// "Attaching tracing programs to function '__rcu_read_lock' is rejected.",
/// "Attaching fexit/fsession/fmod_ret to __noreturn function 'do_exit' is
/// rejected." and "with a >8 byte return value is not supported for this
/// attach type" for the other three, the attach target the kernel ends
/// before it walks the program: the kernel loads the first two and ends the
/// other three.
const _: () = {
    #[inline(never)]
    fn test_spin_lock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn test_spin_unlock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn tracing_deny(
        _context: &BpfRawTracepointArgs<
            0,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn fexit_noreturns(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn fexit_int128_ret(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
    ) -> u64 {
        ended()
    }

    holds!(test_spin_lock, test_spin_unlock => [LinuxSafe, XDP]);
    breaks!(
        tracing_deny,
        fexit_noreturns,
        fexit_int128_ret,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_d_path_check_rdonly_mem.c`, `d_path_check_rdonly_mem`: an
/// `fentry/security_inode_getattr` program takes the copy of the `const
/// int` ksym `bpf_prog_active` that `bpf_per_cpu_ptr` answers for the
/// current CPU and, past its null check, hands it to `bpf_d_path(path,
/// active, sizeof(int))` as the buffer the helper writes. "check_rdonly_mem"
/// of `prog_tests/d_path.c` states `ASSERT_ERR_PTR(skel,
/// "unexpected_load_overwriting_rdonly_mem")`: the kernel ends the load. The
/// read-only memory handed to a helper that writes it reads as [`ended`] at
/// the call.
const _: () = {
    static BPF_PROG_ACTIVE: PerCpu<i32> = PerCpu::new();

    #[inline(never)]
    fn d_path_check_rdonly_mem(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        _path: *const u8,
        _stat: *const u8,
        _request_mask: u32,
        _query_flags: u32,
    ) -> u64 {
        let cpu = low32(bpf_get_smp_processor_id());
        let active = bpf_per_cpu_ptr(
            (&raw const BPF_PROG_ACTIVE).cast(),
            u64::from(cpu),
        );
        if !active.is_null() {
            ended();
        }
        0
    }

    breaks!(d_path_check_rdonly_mem => [LinuxSafe, XDP]);
};

/// `progs/test_d_path_check_types.c`, `d_path_check_rdonly_mem`: the same
/// copy of `bpf_prog_active`, past its null check, handed to
/// `bpf_ringbuf_submit(active, 0)` as a record of the ring buffer `ringbuf`.
/// "check_alloc_mem" of `prog_tests/d_path.c` states `ASSERT_ERR_PTR(skel,
/// "unexpected_load_passing_wrong_type")`: the kernel ends the load. The
/// memory of another type than the ring buffer record reads as [`ended`] at
/// the call.
const _: () = {
    static BPF_PROG_ACTIVE: PerCpu<i32> = PerCpu::new();

    #[inline(never)]
    fn d_path_check_rdonly_mem(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        _path: *const u8,
        _stat: *const u8,
        _request_mask: u32,
        _query_flags: u32,
    ) -> u64 {
        let cpu = low32(bpf_get_smp_processor_id());
        let active = bpf_per_cpu_ptr(
            (&raw const BPF_PROG_ACTIVE).cast(),
            u64::from(cpu),
        );
        if !active.is_null() {
            ended();
        }
        0
    }

    breaks!(d_path_check_rdonly_mem => [LinuxSafe, XDP]);
};

/// `progs/test_sk_storage_trace_itself.c`, `trace_bpf_sk_storage_free`: an
/// `fentry/bpf_sk_storage_free` program takes the storage of `sk_stg_map`
/// for its socket with `BPF_SK_STORAGE_GET_F_CREATE` and stores 1 into it
/// past its null check, the helper the kernel denies to a tracing program
/// on the functions of the socket storage itself.
/// `prog_tests/sk_storage_tracing.c` states
/// `ASSERT_NULL(test_sk_storage_trace_itself__open_and_load())`: the kernel
/// ends the load, which reads as [`ended`] at the call.
const _: () = {
    #[inline(never)]
    fn trace_bpf_sk_storage_free(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        _sk: *const u8,
    ) -> u64 {
        ended();
        0
    }

    breaks!(trace_bpf_sk_storage_free => [LinuxSafe, XDP]);
};

/// `progs/test_autoload.c`: `prog1` and `prog2`, `raw_tp/sys_enter` and
/// `raw_tp/sys_exit` programs, store `true` into the globals `prog1_called`
/// and `prog2_called`; `prog3`, an `fentry` program on the function
/// `unexisting-kprobe-will-fail-if-loaded` the kernel lacks, stores 123
/// through a CO-RE `struct fake_kernel_struct` the kernel lacks and `true`
/// into `prog3_called`. `prog_tests/autoload.c` states `CHECK(skel,
/// "skel_open_and_load", "unexpected success")` on the object with all
/// three and `CHECK(err, "skel_load", ...)` on the object without `prog3`:
/// the kernel loads `prog1` and `prog2` and ends `prog3`, whose attach
/// target the loader and the kernel find nowhere.
const _: () = {
    #[inline(never)]
    fn prog1(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        prog1_called: &mut bool,
    ) -> u64 {
        *prog1_called = true;
        0
    }

    #[inline(never)]
    fn prog2(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        prog2_called: &mut bool,
    ) -> u64 {
        *prog2_called = true;
        0
    }

    #[inline(never)]
    fn prog3(
        _context: &BpfRawTracepointArgs<
            0,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        ended()
    }

    holds!(prog1, prog2 => [LinuxSafe, XDP]);
    breaks!(prog3 => [LinuxSafe, XDP]);
};

/// `progs/tracing_multi_check.c:28` to `:214`, `tracing_multi_arg_check`, the
/// function the objects of `progs/tracing_multi_attach.c`,
/// `progs/tracing_multi_attach_module.c`,
/// `progs/tracing_multi_intersect_attach.c` and
/// `progs/tracing_multi_session_attach.c` link in (`*.skel.h-deps` of the
/// `Makefile`) and declare `__hidden`, so the linker gives it static linkage
/// and the kernel walks it inside each caller: it returns 1 for a process
/// other than the global `pid`; reads the return value through
/// `bpf_get_func_ret` where `is_return` holds and the cookie through
/// `bpf_get_attach_cookie` where the global `test_cookies` holds; and, by
/// the address `bpf_get_func_ip(ctx)` answers against the ksyms
/// `bpf_fentry_test1` to `bpf_fentry_test10` and `bpf_testmod_fentry_test1`,
/// `2`, `3`, `7` and `11`, reads the arguments through `bpf_get_func_arg`,
/// narrows them to their C types, ors the mismatches into `err` and adds `err
/// == 0` and the argument checks to `*test_result`; it returns 0. The
/// addresses of the typeless ksyms read as the `u64` fields of [`Ksyms`]
/// under the kernel's own names, and the globals `pid` and `test_cookies`
/// as parameters.
const _: () = {
    #[repr(C)]
    struct Ksyms {
        bpf_fentry_test1: u64,
        bpf_fentry_test2: u64,
        bpf_fentry_test3: u64,
        bpf_fentry_test4: u64,
        bpf_fentry_test5: u64,
        bpf_fentry_test6: u64,
        bpf_fentry_test7: u64,
        bpf_fentry_test8: u64,
        bpf_fentry_test9: u64,
        bpf_fentry_test10: u64,
        bpf_testmod_fentry_test1: u64,
        bpf_testmod_fentry_test2: u64,
        bpf_testmod_fentry_test3: u64,
        bpf_testmod_fentry_test7: u64,
        bpf_testmod_fentry_test11: u64,
    }

    #[inline(never)]
    fn tracing_multi_arg_check<
        const N: usize,
        const EXPECTED_ATTACH_TYPE: u32,
    >(
        ctx: *const BpfRawTracepointArgs<
            N,
            BPF_PROG_TYPE_TRACING,
            EXPECTED_ATTACH_TYPE,
        >,
        test_result: &mut u64,
        is_return: bool,
        pid_tgid: u64,
        pid: i32,
        test_cookies: bool,
        ksyms: &Ksyms,
    ) -> i32 {
        let ip = bpf_get_func_ip(ctx.cast());
        let mut value: u64 = 0;
        let mut ret: u64 = 0;
        let mut cookie: u64 = 0;
        let mut err: i64 = 0;
        if pid_tgid >> 32 != i64::from(pid).cast_unsigned() {
            return 1;
        }
        if is_return {
            err |= bpf_get_func_ret(ctx.cast(), &raw mut ret).cast_signed();
        }
        if test_cookies {
            cookie = bpf_get_attach_cookie(ctx.cast());
        }
        if ip == ksyms.bpf_fentry_test1 {
            err |=
                bpf_get_func_arg(ctx.cast(), 0, &raw mut value).cast_signed();
            let a = low32(value).cast_signed();
            err |= if is_return { i64::from(ret != 2) } else { 0 };
            err |= if test_cookies {
                i64::from(cookie != 8)
            } else {
                0
            };
            *test_result =
                test_result.wrapping_add(u64::from(err == 0 && a == 1));
        } else if ip == ksyms.bpf_fentry_test2 {
            err |=
                bpf_get_func_arg(ctx.cast(), 0, &raw mut value).cast_signed();
            let a = low32(value).cast_signed();
            err |=
                bpf_get_func_arg(ctx.cast(), 1, &raw mut value).cast_signed();
            let b = value;
            err |= if is_return { i64::from(ret != 5) } else { 0 };
            err |= if test_cookies {
                i64::from(cookie != 9)
            } else {
                0
            };
            *test_result = test_result
                .wrapping_add(u64::from(err == 0 && a == 2 && b == 3));
        } else if ip == ksyms.bpf_fentry_test3 {
            err |=
                bpf_get_func_arg(ctx.cast(), 0, &raw mut value).cast_signed();
            let a = low8(value).cast_signed();
            err |=
                bpf_get_func_arg(ctx.cast(), 1, &raw mut value).cast_signed();
            let b = low32(value).cast_signed();
            err |=
                bpf_get_func_arg(ctx.cast(), 2, &raw mut value).cast_signed();
            let c = value;
            err |= if is_return { i64::from(ret != 15) } else { 0 };
            err |= if test_cookies {
                i64::from(cookie != 7)
            } else {
                0
            };
            *test_result = test_result.wrapping_add(u64::from(
                err == 0 && a == 4 && b == 5 && c == 6,
            ));
        } else if ip == ksyms.bpf_fentry_test4 {
            err |=
                bpf_get_func_arg(ctx.cast(), 0, &raw mut value).cast_signed();
            let a = value;
            err |=
                bpf_get_func_arg(ctx.cast(), 1, &raw mut value).cast_signed();
            let b = low8(value).cast_signed();
            err |=
                bpf_get_func_arg(ctx.cast(), 2, &raw mut value).cast_signed();
            let c = low32(value).cast_signed();
            err |=
                bpf_get_func_arg(ctx.cast(), 3, &raw mut value).cast_signed();
            let d = value;
            err |= if is_return { i64::from(ret != 34) } else { 0 };
            err |= if test_cookies {
                i64::from(cookie != 5)
            } else {
                0
            };
            *test_result = test_result.wrapping_add(u64::from(
                err == 0 && a == 7 && b == 8 && c == 9 && d == 10,
            ));
        } else if ip == ksyms.bpf_fentry_test5 {
            err |=
                bpf_get_func_arg(ctx.cast(), 0, &raw mut value).cast_signed();
            let a = value;
            err |=
                bpf_get_func_arg(ctx.cast(), 1, &raw mut value).cast_signed();
            let b = value;
            err |=
                bpf_get_func_arg(ctx.cast(), 2, &raw mut value).cast_signed();
            let c = low16(value).cast_signed();
            err |=
                bpf_get_func_arg(ctx.cast(), 3, &raw mut value).cast_signed();
            let d = low32(value).cast_signed();
            err |=
                bpf_get_func_arg(ctx.cast(), 4, &raw mut value).cast_signed();
            let e = value;
            err |= if is_return { i64::from(ret != 65) } else { 0 };
            err |= if test_cookies {
                i64::from(cookie != 4)
            } else {
                0
            };
            *test_result = test_result.wrapping_add(u64::from(
                err == 0 && a == 11 && b == 12 && c == 13 && d == 14 && e == 15,
            ));
        } else if ip == ksyms.bpf_fentry_test6 {
            err |=
                bpf_get_func_arg(ctx.cast(), 0, &raw mut value).cast_signed();
            let a = value;
            err |=
                bpf_get_func_arg(ctx.cast(), 1, &raw mut value).cast_signed();
            let b = value;
            err |=
                bpf_get_func_arg(ctx.cast(), 2, &raw mut value).cast_signed();
            let c = low16(value).cast_signed();
            err |=
                bpf_get_func_arg(ctx.cast(), 3, &raw mut value).cast_signed();
            let d = low32(value).cast_signed();
            err |=
                bpf_get_func_arg(ctx.cast(), 4, &raw mut value).cast_signed();
            let e = value;
            err |=
                bpf_get_func_arg(ctx.cast(), 5, &raw mut value).cast_signed();
            let f = value;
            err |= if is_return { i64::from(ret != 111) } else { 0 };
            err |= if test_cookies {
                i64::from(cookie != 2)
            } else {
                0
            };
            *test_result = test_result.wrapping_add(u64::from(
                err == 0
                    && a == 16
                    && b == 17
                    && c == 18
                    && d == 19
                    && e == 20
                    && f == 21,
            ));
        } else if ip == ksyms.bpf_fentry_test7 {
            err |= if is_return { i64::from(ret != 0) } else { 0 };
            err |= if test_cookies {
                i64::from(cookie != 3)
            } else {
                0
            };
            *test_result = test_result.wrapping_add(u64::from(err == 0));
        } else if ip == ksyms.bpf_fentry_test8 {
            err |= if is_return { i64::from(ret != 0) } else { 0 };
            err |= if test_cookies {
                i64::from(cookie != 1)
            } else {
                0
            };
            *test_result = test_result.wrapping_add(u64::from(err == 0));
        } else if ip == ksyms.bpf_fentry_test9 {
            err |= if is_return { i64::from(ret != 0) } else { 0 };
            err |= if test_cookies {
                i64::from(cookie != 10)
            } else {
                0
            };
            *test_result = test_result.wrapping_add(u64::from(err == 0));
        } else if ip == ksyms.bpf_fentry_test10 {
            err |= if is_return { i64::from(ret != 0) } else { 0 };
            err |= if test_cookies {
                i64::from(cookie != 6)
            } else {
                0
            };
            *test_result = test_result.wrapping_add(u64::from(err == 0));
        } else if ip == ksyms.bpf_testmod_fentry_test1 {
            err |=
                bpf_get_func_arg(ctx.cast(), 0, &raw mut value).cast_signed();
            let a = low32(value).cast_signed();
            err |= if is_return { i64::from(ret != 2) } else { 0 };
            *test_result =
                test_result.wrapping_add(u64::from(err == 0 && a == 1));
        } else if ip == ksyms.bpf_testmod_fentry_test2 {
            err |=
                bpf_get_func_arg(ctx.cast(), 0, &raw mut value).cast_signed();
            let a = low32(value).cast_signed();
            err |=
                bpf_get_func_arg(ctx.cast(), 1, &raw mut value).cast_signed();
            let b = value;
            err |= if is_return { i64::from(ret != 5) } else { 0 };
            *test_result = test_result
                .wrapping_add(u64::from(err == 0 && a == 2 && b == 3));
        } else if ip == ksyms.bpf_testmod_fentry_test3 {
            err |=
                bpf_get_func_arg(ctx.cast(), 0, &raw mut value).cast_signed();
            let a = low8(value).cast_signed();
            err |=
                bpf_get_func_arg(ctx.cast(), 1, &raw mut value).cast_signed();
            let b = low32(value).cast_signed();
            err |=
                bpf_get_func_arg(ctx.cast(), 2, &raw mut value).cast_signed();
            let c = value;
            err |= if is_return { i64::from(ret != 15) } else { 0 };
            *test_result = test_result.wrapping_add(u64::from(
                err == 0 && a == 4 && b == 5 && c == 6,
            ));
        } else if ip == ksyms.bpf_testmod_fentry_test7 {
            err |= if is_return { i64::from(ret != 133) } else { 0 };
            *test_result = test_result.wrapping_add(u64::from(err == 0));
        } else if ip == ksyms.bpf_testmod_fentry_test11 {
            err |= if is_return { i64::from(ret != 231) } else { 0 };
            *test_result = test_result.wrapping_add(u64::from(err == 0));
        }
        0
    }

    /// `progs/tracing_multi_attach.c:13` to `:39`: `test_fentry` and
    /// `test_fexit` (`fentry.multi/bpf_fentry_test*`,
    /// `fexit.multi/bpf_fentry_test*`) and `test_fentry_s` and `test_fexit_s`
    /// (`fentry.multi.s/bpf_fentry_test1`, `fexit.multi.s/...`) hand their
    /// context to `tracing_multi_arg_check` with the globals
    /// `test_result_fentry` or `test_result_fexit` and return 0.
    /// `prog_tests/tracing_multi.c` states `ASSERT_OK_PTR(skel,
    /// "tracing_multi__open_and_load")`: the kernel loads the four programs.
    const _: () = {
        #[inline(never)]
        fn test_fentry(
            ctx: &BpfRawTracepointArgs<
                0,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY_MULTI,
            >,
            test_result_fentry: &mut u64,
            pid_tgid: u64,
            pid: i32,
            test_cookies: bool,
            ksyms: &Ksyms,
        ) -> u64 {
            tracing_multi_arg_check(
                core::ptr::from_ref(ctx),
                test_result_fentry,
                false,
                pid_tgid,
                pid,
                test_cookies,
                ksyms,
            );
            0
        }

        #[inline(never)]
        fn test_fexit(
            ctx: &BpfRawTracepointArgs<
                1,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FEXIT_MULTI,
            >,
            test_result_fexit: &mut u64,
            pid_tgid: u64,
            pid: i32,
            test_cookies: bool,
            ksyms: &Ksyms,
        ) -> u64 {
            tracing_multi_arg_check(
                core::ptr::from_ref(ctx),
                test_result_fexit,
                true,
                pid_tgid,
                pid,
                test_cookies,
                ksyms,
            );
            0
        }

        #[inline(never)]
        fn test_fentry_s(
            ctx: &BpfRawTracepointArgs<
                0,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY_MULTI,
            >,
            test_result_fentry: &mut u64,
            pid_tgid: u64,
            pid: i32,
            test_cookies: bool,
            ksyms: &Ksyms,
        ) -> u64 {
            sleepable();
            tracing_multi_arg_check(
                core::ptr::from_ref(ctx),
                test_result_fentry,
                false,
                pid_tgid,
                pid,
                test_cookies,
                ksyms,
            );
            0
        }

        #[inline(never)]
        fn test_fexit_s(
            ctx: &BpfRawTracepointArgs<
                1,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FEXIT_MULTI,
            >,
            test_result_fexit: &mut u64,
            pid_tgid: u64,
            pid: i32,
            test_cookies: bool,
            ksyms: &Ksyms,
        ) -> u64 {
            sleepable();
            tracing_multi_arg_check(
                core::ptr::from_ref(ctx),
                test_result_fexit,
                true,
                pid_tgid,
                pid,
                test_cookies,
                ksyms,
            );
            0
        }

        holds!(test_fentry, test_fexit, test_fentry_s => [LinuxSafe, XDP]);
        pending!(test_fexit_s => [LinuxSafe, XDP]);
    };

    /// `progs/tracing_multi_attach_module.c:13` to `:25`: `test_fentry` and
    /// `test_fexit` on `bpf_testmod:bpf_testmod_fentry_test*`, the same
    /// calls. `prog_tests/tracing_multi.c` states `ASSERT_OK_PTR(skel,
    /// "tracing_multi__open_and_load")` on `tracing_multi_module`: the kernel
    /// loads both programs.
    const _: () = {
        #[inline(never)]
        fn test_fentry(
            ctx: &BpfRawTracepointArgs<
                0,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY_MULTI,
            >,
            test_result_fentry: &mut u64,
            pid_tgid: u64,
            pid: i32,
            test_cookies: bool,
            ksyms: &Ksyms,
        ) -> u64 {
            tracing_multi_arg_check(
                core::ptr::from_ref(ctx),
                test_result_fentry,
                false,
                pid_tgid,
                pid,
                test_cookies,
                ksyms,
            );
            0
        }

        #[inline(never)]
        fn test_fexit(
            ctx: &BpfRawTracepointArgs<
                1,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FEXIT_MULTI,
            >,
            test_result_fexit: &mut u64,
            pid_tgid: u64,
            pid: i32,
            test_cookies: bool,
            ksyms: &Ksyms,
        ) -> u64 {
            tracing_multi_arg_check(
                core::ptr::from_ref(ctx),
                test_result_fexit,
                true,
                pid_tgid,
                pid,
                test_cookies,
                ksyms,
            );
            0
        }

        holds!(test_fentry, test_fexit => [LinuxSafe, XDP]);
    };

    /// `progs/tracing_multi_intersect_attach.c:17` to `:49`: `fentry`
    /// (`fentry/bpf_fentry_test1`) with `test_result_fentry`, `fentry_1` and
    /// `fentry_2` (`fentry.multi`) with `test_result_fentry_1` and `_2`, and
    /// `fexit_1` and `fexit_2` (`fexit.multi`) with `test_result_fexit_1` and
    /// `_2`, each handing its context to `tracing_multi_arg_check` and
    /// returning 0. `prog_tests/tracing_multi.c` states `ASSERT_OK_PTR(skel,
    /// "tracing_multi_intersect__open_and_load")`: the kernel loads the five
    /// programs.
    const _: () = {
        #[rustc_macro_transparency = "semiopaque"]
        macro checked($(
            $require:ident $name:ident: $is_return:literal, $context:ty;
        )+) {
            $(
                #[inline(never)]
                fn $name(
                    ctx: &$context,
                    test_result: &mut u64,
                    pid_tgid: u64,
                    pid: i32,
                    test_cookies: bool,
                    ksyms: &Ksyms,
                ) -> u64 {
                    tracing_multi_arg_check(
                        core::ptr::from_ref(ctx),
                        test_result,
                        $is_return,
                        pid_tgid,
                        pid,
                        test_cookies,
                        ksyms,
                    );
                    0
                }

                $require!($name => [LinuxSafe, XDP]);
            )+
        }

        checked! {
            holds fentry: false,
                BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>;
            pending fentry_1: false,
                BpfRawTracepointArgs<0, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY_MULTI>;
            pending fentry_2: false,
                BpfRawTracepointArgs<0, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY_MULTI>;
            pending fexit_1: true,
                BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT_MULTI>;
            pending fexit_2: true,
                BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT_MULTI>;
        }
    };

    /// `progs/tracing_multi_session_attach.c:12` to `:65`: `test_session_1`
    /// (`fsession.multi/bpf_fentry_test*`), `test_fsession_s`
    /// (`fsession.multi.s/bpf_fentry_test1`) and `test_session_2`
    /// (`fsession.multi/bpf_testmod:bpf_testmod_fentry_test*`) each take the
    /// `volatile` cookie `bpf_session_cookie(ctx)` answers; at the return
    /// (`bpf_session_is_return`) they return 0 where `tracing_multi_arg_check`
    /// answers nonzero for `test_result_fexit` and add `*cookie ==
    /// 0xbeafbeafbeafbeaf` to it otherwise, and at the entry they return 0
    /// where the check answers nonzero for `test_result_fentry` and store
    /// `0xbeafbeafbeafbeaf` into the cookie otherwise; each returns 0.
    /// `prog_tests/tracing_multi.c` states `ASSERT_OK_PTR(skel,
    /// "tracing_multi_session__open_and_load")`: the kernel loads the three
    /// programs.
    const _: () = {
        #[rustc_macro_transparency = "semiopaque"]
        macro session($($name:ident $([$loader:ident])?),+) {
            $(
                #[inline(never)]
                fn $name(
                    ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FSESSION_MULTI>,
                    test_result_fentry: &mut u64,
                    test_result_fexit: &mut u64,
                    pid_tgid: u64,
                    pid: i32,
                    test_cookies: bool,
                    ksyms: &Ksyms,
                ) -> u64 {
                    $($loader();)?
                    let ctx = core::ptr::from_ref(ctx);
                    let cookie = bpf_session_cookie(ctx.cast()).cast::<u8>();
                    if (bpf_session_is_return(ctx.cast()) != 0) {
                        if tracing_multi_arg_check(
                            ctx,
                            test_result_fexit,
                            true,
                            pid_tgid,
                            pid,
                            test_cookies,
                            ksyms,
                        ) != 0
                        {
                            return 0;
                        }
                        *test_result_fexit = test_result_fexit
                            .wrapping_add(u64::from(load64(cookie, 0) == 0xbeafbeafbeafbeaf));
                    } else {
                        if tracing_multi_arg_check(
                            ctx,
                            test_result_fentry,
                            false,
                            pid_tgid,
                            pid,
                            test_cookies,
                            ksyms,
                        ) != 0
                        {
                            return 0;
                        }
                        store64(cookie, 0, 0xbeafbeafbeafbeaf);
                    }
                    0
                }
            )+

            pending!($($name),+ => [LinuxSafe, XDP]);
        }

        session!(test_session_1, test_fsession_s[sleepable], test_session_2);
    };
};

/// `progs/tracing_multi_bench.c:9`, `progs/tracing_multi_fail.c:9` to `:18`
/// and `progs/tracing_multi_rollback.c:11` to `:43`: `bench`
/// (`fentry.multi`), `test_fentry` (`fentry.multi`) and `test_fentry_s`
/// (`fentry.multi.s`), and `extra` and `filler` (`fentry/bpf_fentry_test1`,
/// `fentry/bpf_fentry_test10`) return 0; `test_fentry` and `test_fexit` of
/// the rollback object (`fentry.multi`, `fexit.multi`) return 0 for a
/// process other than the global `pid` and add 1 to `test_result_fentry` or
/// `test_result_fexit` otherwise. `prog_tests/tracing_multi.c` states
/// `ASSERT_OK_PTR(skel, "tracing_multi_bench__open_and_load")` and
/// `ASSERT_OK_PTR(skel, "tracing_multi_fail__open_and_load")`, whose attach
/// paths it ends past the load, and `ASSERT_OK(err,
/// "tracing_multi_rollback__load")` for each program it turns on through
/// `bpf_program__set_autoload` (`test_fentry` with `test_fexit`, `extra`,
/// `filler`): the kernel loads the seven programs.
const _: () = {
    #[inline(never)]
    fn bench(
        _ctx: &BpfRawTracepointArgs<
            0,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY_MULTI,
        >,
    ) -> u64 {
        0
    }

    holds!(bench => [LinuxSafe, XDP]);

    const _: () = {
        #[inline(never)]
        fn test_fentry(
            _ctx: &BpfRawTracepointArgs<
                0,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY_MULTI,
            >,
        ) -> u64 {
            0
        }

        #[inline(never)]
        fn test_fentry_s(
            _ctx: &BpfRawTracepointArgs<
                0,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY_MULTI,
            >,
        ) -> u64 {
            sleepable();
            0
        }

        holds!(test_fentry, test_fentry_s => [LinuxSafe, XDP]);
    };

    const _: () = {
        #[inline(never)]
        fn test_fentry(
            _ctx: &BpfRawTracepointArgs<
                0,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY_MULTI,
            >,
            pid_tgid: u64,
            pid: &i32,
            test_result_fentry: &mut u64,
        ) -> u64 {
            if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
                return 0;
            }
            *test_result_fentry = test_result_fentry.wrapping_add(1);
            0
        }

        #[inline(never)]
        fn test_fexit(
            _ctx: &BpfRawTracepointArgs<
                0,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FEXIT_MULTI,
            >,
            pid_tgid: u64,
            pid: &i32,
            test_result_fexit: &mut u64,
        ) -> u64 {
            if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
                return 0;
            }
            *test_result_fexit = test_result_fexit.wrapping_add(1);
            0
        }

        #[inline(never)]
        fn extra(
            _ctx: &BpfRawTracepointArgs<
                1,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY,
            >,
        ) -> u64 {
            0
        }

        #[inline(never)]
        fn filler(
            _ctx: &BpfRawTracepointArgs<
                1,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY,
            >,
        ) -> u64 {
            0
        }

        holds!(test_fentry, test_fexit, extra, filler => [LinuxSafe, XDP]);
    };
};

/// `progs/uprobe_multi.c:39` to `:139`: `uprobe_multi_check(ctx, is_return,
/// is_sleep)` returns for a process other than the global `pid` (where it
/// stands nonzero), sets `bad_pid_seen` for a process other than
/// `expect_pid` (where it stands nonzero), stores the pid and the tid into
/// `child_pid` and `child_tid`, takes the cookie (`bpf_get_attach_cookie`,
/// where `test_cookie` holds) and the address `bpf_get_func_ip(ctx)`
/// answers, adds 1 to `uretprobe_multi_func_N_result` or
/// `uprobe_multi_func_N_result` where the address equals
/// `uprobe_multi_func_N_addr` and the cookie matches (`SET`), and where
/// `is_sleep` holds adds 1 to `uprobe_multi_sleep_result` where the 9 bytes
/// `bpf_copy_from_user` reads at `user_ptr` compare equal to "test_data"
/// (`bpf_strncmp`). `uprobe`, `uretprobe`, `uprobe_sleep` and
/// `uretprobe_sleep` (`uprobe.multi`, `uretprobe.multi` and their `.s`
/// forms) run it and return 0; `uprobe_extra` returns 0; `usdt_pid`
/// (`usdt`) runs the pid checks of `uprobe_multi_check` into
/// `bad_pid_seen_usdt`, `child_pid_usdt` and `child_tid_usdt` and returns
/// 0; `usdt_extra` returns 0. The `.bss` globals read as the fields of one
/// `#[repr(C)]` struct. `prog_tests/uprobe_multi_test.c` states
/// `ASSERT_OK_PTR(skel, "uprobe_multi__open_and_load")`: the kernel loads the
/// seven programs.
const _: () = {
    #[repr(C)]
    struct Bss {
        uprobe_multi_func_1_addr: u64,
        uprobe_multi_func_2_addr: u64,
        uprobe_multi_func_3_addr: u64,
        uprobe_multi_func_1_result: u64,
        uprobe_multi_func_2_result: u64,
        uprobe_multi_func_3_result: u64,
        uretprobe_multi_func_1_result: u64,
        uretprobe_multi_func_2_result: u64,
        uretprobe_multi_func_3_result: u64,
        uprobe_multi_sleep_result: u64,
        pid: i32,
        child_pid: i32,
        child_tid: i32,
        child_pid_usdt: i32,
        child_tid_usdt: i32,
        expect_pid: i32,
        bad_pid_seen: bool,
        bad_pid_seen_usdt: bool,
        test_cookie: bool,
        user_ptr: *const u8,
    }

    #[inline(always)]
    fn verify_sleepable_user_copy(bss: &Bss) -> bool {
        let mut data = [0_u8; 9];
        bpf_copy_from_user(data.as_mut_ptr(), 9, bss.user_ptr);
        bpf_strncmp(data.as_ptr(), 9, b"test_data\0".as_ptr()).cast_signed()
            == 0
    }

    #[inline(always)]
    fn uprobe_multi_check(
        ctx: *const PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        is_return: bool,
        is_sleep: bool,
        bss: &mut Bss,
        cur_pid_tgid: u64,
    ) {
        let ctx = ctx.cast::<u8>();
        let cur_pid = low32(cur_pid_tgid >> 32);
        if bss.pid != 0 && cur_pid != bss.pid.cast_unsigned() {
            return;
        }
        if bss.expect_pid != 0 && cur_pid != bss.expect_pid.cast_unsigned() {
            bss.bad_pid_seen = true;
        }
        bss.child_pid = low32(cur_pid_tgid >> 32).cast_signed();
        bss.child_tid = low32(cur_pid_tgid).cast_signed();
        let cookie = if bss.test_cookie {
            bpf_get_attach_cookie(ctx)
        } else {
            0
        };
        let addr = bpf_get_func_ip(ctx);
        if is_return {
            if addr == bss.uprobe_multi_func_1_addr
                && (!bss.test_cookie || cookie == 2)
            {
                bss.uretprobe_multi_func_1_result =
                    bss.uretprobe_multi_func_1_result.wrapping_add(1);
            }
            if addr == bss.uprobe_multi_func_2_addr
                && (!bss.test_cookie || cookie == 3)
            {
                bss.uretprobe_multi_func_2_result =
                    bss.uretprobe_multi_func_2_result.wrapping_add(1);
            }
            if addr == bss.uprobe_multi_func_3_addr
                && (!bss.test_cookie || cookie == 1)
            {
                bss.uretprobe_multi_func_3_result =
                    bss.uretprobe_multi_func_3_result.wrapping_add(1);
            }
        } else {
            if addr == bss.uprobe_multi_func_1_addr
                && (!bss.test_cookie || cookie == 3)
            {
                bss.uprobe_multi_func_1_result =
                    bss.uprobe_multi_func_1_result.wrapping_add(1);
            }
            if addr == bss.uprobe_multi_func_2_addr
                && (!bss.test_cookie || cookie == 1)
            {
                bss.uprobe_multi_func_2_result =
                    bss.uprobe_multi_func_2_result.wrapping_add(1);
            }
            if addr == bss.uprobe_multi_func_3_addr
                && (!bss.test_cookie || cookie == 2)
            {
                bss.uprobe_multi_func_3_result =
                    bss.uprobe_multi_func_3_result.wrapping_add(1);
            }
        }
        if is_sleep && verify_sleepable_user_copy(bss) {
            bss.uprobe_multi_sleep_result =
                bss.uprobe_multi_sleep_result.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn uprobe(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        bss: &mut Bss,
        cur_pid_tgid: u64,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        uprobe_multi_check(ctx.cast(), false, false, bss, cur_pid_tgid);
        0
    }

    #[inline(never)]
    fn uretprobe(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        bss: &mut Bss,
        cur_pid_tgid: u64,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        uprobe_multi_check(ctx.cast(), true, false, bss, cur_pid_tgid);
        0
    }

    #[inline(never)]
    fn uprobe_sleep(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        bss: &mut Bss,
        cur_pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        uprobe_multi_check(ctx.cast(), false, true, bss, cur_pid_tgid);
        0
    }

    #[inline(never)]
    fn uretprobe_sleep(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        bss: &mut Bss,
        cur_pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        uprobe_multi_check(ctx.cast(), true, true, bss, cur_pid_tgid);
        0
    }

    #[inline(never)]
    fn uprobe_extra(
        _ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn usdt_pid(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
        cur_pid_tgid: u64,
    ) -> u64 {
        let cur_pid = low32(cur_pid_tgid >> 32);
        if bss.pid != 0 && cur_pid != bss.pid.cast_unsigned() {
            return 0;
        }
        if bss.expect_pid != 0 && cur_pid != bss.expect_pid.cast_unsigned() {
            bss.bad_pid_seen_usdt = true;
        }
        bss.child_pid_usdt = low32(cur_pid_tgid >> 32).cast_signed();
        bss.child_tid_usdt = low32(cur_pid_tgid).cast_signed();
        0
    }

    #[inline(never)]
    fn usdt_extra(_ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        0
    }

    holds!(
        uprobe,
        uretprobe,
        uprobe_extra,
        usdt_pid,
        usdt_extra,
        => [LinuxSafe, XDP]
    );
    holds!(uprobe_sleep, uretprobe_sleep => [LinuxSafe, XDP]);
};

/// `progs/uprobe_multi_bench.c:10`, `progs/uprobe_multi_usdt.c:10` and
/// `progs/uprobe_multi_consumers.c:10` to `:39`: `uprobe_bench`
/// (`uprobe.multi`) and `usdt0` (`usdt`) add 1 to the global `count` and
/// return 0; `uprobe_0` and `uprobe_1` (`uprobe.multi`) and `uprobe_2` and
/// `uprobe_3` (`uprobe.session`) add 1 to `uprobe_result[0]` to `[3]` and
/// return 0, 0, 0 and 1, the session programs inside the `[0, 1]` the
/// kernel bounds them to ([`bounded`]). `prog_tests/uprobe_multi_test.c`
/// states `ASSERT_OK_PTR(skel, "uprobe_multi_bench__open_and_load")`,
/// `ASSERT_OK_PTR(skel, "uprobe_multi_usdt__open_and_load")` and
/// `ASSERT_OK_PTR(skel, "uprobe_multi_consumers__open_and_load")`: the
/// kernel loads the six programs.
const _: () = {
    #[inline(never)]
    fn uprobe_bench(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        count: &mut i32,
    ) -> u64 {
        *count = count.wrapping_add(1);
        0
    }

    #[inline(never)]
    fn usdt0(_context: &PtRegs<BPF_PROG_TYPE_KPROBE>, count: &mut i32) -> u64 {
        *count = count.wrapping_add(1);
        0
    }

    #[inline(never)]
    fn uprobe_0(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        uprobe_result: &mut [u64; 4],
    ) -> u64 {
        uprobe_result[0] = uprobe_result[0].wrapping_add(1);
        0
    }

    #[inline(never)]
    fn uprobe_1(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        uprobe_result: &mut [u64; 4],
    ) -> u64 {
        uprobe_result[1] = uprobe_result[1].wrapping_add(1);
        0
    }

    #[inline(never)]
    fn uprobe_2(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        uprobe_result: &mut [u64; 4],
    ) -> u64 {
        uprobe_result[2] = uprobe_result[2].wrapping_add(1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn uprobe_3(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        uprobe_result: &mut [u64; 4],
    ) -> u64 {
        uprobe_result[3] = uprobe_result[3].wrapping_add(1);
        bounded(1, 0, 1)
    }

    holds!(uprobe_bench, usdt0, uprobe_0, uprobe_1, uprobe_2, uprobe_3 => [LinuxSafe, XDP]);
};

/// `progs/uprobe_multi_pid_filter.c:12` to `:40`: `update_pid(idx)` adds 1 to
/// `test[idx][0]` where the pid `bpf_get_current_pid_tgid() >> 32` equals
/// `pids[idx]` and to `test[idx][1]` otherwise; `uprobe_multi_0` to
/// `uprobe_multi_2` (`uprobe.multi`) run it for 0, 1 and 2 and return 0.
/// `prog_tests/uprobe_multi_test.c` states `ASSERT_OK_PTR(skel,
/// "uprobe_multi_pid_filter__open_and_load")`: the kernel loads the three
/// programs.
const _: () = {
    #[inline(always)]
    fn update_pid(
        idx: usize,
        pids: &[u32; 3],
        test: &mut [[u32; 2]; 3],
        pid_tgid: u64,
    ) {
        let pid = low32(pid_tgid >> 32);
        if pid == pids[idx] {
            test[idx][0] = test[idx][0].wrapping_add(1);
        } else {
            test[idx][1] = test[idx][1].wrapping_add(1);
        }
    }

    #[inline(never)]
    fn uprobe_multi_0(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        pids: &[u32; 3],
        test: &mut [[u32; 2]; 3],
        pid_tgid: u64,
    ) -> u64 {
        update_pid(0, pids, test, pid_tgid);
        0
    }

    #[inline(never)]
    fn uprobe_multi_1(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        pids: &[u32; 3],
        test: &mut [[u32; 2]; 3],
        pid_tgid: u64,
    ) -> u64 {
        update_pid(1, pids, test, pid_tgid);
        0
    }

    #[inline(never)]
    fn uprobe_multi_2(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        pids: &[u32; 3],
        test: &mut [[u32; 2]; 3],
        pid_tgid: u64,
    ) -> u64 {
        update_pid(2, pids, test, pid_tgid);
        0
    }

    holds!(uprobe_multi_0, uprobe_multi_1, uprobe_multi_2 => [LinuxSafe, XDP]);
};

/// `progs/uprobe_multi_session.c:20` to `:70`: `uprobe_multi_check(ctx,
/// is_return)` returns 1 for a process other than the global `pid`, adds 1
/// to `uprobe_session_result[i]` for the first `i` below 3 whose entry of
/// the frame array `funcs` (the three `uprobe_multi_func_N_addr`) equals
/// the address `bpf_get_func_ip(ctx)` answers, and returns 1 for the
/// addresses of the first and third function and 0 otherwise; `uprobe`
/// (`uprobe.session`) returns its answer for `bpf_session_is_return(ctx)`,
/// and `uprobe_sleepable` (`uprobe.session.s`) adds 1 to
/// `uprobe_multi_sleep_result` first where the 9 bytes at `user_ptr` compare
/// equal to "test_data". The session programs return inside the `[0, 1]`
/// the kernel bounds them to ([`bounded`]). `prog_tests/uprobe_multi_test.c`
/// states `ASSERT_OK_PTR(skel, "uprobe_multi_session__open_and_load")`: the
/// kernel loads both programs.
const _: () = {
    #[repr(C)]
    struct Bss {
        uprobe_multi_func_1_addr: u64,
        uprobe_multi_func_2_addr: u64,
        uprobe_multi_func_3_addr: u64,
        uprobe_session_result: [u64; 3],
        uprobe_multi_sleep_result: u64,
        user_ptr: *const u8,
        pid: i32,
    }

    #[inline(always)]
    fn uprobe_multi_check(
        ctx: *const PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        _is_return: bool,
        bss: &mut Bss,
        pid_tgid: u64,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let funcs = [
            bss.uprobe_multi_func_1_addr,
            bss.uprobe_multi_func_2_addr,
            bss.uprobe_multi_func_3_addr,
        ];
        if pid_tgid >> 32 != i64::from(bss.pid).cast_unsigned() {
            return 1;
        }
        let addr = bpf_get_func_ip(ctx);
        let mut i: u32 = 0;
        while i < 3 {
            let index = offset(u64::from(i));
            if funcs[index] == addr {
                bss.uprobe_session_result[index] =
                    bss.uprobe_session_result[index].wrapping_add(1);
                break;
            }
            i += 1;
        }
        if addr == bss.uprobe_multi_func_1_addr
            || addr == bss.uprobe_multi_func_3_addr
        {
            return 1;
        }
        0
    }

    #[inline(always)]
    fn verify_sleepable_user_copy(bss: &Bss) -> bool {
        let mut data = [0_u8; 9];
        bpf_copy_from_user(data.as_mut_ptr(), 9, bss.user_ptr);
        bpf_strncmp(data.as_ptr(), 9, b"test_data\0".as_ptr()).cast_signed()
            == 0
    }

    #[inline(never)]
    fn uprobe(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        bss: &mut Bss,
        pid_tgid: u64,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let ret = uprobe_multi_check(
            ctx.cast(),
            bpf_session_is_return(ctx) != 0,
            bss,
            pid_tgid,
        );
        bounded(i64::from(ret).cast_unsigned(), 0, 1)
    }

    #[inline(never)]
    fn uprobe_sleepable(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        bss: &mut Bss,
        pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        if verify_sleepable_user_copy(bss) {
            bss.uprobe_multi_sleep_result =
                bss.uprobe_multi_sleep_result.wrapping_add(1);
        }
        let ret = uprobe_multi_check(
            ctx.cast(),
            bpf_session_is_return(ctx) != 0,
            bss,
            pid_tgid,
        );
        bounded(i64::from(ret).cast_unsigned(), 0, 1)
    }

    holds!(uprobe => [LinuxSafe, XDP]);
    holds!(uprobe_sleepable => [LinuxSafe, XDP]);
};

/// `progs/uprobe_multi_session_cookie.c:14` to `:47`: `check_cookie(ctx, val,
/// result)` returns 1 for a process other than the global `pid`, takes the
/// cookie `bpf_session_cookie(ctx)` answers, stores `*cookie == val ? val :
/// 0` into `*result` at the return (`bpf_session_is_return`) and `val` into
/// the cookie at the entry, and returns 0; `uprobe_1` to `uprobe_3`
/// (`uprobe.session`) return its answer for 1, 2 and 3 with
/// `test_uprobe_1_result` to `test_uprobe_3_result`, inside the `[0, 1]` of
/// a session program. `prog_tests/uprobe_multi_test.c` states
/// `ASSERT_OK_PTR(skel, "uprobe_multi_session_cookie__open_and_load")`: the
/// kernel loads the three programs.
const _: () = {
    #[inline(always)]
    fn check_cookie(
        ctx: *const PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        val: u64,
        result: &mut u64,
        pid: i32,
        pid_tgid: u64,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        if pid_tgid >> 32 != i64::from(pid).cast_unsigned() {
            return 1;
        }
        let cookie = bpf_session_cookie(ctx).cast::<u8>();
        if bpf_session_is_return(ctx) != 0 {
            *result = if load64(cookie, 0) == val { val } else { 0 };
        } else {
            store64(cookie, 0, val);
        }
        0
    }

    #[inline(never)]
    fn uprobe_1(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        test_uprobe_1_result: &mut u64,
        pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let ret =
            check_cookie(ctx.cast(), 1, test_uprobe_1_result, *pid, pid_tgid);
        bounded(i64::from(ret).cast_unsigned(), 0, 1)
    }

    #[inline(never)]
    fn uprobe_2(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        test_uprobe_2_result: &mut u64,
        pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let ret =
            check_cookie(ctx.cast(), 2, test_uprobe_2_result, *pid, pid_tgid);
        bounded(i64::from(ret).cast_unsigned(), 0, 1)
    }

    #[inline(never)]
    fn uprobe_3(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        test_uprobe_3_result: &mut u64,
        pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let ret =
            check_cookie(ctx.cast(), 3, test_uprobe_3_result, *pid, pid_tgid);
        bounded(i64::from(ret).cast_unsigned(), 0, 1)
    }

    holds!(uprobe_1, uprobe_2, uprobe_3 => [LinuxSafe, XDP]);
};

/// `progs/uprobe_multi_session_recursive.c:19` to `:43`: `check_cookie(ctx)`
/// takes the cookie `bpf_session_cookie(ctx)` answers; at the return
/// (`bpf_session_is_return`) it returns 1 where `idx_return` reaches the 3
/// entries of `test_uprobe_cookie_return` as an unsigned number
/// (`ARRAY_SIZE` answers `size_t`) and otherwise stores the cookie into
/// `test_uprobe_cookie_return[idx_return++]` and returns 0; at the entry it
/// returns 1 where `idx_entry` reaches the 6 entries of
/// `test_uprobe_cookie_entry` the same way, and otherwise stores
/// `test_uprobe_cookie_entry[idx_entry]` into the cookie and returns
/// `idx_entry++ % 2`. `uprobe_recursive` (`uprobe.session`) returns 1 for a
/// process other than the global `pid` and the answer of `check_cookie`
/// otherwise, inside the `[0, 1]` of a session program.
/// `prog_tests/uprobe_multi_test.c` states `ASSERT_OK_PTR(skel,
/// "uprobe_multi_session_recursive__open_and_load")`: the kernel loads the
/// program.
const _: () = {
    #[repr(C)]
    struct Bss {
        pid: i32,
        idx_entry: i32,
        idx_return: i32,
        test_uprobe_cookie_entry: [u64; 6],
        test_uprobe_cookie_return: [u64; 3],
    }

    #[inline(always)]
    fn check_cookie(
        ctx: *const PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        bss: &mut Bss,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let cookie = bpf_session_cookie(ctx).cast::<u8>();
        if bpf_session_is_return(ctx) != 0 {
            let idx_return = i64::from(bss.idx_return).cast_unsigned();
            if idx_return >= 3 {
                return 1;
            }
            bss.idx_return = bss.idx_return.wrapping_add(1);
            bss.test_uprobe_cookie_return[offset(idx_return)] =
                load64(cookie, 0);
            return 0;
        }
        let idx_entry = i64::from(bss.idx_entry).cast_unsigned();
        if idx_entry >= 6 {
            return 1;
        }
        store64(cookie, 0, bss.test_uprobe_cookie_entry[offset(idx_entry)]);
        let ret = bss.idx_entry % 2;
        bss.idx_entry = bss.idx_entry.wrapping_add(1);
        ret
    }

    #[inline(never)]
    fn uprobe_recursive(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        bss: &mut Bss,
        pid_tgid: u64,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        if pid_tgid >> 32 != i64::from(bss.pid).cast_unsigned() {
            return bounded(1, 0, 1);
        }
        let ret = check_cookie(ctx.cast(), bss);
        bounded(i64::from(ret).cast_unsigned(), 0, 1)
    }

    pending!(uprobe_recursive => [LinuxSafe, XDP]);
};

/// `progs/uprobe_multi_session_single.c:13` to `:44`: `uprobe_multi_check(ctx,
/// idx)` returns 1 for a process other than the global `pid`, adds 1 to
/// `uprobe_session_result[idx]`, and returns 1 for `idx` 0 and 2 and 0 for 1;
/// `uprobe_0` to `uprobe_2` (`uprobe.session`) return its answer for 0, 1
/// and 2, inside the `[0, 1]` of a session program.
/// `prog_tests/uprobe_multi_test.c` states `ASSERT_OK_PTR(skel,
/// "uprobe_multi_session_single__open_and_load")`: the kernel loads the
/// three programs.
const _: () = {
    #[inline(always)]
    fn uprobe_multi_check(
        idx: usize,
        uprobe_session_result: &mut [u64; 3],
        pid: i32,
        pid_tgid: u64,
    ) -> i32 {
        if pid_tgid >> 32 != i64::from(pid).cast_unsigned() {
            return 1;
        }
        uprobe_session_result[idx] = uprobe_session_result[idx].wrapping_add(1);
        if idx == 0 || idx == 2 {
            return 1;
        }
        0
    }

    #[inline(never)]
    fn uprobe_0(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        uprobe_session_result: &mut [u64; 3],
        pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let ret = uprobe_multi_check(0, uprobe_session_result, *pid, pid_tgid);
        bounded(i64::from(ret).cast_unsigned(), 0, 1)
    }

    #[inline(never)]
    fn uprobe_1(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        uprobe_session_result: &mut [u64; 3],
        pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let ret = uprobe_multi_check(1, uprobe_session_result, *pid, pid_tgid);
        bounded(i64::from(ret).cast_unsigned(), 0, 1)
    }

    #[inline(never)]
    fn uprobe_2(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        uprobe_session_result: &mut [u64; 3],
        pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let ret = uprobe_multi_check(2, uprobe_session_result, *pid, pid_tgid);
        bounded(i64::from(ret).cast_unsigned(), 0, 1)
    }

    holds!(uprobe_0, uprobe_1, uprobe_2 => [LinuxSafe, XDP]);
};

/// `progs/missed_kprobe.c:13` to `:30`, `progs/missed_kprobe_recursion.c:13`
/// to `:54` and `progs/missed_tp_recursion.c:13` to `:41`: `trigger`
/// (`fentry/bpf_modify_return_test`) returns 0 in each object; `test1`
/// (`kprobe/bpf_fentry_test1`, `kprobe.multi/bpf_fentry_test1`) calls the
/// kfunc `bpf_kfunc_common_test()` in the first two and `bpf_printk("test")`
/// in the third, and returns 0; `test2` to `test6` (`kprobe`, `kprobe.multi`
/// and `kprobe.session` on `bpf_kfunc_common_test`, `tp/bpf_trace/
/// bpf_trace_printk`) return 0, the session program inside its `[0, 1]`.
/// `prog_tests/missed.c` states `ASSERT_OK_PTR(skel,
/// "missed_kprobe__open_and_load")`, `ASSERT_OK_PTR(skel,
/// "missed_kprobe_recursion__open_and_load")` and `ASSERT_OK_PTR(skel,
/// "missed_tp_recursion__open_and_load")`: the kernel loads the fifteen
/// programs.
const _: () = {
    const _: () = {
        #[inline(never)]
        fn trigger(
            _ctx: &BpfRawTracepointArgs<
                2,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY,
            >,
        ) -> u64 {
            0
        }

        #[inline(never)]
        fn test1(_ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
            bpf_kfunc_common_test();
            0
        }

        #[inline(never)]
        fn test2(_ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
            0
        }

        holds!(trigger, test1, test2 => [LinuxSafe, XDP]);
    };

    const _: () = {
        #[inline(never)]
        fn trigger(
            _ctx: &BpfRawTracepointArgs<
                2,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY,
            >,
        ) -> u64 {
            0
        }

        #[inline(never)]
        fn test1(_ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
            bpf_kfunc_common_test();
            0
        }

        #[inline(never)]
        fn test2(_ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
            0
        }

        #[inline(never)]
        fn test3(_ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
            0
        }

        #[inline(never)]
        fn test4(_ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
            0
        }

        #[inline(never)]
        fn test5(
            _ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>,
        ) -> u64 {
            0
        }

        #[inline(never)]
        fn test6(
            _ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_SESSION>,
        ) -> u64 {
            bounded(0, 0, 1)
        }

        holds!(trigger, test1, test2, test3, test4, test5, test6 => [LinuxSafe, XDP]);
    };

    const _: () = {
        #[inline(never)]
        fn trigger(
            _ctx: &BpfRawTracepointArgs<
                2,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY,
            >,
        ) -> u64 {
            0
        }

        #[inline(never)]
        fn test1(_ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
            bpf_trace_printk(b"test\0".as_ptr(), 5);
            0
        }

        #[inline(never)]
        fn test2(_ctx: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>) -> u64 {
            0
        }

        #[inline(never)]
        fn test3(_ctx: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>) -> u64 {
            0
        }

        #[inline(never)]
        fn test4(_ctx: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>) -> u64 {
            0
        }

        holds!(trigger, test2, test3, test4 => [LinuxSafe, XDP]);
        holds!(test1 => [LinuxSafe, XDP]);
    };
};

/// `progs/test_attach_probe.c:28` to `:181`: `handle_kprobe_auto`
/// (`ksyscall/nanosleep`, `BPF_KSYSCALL`) reads `req` and `rem` from the
/// user registers of the syscall (`di` 112 of the inner `struct pt_regs`
/// the wrapper passes in `di`, and `si` 104, each through
/// `bpf_probe_read_kernel`, `LINUX_HAS_SYSCALL_WRAPPER` on x86-64) and
/// stores 11 into `kprobe2_res`; `handle_kretprobe_auto`
/// (`kretsyscall/nanosleep`) stores 22 into `kretprobe2_res` and returns the
/// `int` of `ax` (80); `handle_uprobe_ref_ctr` and `handle_uretprobe_ref_ctr`
/// return 0; `handle_uprobe_byname` and `handle_uretprobe_byname` store 5 and
/// 6; `handle_uprobe_byname2` (`BPF_UPROBE`) reads the 2 bytes at `mode`
/// (`si`, 104) into the zeroed frame `mode_buf` through
/// `bpf_probe_read_user` and stores 7 where they spell "r"; the
/// `handle_uretprobe_byname2` stores 8; the sleepable
/// `handle_uprobe_byname3_sleepable` and `handle_uretprobe_byname3_sleepable`
/// (`uprobe.s`, `uretprobe.s`) store 9 and 12 where the 9 bytes at
/// `user_ptr` compare equal to "test_data" and 10 and 13 where
/// `verify_sleepable_user_copy_str` holds: the kfunc
/// `bpf_copy_from_user_str` into the 4-byte `data_short` and `data_short_pad`
/// (flags 0 and `BPF_F_PAD_ZEROS` 1, each answer checked for 4 and "tes"),
/// into the 20-byte `data_long` with the size `dynamic_sz & 20` (the `.data`
/// global 1, the answer checked for 0) and with 20 (10 and "test_data"),
/// into `data_long_pad` (10, "test_data" and a zero `data_long_pad[19]`),
/// into `data_long_err` from the frame address of `data_long` (an answer at
/// 0 and below and a zero byte 19) and into `data_long` with the flags 2
/// (`-EINVAL`, 22); `handle_uprobe_byname3` and `handle_uretprobe_byname3`
/// store 11 and 14. Each program returns 0 apart from
/// `handle_kretprobe_auto`. `prog_tests/attach_probe.c` states
/// `ASSERT_OK(test_attach_probe__load(skel), "skel_load")`: the kernel loads
/// the twelve programs.
const _: () = {
    const LINUX_HAS_SYSCALL_WRAPPER: bool = true;

    #[repr(C)]
    struct Bss {
        kprobe2_res: i32,
        kretprobe2_res: i32,
        uprobe_byname_res: i32,
        uretprobe_byname_res: i32,
        uprobe_byname2_res: i32,
        uretprobe_byname2_res: i32,
        uprobe_byname3_sleepable_res: i32,
        uprobe_byname3_str_sleepable_res: i32,
        uprobe_byname3_res: i32,
        uretprobe_byname3_sleepable_res: i32,
        uretprobe_byname3_str_sleepable_res: i32,
        uretprobe_byname3_res: i32,
        user_ptr: *const u8,
    }

    #[inline(always)]
    fn verify_sleepable_user_copy(bss: &Bss) -> bool {
        let mut data = [0_u8; 9];
        bpf_copy_from_user(data.as_mut_ptr(), 9, bss.user_ptr);
        bpf_strncmp(data.as_ptr(), 9, b"test_data\0".as_ptr()).cast_signed()
            == 0
    }

    #[inline(always)]
    fn verify_sleepable_user_copy_str(bss: &Bss, dynamic_sz: u32) -> bool {
        let mut data_long = MaybeUninit::<[u8; 20]>::uninit();
        let mut data_long_pad = MaybeUninit::<[u8; 20]>::uninit();
        let mut data_long_err = MaybeUninit::<[u8; 20]>::uninit();
        let mut data_short = MaybeUninit::<[u8; 4]>::uninit();
        let mut data_short_pad = MaybeUninit::<[u8; 4]>::uninit();
        let data_long = data_long.as_mut_ptr().cast::<u8>();
        let data_long_pad = data_long_pad.as_mut_ptr().cast::<u8>();
        let data_long_err = data_long_err.as_mut_ptr().cast::<u8>();
        let data_short = data_short.as_mut_ptr().cast::<u8>();
        let data_short_pad = data_short_pad.as_mut_ptr().cast::<u8>();
        let mut ret =
            low32(bpf_copy_from_user_str(data_short, 4, bss.user_ptr, 0))
                .cast_signed();
        if bpf_strncmp(data_short, 4, b"tes\0\0".as_ptr()).cast_signed() != 0
            || ret != 4
        {
            return false;
        }
        ret = low32(bpf_copy_from_user_str(data_short_pad, 4, bss.user_ptr, 1))
            .cast_signed();
        if bpf_strncmp(data_short, 4, b"tes\0\0".as_ptr()).cast_signed() != 0
            || ret != 4
        {
            return false;
        }
        ret = low32(bpf_copy_from_user_str(
            data_long,
            u64::from(dynamic_sz & 20),
            bss.user_ptr,
            0,
        ))
        .cast_signed();
        if ret != 0 {
            return false;
        }
        ret = low32(bpf_copy_from_user_str(data_long, 20, bss.user_ptr, 0))
            .cast_signed();
        if bpf_strncmp(data_long, 10, b"test_data\0\0".as_ptr()).cast_signed()
            != 0
            || ret != 10
        {
            return false;
        }
        ret = low32(bpf_copy_from_user_str(data_long_pad, 20, bss.user_ptr, 1))
            .cast_signed();
        if bpf_strncmp(data_long_pad, 10, b"test_data\0\0".as_ptr())
            .cast_signed()
            != 0
            || ret != 10
            || load8(data_long_pad, 19) != 0
        {
            return false;
        }
        ret = low32(bpf_copy_from_user_str(data_long_err, 20, data_long, 1))
            .cast_signed();
        if ret > 0 || load8(data_long_err, 19) != 0 {
            return false;
        }
        ret = low32(bpf_copy_from_user_str(data_long, 20, bss.user_ptr, 2))
            .cast_signed();
        if ret != -22 {
            return false;
        }
        true
    }

    #[inline(never)]
    fn handle_kprobe_auto(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
    ) -> u64 {
        let regs = if LINUX_HAS_SYSCALL_WRAPPER {
            ptr::with_exposed_provenance::<u8>(offset(load64(
                ptr::from_ref(ctx).cast::<u8>(),
                112,
            )))
        } else {
            ptr::from_ref(ctx).cast::<u8>()
        };
        let mut req: u64 = 0;
        let mut rem: u64 = 0;
        bpf_probe_read_kernel(
            (&raw mut req).cast(),
            8,
            field_of(regs.cast::<kernel::PtRegs>(), field!(PtRegs, di)),
        );
        bpf_probe_read_kernel(
            (&raw mut rem).cast(),
            8,
            field_of(regs.cast::<kernel::PtRegs>(), field!(PtRegs, si)),
        );
        bss.kprobe2_res = 11;
        0
    }

    #[inline(never)]
    fn handle_kretprobe_auto(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
    ) -> u64 {
        let ret =
            low32(load64(ptr::from_ref(ctx).cast::<u8>(), 80)).cast_signed();
        bss.kretprobe2_res = 22;
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn handle_uprobe_ref_ctr(_ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        0
    }

    #[inline(never)]
    fn handle_uretprobe_ref_ctr(_ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        0
    }

    #[inline(never)]
    fn handle_uprobe_byname(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
    ) -> u64 {
        bss.uprobe_byname_res = 5;
        0
    }

    #[inline(never)]
    fn handle_uretprobe_byname(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
    ) -> u64 {
        bss.uretprobe_byname_res = 6;
        0
    }

    #[inline(never)]
    fn handle_uprobe_byname2(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
    ) -> u64 {
        let mode = ptr::with_exposed_provenance::<u8>(offset(load64(
            ptr::from_ref(ctx).cast::<u8>(),
            104,
        )));
        let mut mode_buf = [0_u8; 2];
        bpf_probe_read_user(mode_buf.as_mut_ptr(), 2, mode);
        if mode_buf[0] == b'r' && mode_buf[1] == 0 {
            bss.uprobe_byname2_res = 7;
        }
        0
    }

    #[inline(never)]
    fn handle_uretprobe_byname2(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
    ) -> u64 {
        bss.uretprobe_byname2_res = 8;
        0
    }

    #[inline(never)]
    fn handle_uprobe_byname3_sleepable(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
        dynamic_sz: &u32,
    ) -> u64 {
        sleepable();
        if verify_sleepable_user_copy(bss) {
            bss.uprobe_byname3_sleepable_res = 9;
        }
        if verify_sleepable_user_copy_str(bss, *dynamic_sz) {
            bss.uprobe_byname3_str_sleepable_res = 10;
        }
        0
    }

    #[inline(never)]
    fn handle_uprobe_byname3(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
    ) -> u64 {
        bss.uprobe_byname3_res = 11;
        0
    }

    #[inline(never)]
    fn handle_uretprobe_byname3_sleepable(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
        dynamic_sz: &u32,
    ) -> u64 {
        sleepable();
        if verify_sleepable_user_copy(bss) {
            bss.uretprobe_byname3_sleepable_res = 12;
        }
        if verify_sleepable_user_copy_str(bss, *dynamic_sz) {
            bss.uretprobe_byname3_str_sleepable_res = 13;
        }
        0
    }

    #[inline(never)]
    fn handle_uretprobe_byname3(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
    ) -> u64 {
        bss.uretprobe_byname3_res = 14;
        0
    }

    holds!(
        handle_kretprobe_auto,
        handle_uprobe_ref_ctr,
        handle_uretprobe_ref_ctr,
        handle_uprobe_byname,
        handle_uretprobe_byname,
        handle_uprobe_byname2,
        handle_uretprobe_byname2,
        handle_uprobe_byname3,
        handle_uretprobe_byname3,
        => [LinuxSafe, XDP]
    );
    holds!(
        handle_uprobe_byname3_sleepable,
        handle_uretprobe_byname3_sleepable,
        => [LinuxSafe, XDP]
    );
    pending!(handle_kprobe_auto => [LinuxSafe, XDP]);
};

/// `progs/test_attach_probe_manual.c:15` to `:51`: `handle_kprobe`,
/// `handle_kretprobe`, `handle_uprobe`, `handle_uretprobe` and
/// `handle_uprobe_byname` (`kprobe`, `kretprobe`, `uprobe`, `uretprobe`,
/// `uprobe`) store 1 to 5 into `kprobe_res`, `kretprobe_res`, `uprobe_res`,
/// `uretprobe_res` and `uprobe_byname_res` and return 0.
/// `prog_tests/attach_probe.c` states `ASSERT_OK_PTR(skel,
/// "skel_kprobe_manual_open_and_load")`: the kernel loads the five programs.
const _: () = {
    #[inline(never)]
    fn handle_kprobe(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        kprobe_res: &mut i32,
    ) -> u64 {
        *kprobe_res = 1;
        0
    }

    #[inline(never)]
    fn handle_kretprobe(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        kretprobe_res: &mut i32,
    ) -> u64 {
        *kretprobe_res = 2;
        0
    }

    #[inline(never)]
    fn handle_uprobe(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        uprobe_res: &mut i32,
    ) -> u64 {
        *uprobe_res = 3;
        0
    }

    #[inline(never)]
    fn handle_uretprobe(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        uretprobe_res: &mut i32,
    ) -> u64 {
        *uretprobe_res = 4;
        0
    }

    #[inline(never)]
    fn handle_uprobe_byname(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        uprobe_byname_res: &mut i32,
    ) -> u64 {
        *uprobe_byname_res = 5;
        0
    }

    holds!(
        handle_kprobe,
        handle_kretprobe,
        handle_uprobe,
        handle_uretprobe,
        handle_uprobe_byname,
        => [LinuxSafe, XDP]
    );
};

/// `tools/lib/bpf/usdt.bpf.h`, the library `usdt` programs include:
/// `__bpf_usdt_spec_id(ctx)` answers the attach cookie
/// (`bpf_get_attach_cookie`, `LINUX_HAS_BPF_COOKIE` set by the loader on
/// this kernel) or, without it, the `int` the hash map
/// `__bpf_usdt_ip_to_spec_id` holds for `PT_REGS_IP(ctx)` (`ip`, 128) or
/// `-ESRCH`; `bpf_usdt_arg_cnt`, `bpf_usdt_arg` and `bpf_usdt_cookie`
/// (`__weak __hidden`, local functions of each object) and the
/// `__always_inline` `bpf_usdt_arg_size` look up the 304-byte `struct
/// __bpf_usdt_spec` of the array map `__bpf_usdt_specs` at the spec id
/// (`args[12]` of 24 bytes at 0, `usdt_cookie` 288, `arg_cnt` 296), answer
/// `-ESRCH` (or 0 for the cookie) at a negative id or a null value, and
/// `-ENOENT` for `arg_num` at 12 and above or at `arg_cnt` and above (past
/// `barrier_var`); `bpf_usdt_arg_size` answers `(unsigned)(64 -
/// arg_bitshift) / 8` (`arg_bitshift` 17 of `struct __bpf_usdt_arg_spec`);
/// `bpf_usdt_arg` zeroes `*res`, takes `val` by the 8-bit `arg_type` (8):
/// `val_off` (0) for `BPF_USDT_ARG_CONST`, the register at `ctx + reg_off`
/// (14, `short`) through `bpf_probe_read_kernel` for `BPF_USDT_ARG_REG`, the
/// user memory at that register plus `val_off` for
/// `BPF_USDT_ARG_REG_DEREF`, and the user memory at `base + (idx <<
/// scale_bitshift) + val_off` for `BPF_USDT_ARG_SIB` (`idx_reg_off`, the low
/// 12 bits at 10, and `scale_bitshift`, the high 4 bits), answering each
/// read error and `-EINVAL` for another type; then it shifts `val` left by
/// `arg_bitshift` and back, arithmetically where `arg_signed` (16) holds,
/// stores it into `*res` and answers 0. The two maps of `usdt.bpf.h` read as
/// statics of the block (`__bpf_usdt_specs`, an array of 256 specs of 304
/// bytes under `int` keys, and `__bpf_usdt_ip_to_spec_id`, a
/// `BPF_MAP_TYPE_HASH` map of 1024 `int` spec ids under `long` keys), which
/// each function names in its own body, on the prototype of the library.
const _: () = {
    static BPF_USDT_SPECS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 304, 256, 0);
    static BPF_USDT_IP_TO_SPEC_ID: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 8, 4, 1024, 0);

    use core::sync::atomic::AtomicI32;

    const LINUX_HAS_BPF_COOKIE: bool = true;

    #[inline(always)]
    fn __bpf_usdt_spec_id(ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> i32 {
        if !LINUX_HAS_BPF_COOKIE {
            let ip = load64(ptr::from_ref(ctx).cast::<u8>(), 128);
            let spec_id_ptr = bpf_map_lookup_elem(
                &raw const BPF_USDT_IP_TO_SPEC_ID,
                (&raw const ip).cast(),
            );
            return if spec_id_ptr.is_null() {
                -3
            } else {
                low32(load32(spec_id_ptr, 0)).cast_signed()
            };
        }
        low32(bpf_get_attach_cookie(ptr::from_ref(ctx).cast())).cast_signed()
    }

    #[inline(never)]
    fn bpf_usdt_arg_cnt(ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> i32 {
        let spec_id = __bpf_usdt_spec_id(ctx);
        if spec_id < 0 {
            return -3;
        }
        let spec = bpf_map_lookup_elem(
            &raw const BPF_USDT_SPECS,
            (&raw const spec_id).cast(),
        );
        if spec.is_null() {
            return -3;
        }
        i32::from(low16(load16(spec, 296)).cast_signed())
    }

    #[inline(always)]
    fn bpf_usdt_arg_size(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        arg_num: u64,
    ) -> i32 {
        let spec_id = __bpf_usdt_spec_id(ctx);
        if spec_id < 0 {
            return -3;
        }
        let spec = bpf_map_lookup_elem(
            &raw const BPF_USDT_SPECS,
            (&raw const spec_id).cast(),
        );
        if spec.is_null() {
            return -3;
        }
        if arg_num >= 12 {
            return -2;
        }
        let arg_cnt =
            i64::from(low16(load16(spec, 296)).cast_signed()).cast_unsigned();
        if arg_num >= arg_cnt {
            return -2;
        }
        let arg_spec = spec.wrapping_add(offset(arg_num).wrapping_mul(24));
        let arg_bitshift = i32::from(low8(load8(arg_spec, 17)).cast_signed());
        (64_i32.wrapping_sub(arg_bitshift).cast_unsigned() / 8).cast_signed()
    }

    #[inline(never)]
    fn bpf_usdt_arg(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        arg_num: u64,
        res: &mut i64,
    ) -> i32 {
        *res = 0;
        let spec_id = __bpf_usdt_spec_id(ctx);
        if spec_id < 0 {
            return -3;
        }
        let spec = bpf_map_lookup_elem(
            &raw const BPF_USDT_SPECS,
            (&raw const spec_id).cast(),
        );
        if spec.is_null() {
            return -3;
        }
        if arg_num >= 12 {
            return -2;
        }
        let arg_cnt =
            i64::from(low16(load16(spec, 296)).cast_signed()).cast_unsigned();
        if arg_num >= arg_cnt {
            return -2;
        }
        let arg_spec = spec.wrapping_add(offset(arg_num).wrapping_mul(24));
        let reg_off = low16(load16(arg_spec, 14)).cast_signed();
        let mut val: u64 = 0;
        match load8(arg_spec, 8) {
            0 => {
                val = load64(arg_spec, 0);
            }
            1 => {
                let err = bpf_probe_read_kernel(
                    (&raw mut val).cast(),
                    8,
                    ptr::from_ref(ctx)
                        .cast::<u8>()
                        .wrapping_offset(isize::from(reg_off)),
                )
                .cast_signed();
                if err != 0 {
                    return low32(err.cast_unsigned()).cast_signed();
                }
            }
            2 => {
                let err = bpf_probe_read_kernel(
                    (&raw mut val).cast(),
                    8,
                    ptr::from_ref(ctx)
                        .cast::<u8>()
                        .wrapping_offset(isize::from(reg_off)),
                )
                .cast_signed();
                if err != 0 {
                    return low32(err.cast_unsigned()).cast_signed();
                }
                let err = bpf_probe_read_user(
                    (&raw mut val).cast(),
                    8,
                    ptr::with_exposed_provenance(offset(
                        val.wrapping_add(load64(arg_spec, 0)),
                    )),
                )
                .cast_signed();
                if err != 0 {
                    return low32(err.cast_unsigned()).cast_signed();
                }
            }
            3 => {
                let mut idx: u64 = 0;
                let err = bpf_probe_read_kernel(
                    (&raw mut val).cast(),
                    8,
                    ptr::from_ref(ctx)
                        .cast::<u8>()
                        .wrapping_offset(isize::from(reg_off)),
                )
                .cast_signed();
                if err != 0 {
                    return low32(err.cast_unsigned()).cast_signed();
                }
                let idx_reg_off = load16(arg_spec, 10) & 0xfff;
                let err = bpf_probe_read_kernel(
                    (&raw mut idx).cast(),
                    8,
                    ptr::from_ref(ctx)
                        .cast::<u8>()
                        .wrapping_add(offset(idx_reg_off)),
                )
                .cast_signed();
                if err != 0 {
                    return low32(err.cast_unsigned()).cast_signed();
                }
                let scale_bitshift = (load16(arg_spec, 10) >> 12) & 0xf;
                let err = bpf_probe_read_user(
                    (&raw mut val).cast(),
                    8,
                    ptr::with_exposed_provenance(offset(
                        val.wrapping_add(
                            idx.wrapping_shl(low32(scale_bitshift)),
                        )
                        .wrapping_add(load64(arg_spec, 0)),
                    )),
                )
                .cast_signed();
                if err != 0 {
                    return low32(err.cast_unsigned()).cast_signed();
                }
            }
            _ => return -22,
        }
        let arg_bitshift = low32(
            i64::from(low8(load8(arg_spec, 17)).cast_signed()).cast_unsigned(),
        );
        val = val.wrapping_shl(arg_bitshift);
        val = if load8(arg_spec, 16) != 0 {
            val.cast_signed().wrapping_shr(arg_bitshift).cast_unsigned()
        } else {
            val.wrapping_shr(arg_bitshift)
        };
        *res = val.cast_signed();
        0
    }

    #[inline(never)]
    fn bpf_usdt_cookie(ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> i64 {
        let spec_id = __bpf_usdt_spec_id(ctx);
        if spec_id < 0 {
            return 0;
        }
        let spec = bpf_map_lookup_elem(
            &raw const BPF_USDT_SPECS,
            (&raw const spec_id).cast(),
        );
        if spec.is_null() {
            return 0;
        }
        load64(spec, 288).cast_signed()
    }

    /// `BPF_USDT(name, args...)`: one `bpf_usdt_arg(ctx, n, &_x)` per
    /// argument, `_x` the `long` of its frame slot.
    #[rustc_macro_transparency = "semiopaque"]
    macro usdt_args($ctx:expr; $($n:literal)+) {
        [$({
            let mut x: i64 = 0;
            bpf_usdt_arg($ctx, $n, &mut x);
            x
        }),+]
    }

    /// `bpf_for(i, start, end) body`: a `bpf_iter_num` iterator over `start`
    /// to `end`, the body run with `i` the number each step answers while the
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

    /// The plain atomic add `__sync_fetch_and_add(&global, value)` whose
    /// answer the program drops.
    #[inline(always)]
    fn sync_add(global: &mut i32, value: i32) {
        // SAFETY: the atomic adds to the 4 bytes of the global.
        unsafe { AtomicI32::from_ptr(ptr::from_mut(global)) }
            .fetch_add(value, Relaxed);
    }

    /// `progs/test_usdt.c:13` to `:178` and `progs/test_usdt_multispec.c:17`,
    /// linked into one object (`test_usdt.skel.h-deps` of the `Makefile`):
    /// each program returns 0 for a process other than the global `my_pid`
    /// (`expected_pid` for `usdt_check_arg`) and adds 1 to its `*_called`
    /// counter through `__sync_fetch_and_add`. `usdt0` (`usdt`) stores the
    /// cookie, the argument count, the answer of `bpf_usdt_arg` and of
    /// `bpf_usdt_arg_size` for argument numbers `bpf_get_prandom_u32()`
    /// answers; `usdt3` stores the cookie, the count and, for the arguments 0
    /// to 2, the answer, the value as `int`, `long` and `uintptr_t`, and the
    /// size; `usdt12` (`BPF_USDT`, twelve arguments of the types `int, int,
    /// long, long, unsigned, long, __u64, uintptr_t, int, short, short, signed
    /// char`) stores the cookie, the count and the twelve values, widened to
    /// `u64`, and the size of each argument through `bpf_for(i, 0, 12)`;
    /// `usdt_sib` stores the cookie, the count, the answer, the value of
    /// argument 0 as `short` and its size; `usdt_executed` adds 1 to
    /// `executed` where `expected_ip` equals `ctx->ip` (128); `usdt_check_arg`
    /// (`BPF_USDT`, three `long` arguments) stores them into `arg_last` and
    /// adds 1 to `arg_bad` where one differs from `expected_arg`; `usdt_100`
    /// (`BPF_USDT`, one `int`) adds it to `usdt_100_sum`.
    /// `prog_tests/usdt.c` states `ASSERT_OK_PTR(skel, "skel_open")` on
    /// `test_usdt__open_and_load`: the kernel loads the seven programs.
    const _: () = {
        #[repr(C)]
        struct Bss {
            my_pid: i32,
            usdt0_called: i32,
            usdt0_cookie: u64,
            usdt0_arg_cnt: i32,
            usdt0_arg_ret: i32,
            usdt0_arg_size: i32,
            usdt3_called: i32,
            usdt3_cookie: u64,
            usdt3_arg_cnt: i32,
            usdt3_arg_rets: [i32; 3],
            usdt3_args: [u64; 3],
            usdt3_arg_sizes: [i32; 3],
            usdt12_called: i32,
            usdt12_cookie: u64,
            usdt12_arg_cnt: i32,
            usdt12_args: [u64; 12],
            usdt12_arg_sizes: [i32; 12],
            usdt_sib_called: i32,
            usdt_sib_cookie: u64,
            usdt_sib_arg_cnt: i32,
            usdt_sib_arg_ret: i32,
            usdt_sib_arg: i16,
            usdt_sib_arg_size: i32,
            executed: i32,
            expected_ip: u64,
            arg_total: i32,
            arg_bad: i32,
            arg_last: [i64; 3],
            expected_arg: [i64; 3],
            expected_pid: i32,
            usdt_100_called: i32,
            usdt_100_sum: i32,
        }

        #[inline(never)]
        #[allow(clippy::too_many_arguments)]
        fn usdt0(
            ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
            bss: &mut Bss,
            pid_tgid: u64,
            arg_num: u32,
            size_num: u32,
        ) -> u64 {
            let mut tmp: i64 = 0;
            if i64::from(bss.my_pid).cast_unsigned() != pid_tgid >> 32 {
                return 0;
            }
            sync_add(&mut bss.usdt0_called, 1);
            bss.usdt0_cookie = bpf_usdt_cookie(ctx).cast_unsigned();
            bss.usdt0_arg_cnt = bpf_usdt_arg_cnt(ctx);
            bss.usdt0_arg_ret = bpf_usdt_arg(ctx, u64::from(arg_num), &mut tmp);
            bss.usdt0_arg_size = bpf_usdt_arg_size(ctx, u64::from(size_num));
            0
        }

        #[inline(never)]
        fn usdt3(
            ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
            bss: &mut Bss,
            pid_tgid: u64,
        ) -> u64 {
            let mut tmp: i64 = 0;
            if i64::from(bss.my_pid).cast_unsigned() != pid_tgid >> 32 {
                return 0;
            }
            sync_add(&mut bss.usdt3_called, 1);
            bss.usdt3_cookie = bpf_usdt_cookie(ctx).cast_unsigned();
            bss.usdt3_arg_cnt = bpf_usdt_arg_cnt(ctx);
            bss.usdt3_arg_rets[0] = bpf_usdt_arg(ctx, 0, &mut tmp);
            bss.usdt3_args[0] =
                i64::from(low32(tmp.cast_unsigned()).cast_signed())
                    .cast_unsigned();
            bss.usdt3_arg_sizes[0] = bpf_usdt_arg_size(ctx, 0);
            bss.usdt3_arg_rets[1] = bpf_usdt_arg(ctx, 1, &mut tmp);
            bss.usdt3_args[1] = tmp.cast_unsigned();
            bss.usdt3_arg_sizes[1] = bpf_usdt_arg_size(ctx, 1);
            bss.usdt3_arg_rets[2] = bpf_usdt_arg(ctx, 2, &mut tmp);
            bss.usdt3_args[2] = tmp.cast_unsigned();
            bss.usdt3_arg_sizes[2] = bpf_usdt_arg_size(ctx, 2);
            0
        }

        #[inline(never)]
        fn usdt12(
            ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
            bss: &mut Bss,
            pid_tgid: u64,
        ) -> u64 {
            let [a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12] =
                usdt_args!(ctx; 0 1 2 3 4 5 6 7 8 9 10 11);
            let a1 = low32(a1.cast_unsigned()).cast_signed();
            let a2 = low32(a2.cast_unsigned()).cast_signed();
            let a5 = low32(a5.cast_unsigned());
            let a7 = a7.cast_unsigned();
            let a8 = a8.cast_unsigned();
            let a9 = low32(a9.cast_unsigned()).cast_signed();
            let a10 = low16(a10.cast_unsigned()).cast_signed();
            let a11 = low16(a11.cast_unsigned()).cast_signed();
            let a12 = low8(a12.cast_unsigned()).cast_signed();
            if i64::from(bss.my_pid).cast_unsigned() != pid_tgid >> 32 {
                return 0;
            }
            sync_add(&mut bss.usdt12_called, 1);
            bss.usdt12_cookie = bpf_usdt_cookie(ctx).cast_unsigned();
            bss.usdt12_arg_cnt = bpf_usdt_arg_cnt(ctx);
            bss.usdt12_args[0] = i64::from(a1).cast_unsigned();
            bss.usdt12_args[1] = i64::from(a2).cast_unsigned();
            bss.usdt12_args[2] = a3.cast_unsigned();
            bss.usdt12_args[3] = a4.cast_unsigned();
            bss.usdt12_args[4] = u64::from(a5);
            bss.usdt12_args[5] = a6.cast_unsigned();
            bss.usdt12_args[6] = a7;
            bss.usdt12_args[7] = a8;
            bss.usdt12_args[8] = i64::from(a9).cast_unsigned();
            bss.usdt12_args[9] = i64::from(a10).cast_unsigned();
            bss.usdt12_args[10] = i64::from(a11).cast_unsigned();
            bss.usdt12_args[11] = i64::from(a12).cast_unsigned();
            bpf_for!(i in 0, 12 => {
                let index = offset(i64::from(i).cast_unsigned());
                bss.usdt12_arg_sizes[index] = bpf_usdt_arg_size(ctx, i64::from(i).cast_unsigned());
            });
            0
        }

        #[inline(never)]
        fn usdt_sib(
            ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
            bss: &mut Bss,
            pid_tgid: u64,
        ) -> u64 {
            let mut tmp: i64 = 0;
            if i64::from(bss.my_pid).cast_unsigned() != pid_tgid >> 32 {
                return 0;
            }
            sync_add(&mut bss.usdt_sib_called, 1);
            bss.usdt_sib_cookie = bpf_usdt_cookie(ctx).cast_unsigned();
            bss.usdt_sib_arg_cnt = bpf_usdt_arg_cnt(ctx);
            bss.usdt_sib_arg_ret = bpf_usdt_arg(ctx, 0, &mut tmp);
            bss.usdt_sib_arg = low16(tmp.cast_unsigned()).cast_signed();
            bss.usdt_sib_arg_size = bpf_usdt_arg_size(ctx, 0);
            0
        }

        #[inline(never)]
        fn usdt_executed(
            ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
            bss: &mut Bss,
        ) -> u64 {
            if bss.expected_ip == load64(ptr::from_ref(ctx).cast::<u8>(), 128) {
                bss.executed = bss.executed.wrapping_add(1);
            }
            0
        }

        #[inline(never)]
        fn usdt_check_arg(
            ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
            bss: &mut Bss,
            pid_tgid: u64,
        ) -> u64 {
            let [arg1, arg2, arg3] = usdt_args!(ctx; 0 1 2);
            if i64::from(bss.expected_pid).cast_unsigned() != pid_tgid >> 32 {
                return 0;
            }
            sync_add(&mut bss.arg_total, 1);
            bss.arg_last[0] = arg1;
            bss.arg_last[1] = arg2;
            bss.arg_last[2] = arg3;
            if arg1 != bss.expected_arg[0]
                || arg2 != bss.expected_arg[1]
                || arg3 != bss.expected_arg[2]
            {
                sync_add(&mut bss.arg_bad, 1);
            }
            0
        }

        #[inline(never)]
        fn usdt_100(
            ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
            bss: &mut Bss,
            pid_tgid: u64,
        ) -> u64 {
            let [x] = usdt_args!(ctx; 0);
            let x = low32(x.cast_unsigned()).cast_signed();
            if i64::from(bss.my_pid).cast_unsigned() != pid_tgid >> 32 {
                return 0;
            }
            sync_add(&mut bss.usdt_100_called, 1);
            sync_add(&mut bss.usdt_100_sum, x);
            0
        }

        holds!(usdt_executed => [LinuxSafe, XDP]);
        holds!(usdt0 => [LinuxSafe, XDP]);
        pending!(usdt3, usdt12, usdt_sib, usdt_check_arg, usdt_100 => [LinuxSafe, XDP]);
    };

    /// `progs/test_urandom_usdt.c:15` to `:70`: `urand_read_without_sema`,
    /// `urand_read_with_sema`, `urandlib_read_without_sema` and
    /// `urandlib_read_with_sema` (`BPF_USDT`, three `int` arguments) return 0
    /// for a process other than `urand_pid`, and otherwise add 1 to their
    /// `*_call_cnt` and `buf_sz` to their `*_buf_sz_sum` through
    /// `__sync_fetch_and_add`. `prog_tests/usdt.c` states
    /// `ASSERT_OK_PTR(skel, "skel_open")` on
    /// `test_urandom_usdt__open_and_load`: the kernel loads the four programs.
    const _: () = {
        #[rustc_macro_transparency = "semiopaque"]
        macro urand($($name:ident;)+) {
            $(
                #[inline(never)]
                fn $name(
                    ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
                    urand_pid: &i32,
                    call_cnt: &mut i32,
                    buf_sz_sum: &mut i32,
                    pid_tgid: u64,
                ) -> u64 {
                    let [_iter_num, _iter_cnt, buf_sz] =
                        usdt_args!(ctx; 0 1 2);
                    let buf_sz = low32(buf_sz.cast_unsigned()).cast_signed();
                    if i64::from(*urand_pid).cast_unsigned() != pid_tgid >> 32 {
                        return 0;
                    }
                    sync_add(call_cnt, 1);
                    sync_add(buf_sz_sum, buf_sz);
                    0
                }
            )+

            pending!($($name),+ => [LinuxSafe, XDP]);
        }

        urand! {
            urand_read_without_sema;
            urand_read_with_sema;
            urandlib_read_without_sema;
            urandlib_read_with_sema;
        }
    };
};

/// `progs/test_uprobe.c:20` to `:99`: `test1`, `test2` and `test4`
/// (`uprobe`) store 1 into `test1_result`, `test2_result` and
/// `test4_result`, and `test3` (`uretprobe`, `BPF_URETPROBE(test3, int
/// ret)`) stores the `int` of `ax` (80) into `test3_result`, each for the
/// process of the global `my_pid` alone; on x86-64 `test_regs_change` stores
/// `ax`, `cx`, `dx`, `r8`, `r9`, `r10`, `r11`, `di` and `si` (80, 88, 96,
/// 72, 64, 56, 48, 112, 104 of the 168-byte `struct pt_regs`) of the global
/// `regs` into the context and `test_regs_change_ip` stores the global
/// `ip` into `ctx->ip` (128), each for that process alone, the context of a
/// `uprobe` program taking the stores. Each program returns 0.
/// `prog_tests/uprobe.c` states `ASSERT_OK_PTR(skel, "skel_open")` on
/// `test_uprobe__open_and_load`: the kernel loads the six programs.
const _: () = {
    #[inline(never)]
    fn test1(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        my_pid: &i32,
        test1_result: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        let pid = low32(pid_tgid >> 32).cast_signed();
        if pid != *my_pid {
            return 0;
        }
        *test1_result = 1;
        0
    }

    #[inline(never)]
    fn test2(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        my_pid: &i32,
        test2_result: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        let pid = low32(pid_tgid >> 32).cast_signed();
        if pid != *my_pid {
            return 0;
        }
        *test2_result = 1;
        0
    }

    #[inline(never)]
    fn test3(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        my_pid: &i32,
        test3_result: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        let ret =
            low32(load64(ptr::from_ref(ctx).cast::<u8>(), 80)).cast_signed();
        let pid = low32(pid_tgid >> 32).cast_signed();
        if pid != *my_pid {
            return 0;
        }
        *test3_result = ret;
        0
    }

    #[inline(never)]
    fn test4(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        my_pid: &i32,
        test4_result: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        let pid = low32(pid_tgid >> 32).cast_signed();
        if pid != *my_pid {
            return 0;
        }
        *test4_result = 1;
        0
    }

    #[inline(never)]
    fn test_regs_change(
        ctx: &mut PtRegs<BPF_PROG_TYPE_KPROBE>,
        regs: &[u8; 168],
        my_pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let pid = low32(pid_tgid >> 32).cast_signed();
        if pid != *my_pid {
            return 0;
        }
        let ctx = ptr::from_mut(ctx).cast::<u8>();
        let regs = regs.as_ptr();
        store64(ctx, 80, load64(regs, 80));
        store64(ctx, 88, load64(regs, 88));
        store64(ctx, 96, load64(regs, 96));
        store64(ctx, 72, load64(regs, 72));
        store64(ctx, 64, load64(regs, 64));
        store64(ctx, 56, load64(regs, 56));
        store64(ctx, 48, load64(regs, 48));
        store64(ctx, 112, load64(regs, 112));
        store64(ctx, 104, load64(regs, 104));
        0
    }

    #[inline(never)]
    fn test_regs_change_ip(
        ctx: &mut PtRegs<BPF_PROG_TYPE_KPROBE>,
        ip: &u64,
        my_pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let pid = low32(pid_tgid >> 32).cast_signed();
        if pid != *my_pid {
            return 0;
        }
        store64(ptr::from_mut(ctx).cast::<u8>(), 128, *ip);
        0
    }

    holds!(test1, test2, test3, test4, test_regs_change, test_regs_change_ip => [LinuxSafe, XDP]);
};

/// `progs/test_uprobe_autoattach.c:26` to `:115`: `handle_uprobe_noautoattach`
/// (`uprobe`) returns 0; `handle_uprobe_byname` (`BPF_UPROBE`, six `int`
/// arguments of `FUNC_REG_ARG_CNT` 6 on x86-64: `di`, `si`, `dx`, `cx`, `r8`,
/// `r9`) stores `PT_REGS_PARM1_CORE(ctx)` (the `di` the CO-RE read copies
/// from the context through `bpf_probe_read_kernel`) into
/// `uprobe_byname_parm1`, 1 into `uprobe_byname_ran` and the six arguments
/// into `a[0]` to `a[5]`; `handle_uretprobe_byname` stores
/// `PT_REGS_RC_CORE(ctx)` (`ax`, 80, the same way) into
/// `uretprobe_byname_rc`, the `int` of `ax` into `uretprobe_byname_ret` and
/// 2 into `uretprobe_byname_ran`; `handle_uprobe_byname2` and
/// `handle_uretprobe_byname2` (`libc.so.6:fopen`) return 0 for a process
/// other than `test_pid` and otherwise store `pathname` (`di`) or `ret`
/// (`ax`) and 3 or 4. Each program returns 0. The `.bss` globals read as the
/// fields of one `#[repr(C)]` struct. `prog_tests/uprobe_autoattach.c`
/// states `ASSERT_OK_PTR(skel, "skel_open")` on
/// `test_uprobe_autoattach__open_and_load`: the kernel loads the five
/// programs.
const _: () = {
    #[repr(C)]
    struct Bss {
        uprobe_byname_parm1: i32,
        uprobe_byname_ran: i32,
        uretprobe_byname_rc: i32,
        uretprobe_byname_ret: i32,
        uretprobe_byname_ran: i32,
        uprobe_byname2_parm1: u64,
        uprobe_byname2_ran: i32,
        uretprobe_byname2_rc: u64,
        uretprobe_byname2_ran: i32,
        test_pid: i32,
        a: [i32; 8],
    }

    #[inline(always)]
    fn core_read(regs: *const u8, off: usize) -> u64 {
        let mut value: u64 = 0;
        bpf_probe_read_kernel(
            (&raw mut value).cast(),
            8,
            regs.wrapping_add(off),
        );
        value
    }

    #[inline(never)]
    fn handle_uprobe_noautoattach(_ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        0
    }

    #[inline(never)]
    fn handle_uprobe_byname(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
    ) -> u64 {
        let regs = ptr::from_ref(ctx).cast::<u8>();
        let arg1 = low32(load64(regs, 112)).cast_signed();
        let arg2 = low32(load64(regs, 104)).cast_signed();
        let arg3 = low32(load64(regs, 96)).cast_signed();
        let arg4 = low32(load64(regs, 88)).cast_signed();
        let arg5 = low32(load64(regs, 72)).cast_signed();
        let arg6 = low32(load64(regs, 64)).cast_signed();
        bss.uprobe_byname_parm1 =
            low32(core_read(regs, field!(PtRegs, di))).cast_signed();
        bss.uprobe_byname_ran = 1;
        bss.a[0] = arg1;
        bss.a[1] = arg2;
        bss.a[2] = arg3;
        bss.a[3] = arg4;
        bss.a[4] = arg5;
        bss.a[5] = arg6;
        0
    }

    #[inline(never)]
    fn handle_uretprobe_byname(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
    ) -> u64 {
        let regs = ptr::from_ref(ctx).cast::<u8>();
        let ret = low32(load64(regs, 80)).cast_signed();
        bss.uretprobe_byname_rc =
            low32(core_read(regs, field!(PtRegs, ax))).cast_signed();
        bss.uretprobe_byname_ret = ret;
        bss.uretprobe_byname_ran = 2;
        0
    }

    #[inline(never)]
    fn handle_uprobe_byname2(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
        pid_tgid: u64,
    ) -> u64 {
        let pathname = load64(ptr::from_ref(ctx).cast::<u8>(), 112);
        let pid = low32(pid_tgid >> 32).cast_signed();
        if bss.test_pid != pid {
            return 0;
        }
        bss.uprobe_byname2_parm1 = pathname;
        bss.uprobe_byname2_ran = 3;
        0
    }

    #[inline(never)]
    fn handle_uretprobe_byname2(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bss: &mut Bss,
        pid_tgid: u64,
    ) -> u64 {
        let ret = load64(ptr::from_ref(ctx).cast::<u8>(), 80);
        let pid = low32(pid_tgid >> 32).cast_signed();
        if bss.test_pid != pid {
            return 0;
        }
        bss.uretprobe_byname2_rc = ret;
        bss.uretprobe_byname2_ran = 4;
        0
    }

    holds!(
        handle_uprobe_noautoattach,
        handle_uprobe_byname,
        handle_uretprobe_byname,
        handle_uprobe_byname2,
        handle_uretprobe_byname2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/uprobe_syscall.c:10` and `progs/uprobe_syscall_executed.c:13` to
/// `:73`: `probe` (`uprobe`) copies the 168 bytes of its context into the
/// global `struct pt_regs regs` (`__builtin_memcpy`, 21 eight-byte loads
/// at constant offsets of the unmoved context) and returns 0;
/// `test_uprobe`, `test_uretprobe`, `test_uprobe_multi`,
/// `test_uretprobe_multi`, `test_uprobe_session` and `test_usdt` return 0
/// for a process other than the global `pid` and add 1 to `executed`
/// otherwise, the session program inside its `[0, 1]`.
/// `prog_tests/uprobe_syscall.c` states `ASSERT_OK_PTR(skel,
/// "uprobe_syscall__open_and_load")` and `ASSERT_OK_PTR(skel,
/// "uprobe_syscall_executed__open_and_load")`: the kernel loads the seven
/// programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro copy($dst:ident, $src:ident; $($off:literal),+ $(,)?) {
        $(store64($dst, $off, load64($src, $off));)+
    }

    #[inline(never)]
    fn probe(ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>, regs: &mut [u8; 168]) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let regs = regs.as_mut_ptr();
        copy!(
            regs, ctx;
            0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80,
            88, 96, 104, 112, 120, 128, 136, 144, 152, 160,
        );
        0
    }

    holds!(probe => [LinuxSafe, XDP]);

    #[rustc_macro_transparency = "semiopaque"]
    macro executed($($name:ident: $context:ty;)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &$context,
                pid: &i32,
                executed: &mut i32,
                pid_tgid: u64,
            ) -> u64 {
                if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
                    return 0;
                }
                *executed = executed.wrapping_add(1);
                0
            }
        )+

        holds!($($name),+ => [LinuxSafe, XDP]);
    }

    executed! {
        test_uprobe: PtRegs<BPF_PROG_TYPE_KPROBE>;
        test_uretprobe: PtRegs<BPF_PROG_TYPE_KPROBE>;
        test_uprobe_multi: PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>;
        test_uretprobe_multi: PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>;
        test_usdt: PtRegs<BPF_PROG_TYPE_KPROBE>;
    }

    #[inline(never)]
    fn test_uprobe_session(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION>,
        pid: &i32,
        executed: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return bounded(0, 0, 1);
        }
        *executed = executed.wrapping_add(1);
        bounded(0, 0, 1)
    }

    holds!(test_uprobe_session => [LinuxSafe, XDP]);
};

/// `progs/uretprobe_stack.c:24` to `:96`: `uprobe_1` and `uretprobe_1`
/// (`target_1`, recursive twice) store the answer of `bpf_get_stack(ctx,
/// stack, SZ, BPF_F_USER_STACK)` (`SZ` the 256 bytes of a `__u64[32]`,
/// the flag 256) for `entry_stack1` or `entry_stack1_recur`, and for
/// `exit_stack1_recur` or `exit_stack1`, by the function-scope `static bool
/// recur` (a `.bss` global), which each then sets; `uprobe_2`, `uprobe_3`,
/// `uprobe_4`, `uretprobe_4` and `usdt_probe` store the answer for
/// `entry_stack2`, `entry_stack3`, `entry_stack4`, `exit_stack4` and
/// `usdt_stack` into their `int` lengths. Each program returns 0.
/// `prog_tests/uretprobe_stack.c` states `ASSERT_OK_PTR(skel, "skel_open")`
/// on `uretprobe_stack__open_and_load`: the kernel loads the seven programs.
const _: () = {
    #[inline(never)]
    fn uprobe_1(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        recur: &mut bool,
        entry_stack1: &mut [u64; 32],
        entry_stack1_recur: &mut [u64; 32],
        entry1_len: &mut i32,
        entry1_recur_len: &mut i32,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        if *recur {
            *entry1_recur_len = low32(
                bpf_get_stack(
                    ctx,
                    entry_stack1_recur.as_mut_ptr().cast(),
                    256,
                    256,
                )
                .cast_signed()
                .cast_unsigned(),
            )
            .cast_signed();
        } else {
            *entry1_len = low32(
                bpf_get_stack(ctx, entry_stack1.as_mut_ptr().cast(), 256, 256)
                    .cast_signed()
                    .cast_unsigned(),
            )
            .cast_signed();
        }
        *recur = true;
        0
    }

    #[inline(never)]
    fn uretprobe_1(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        recur: &mut bool,
        exit_stack1: &mut [u64; 32],
        exit_stack1_recur: &mut [u64; 32],
        exit1_len: &mut i32,
        exit1_recur_len: &mut i32,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        if *recur {
            *exit1_len = low32(
                bpf_get_stack(ctx, exit_stack1.as_mut_ptr().cast(), 256, 256)
                    .cast_signed()
                    .cast_unsigned(),
            )
            .cast_signed();
        } else {
            *exit1_recur_len = low32(
                bpf_get_stack(
                    ctx,
                    exit_stack1_recur.as_mut_ptr().cast(),
                    256,
                    256,
                )
                .cast_signed()
                .cast_unsigned(),
            )
            .cast_signed();
        }
        *recur = true;
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro stack($($name:ident;)+) {
        $(
            #[inline(never)]
            fn $name(ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>, stack: &mut [u64; 32], len: &mut i32) -> u64 {
                let ctx = core::ptr::from_ref(ctx).cast::<u8>();
                *len = low32(bpf_get_stack(ctx, stack.as_mut_ptr().cast(), 256, 256))
                    .cast_signed();
                0
            }
        )+

        holds!($($name),+ => [LinuxSafe, XDP]);
    }

    stack! {
        uprobe_2;
        uprobe_3;
        uprobe_4;
        uretprobe_4;
        usdt_probe;
    }

    holds!(uprobe_1, uretprobe_1 => [LinuxSafe, XDP]);
};

/// `progs/fexit_bpf2bpf_simple.c:13` and `progs/fexit_bpf2bpf.c:13` to
/// `:188`, the tracing and extension programs `prog_tests/fexit_bpf2bpf.c`
/// attaches to the programs of `progs/test_pkt_md_access.c` and
/// `progs/test_pkt_access.c`: `test_main2` (`fexit/test_pkt_md_access`),
/// `test_main` (`fexit/test_pkt_access`), `test_subprog1` and
/// `test_subprog3` (`fexit` on the subprograms) read `skb->len` through the
/// `struct sk_buff *` argument (the kernel `struct sk_buff`, `len` at 112 on
/// the x86-64 kernel BTF, a probe load) and set their result global where
/// the length is 74 and `ret` (with `val`) matches 0, 148 or `74 * val` for
/// `val` 3; `test_subprog2` reads `args[0]` and `ret` of its context
/// (`struct args_subprog2`: `args[5]` and `ret` at 40 below clang 23, the
/// clang 18 of this machine, whose BTF the kernel leaves for five `u64`
/// arguments) and the length through
/// `bpf_probe_read_kernel`, and checks the low 32 bits of `ret` for 148;
/// `new_get_skb_len` (`freplace/get_skb_len`) reads `len` (0 of `struct
/// __sk_buff`) and returns 74 where it is 74; `new_get_skb_ifindex`
/// (`freplace/get_skb_ifindex`) reads `ifindex` (40), returns 0 where 14 +
/// 40 bytes pass `data_end`, where the `nexthdr` (6) or the `payload_len`
/// (4, `__bpf_constant_htons(123)`) of the IPv6 header at 14 differs,
/// where `bpf_skb_load_bytes(skb, 14, &ip6, 40)` answers below 0 or the
/// copy differs, or where `ifindex`, `val` and `var` differ from 1, 3 and
/// 1, and returns 3 otherwise; `new_get_constant` returns 0 for `val` other
/// than 123 and otherwise sets the `volatile` global `test_get_constant` and
/// returns it; `new_test_pkt_write_access_subprog` returns -1 for `off`
/// past 54 (`sizeof(struct ethhdr) + sizeof(struct ipv6hdr)`) or where the
/// 20 bytes of `struct tcphdr` at `data + off` pass `data_end`, and
/// otherwise adds 1 to `check` (16) and clears `syn` (bit 9 of the 16 bits
/// at 12). The tracing programs return 0. `prog_tests/fexit_bpf2bpf.c`
/// states `ASSERT_OK(err, "obj_load")` on `fexit_bpf2bpf_simple.bpf.o` and
/// on `fexit_bpf2bpf.bpf.o` (`target_no_callees`, `target_yes_callees`,
/// `func_replace`): the kernel loads the nine programs.
const _: () = {
    #[inline(never)]
    fn test_main2(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test_result: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let skb = kernel_pointer::<kernel::SkBuff>(load64(context, 0));
        let ret = low32(load32(context, 8)).cast_signed();
        let len = btf_member::<_, u32>(skb, field!(SkBuff, len)).cast_signed();
        if len != 74 || ret != 0 {
            return 0;
        }
        *test_result = 1;
        0
    }

    pending!(test_main2 => [LinuxSafe, XDP]);

    #[inline(never)]
    fn test_main(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test_result: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let skb = kernel_pointer::<kernel::SkBuff>(load64(context, 0));
        let ret = low32(load32(context, 8)).cast_signed();
        let len = btf_member::<_, u32>(skb, field!(SkBuff, len)).cast_signed();
        if len != 74 || ret != 0 {
            return 0;
        }
        *test_result = 1;
        0
    }

    #[inline(never)]
    fn test_subprog1(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test_result_subprog1: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let skb = kernel_pointer::<kernel::SkBuff>(load64(context, 0));
        let ret = low32(load32(context, 8)).cast_signed();
        let len = btf_member::<_, u32>(skb, field!(SkBuff, len)).cast_signed();
        if len != 74 || ret != 148 {
            return 0;
        }
        *test_result_subprog1 = 1;
        0
    }

    #[inline(never)]
    fn test_subprog2(
        ctx: &BpfRawTracepointArgs<6, BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT>,
        test_result_subprog2: &mut u64,
    ) -> u64 {
        let skb = kernel_pointer::<kernel::SkBuff>(load64(
            ptr::from_ref(ctx).cast::<u8>(),
            0,
        ));
        let mut len: i32 = 0;
        bpf_probe_read_kernel(
            (&raw mut len).cast(),
            4,
            field_of(skb, field!(SkBuff, len)),
        );
        let mut ret = load64(ptr::from_ref(ctx).cast::<u8>(), 40);
        ret = u64::from(low32(ret));
        if len != 74 || ret != 148 {
            return 0;
        }
        *test_result_subprog2 = 1;
        0
    }

    #[inline(never)]
    fn test_subprog3(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test_result_subprog3: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let val = low32(load32(context, 0)).cast_signed();
        let skb = kernel_pointer::<kernel::SkBuff>(load64(context, 8));
        let ret = low32(load32(context, 16)).cast_signed();
        let len = btf_member::<_, u32>(skb, field!(SkBuff, len)).cast_signed();
        if len != 74 || ret != 74_i32.wrapping_mul(val) || val != 3 {
            return 0;
        }
        *test_result_subprog3 = 1;
        0
    }

    #[inline(never)]
    fn new_get_skb_len(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        test_get_skb_len: &mut u64,
    ) -> u64 {
        let len =
            low32(load32(ptr::from_ref(skb).cast::<u8>(), 0)).cast_signed();
        if len != 74 {
            return 0;
        }
        *test_get_skb_len = 1;
        74
    }

    #[inline(never)]
    fn new_get_skb_ifindex(
        val: i32,
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        var: i32,
        packet: &[u8],
        test_get_skb_ifindex: &mut u64,
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let data_end = packet.end;
        let data = packet.start;
        let mut ip6 = [0_u8; 40];
        let ifindex =
            low32(load32(ptr::from_ref(skb).cast::<u8>(), 40)).cast_signed();
        if data.wrapping_add(14 + 40) > data_end {
            return 0;
        }
        let ip6p = data.wrapping_add(14);
        if load8(ip6p, 6) != 6 || load16(ip6p, 4) != 0x7b00 {
            return 0;
        }
        if bpf_skb_load_bytes(
            ptr::from_ref(skb).cast::<u8>(),
            14,
            ip6.as_mut_ptr(),
            40,
        )
        .cast_signed()
            < 0
        {
            return 0;
        }
        let ip6p = ip6.as_ptr();
        if load8(ip6p, 6) != 6 || load16(ip6p, 4) != 0x7b00 {
            return 0;
        }
        if ifindex != 1 || val != 3 || var != 1 {
            return 0;
        }
        *test_get_skb_ifindex = 1;
        3
    }

    #[inline(never)]
    fn new_get_constant(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        val: i64,
        test_get_constant: &mut u64,
    ) -> u64 {
        if val != 123 {
            return 0;
        }
        let global = ptr::from_mut(test_get_constant);
        // SAFETY: the `volatile` accesses write and read the 8 bytes of the
        // global.
        let constant = unsafe {
            global.write_volatile(1);
            global.read_volatile()
        };
        i64::from(low32(constant).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn new_test_pkt_write_access_subprog(
        _skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        off: u32,
        packet: &mut [u8],
        test_pkt_write_access_subprog: &mut u64,
    ) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let data = packet.start;
        let data_end = packet.end;
        if off > 14 + 40 {
            return (-1_i64).cast_unsigned();
        }
        let tcp = data.wrapping_add(offset(u64::from(off)));
        if tcp.wrapping_add(20) > data_end {
            return (-1_i64).cast_unsigned();
        }
        store16(tcp, 16, load16(tcp, 16).wrapping_add(1));
        store16(tcp, 12, load16(tcp, 12) & !0x200);
        *test_pkt_write_access_subprog = 1;
        0
    }

    holds!(new_get_skb_len => [LinuxSafe, XDP]);
    pending!(
        test_main,
        test_subprog1,
        test_subprog2,
        test_subprog3,
        new_get_skb_ifindex,
        new_get_constant,
        new_test_pkt_write_access_subprog,
        => [LinuxSafe, XDP]
    );
};

/// The extension programs of `prog_tests/fexit_bpf2bpf.c` past the
/// `func_replace` group: `new_do_bind` (`progs/freplace_connect4.c:11`,
/// `freplace/do_bind` of `progs/connect4_prog.c`) hands the zeroed frame
/// `struct sockaddr_in` (16 bytes) to `bpf_bind(ctx, &sa, 16)` and returns 0;
/// `security_new_get_constant` (`progs/freplace_get_constant.c:9`) returns 0
/// for `val` other than 123 and otherwise sets the `volatile` global
/// `test_get_constant` and returns it; `test_freplace_void`
/// (`progs/freplace_void.c:8`, `freplace/foo` of
/// `progs/test_global_func7.c`) returns; `new_handle_kprobe`
/// (`progs/freplace_attach_probe.c:23`, `freplace/handle_kprobe` of
/// `progs/test_attach_probe.c`) takes the value of `hash_map` (12 bytes, the
/// `struct bpf_spin_lock` at 0), returns 1 at null and stores 99 into
/// `var[0]` under `bpf_spin_lock`; `new_connect_v4_prog`
/// (`progs/freplace_connect_v4_prog.c:9`, `freplace/connect_v4_prog`)
/// returns 255; `replace_btf_unreliable_kprobe`
/// (`progs/freplace_unreliable_prog.c:15`) replaces a function whose BTF
/// argument `struct whatever *` the context type leaves unmatched;
/// `test_freplace_int_with_void` (`progs/freplace_int_with_void.c:8`)
/// replaces the `int` global function `global_func2` with a `void` one;
/// `fmod_ret_test` (`progs/fmod_ret_freplace.c:12`,
/// `fmod_ret/security_new_get_constant`) attaches to the extension program
/// above. `prog_tests/fexit_bpf2bpf.c` states `ASSERT_OK(err, "obj_load")`
/// for `func_replace_verify`, `func_replace_multi` and `func_replace_void`,
/// `CHECK(!err, "bpf_obj_load should fail", ...)` for
/// `func_replace_return_code` (the exit outside the `[0, 1]` of a
/// `cgroup/connect4` hook), `func_map_prog_compatibility` (`tracing progs
/// cannot use bpf_spin_lock yet`, the kernel taking the type of the
/// `kprobe` target), `func_replace_unreliable` ("Cannot replace static
/// functions") and `func_replace_int_with_void` ("Return type UNKNOWN of
/// test_freplace_int_with_void() doesn't match type INT of
/// global_func2()"), and `CHECK(!err, "fmod_obj_load", "loading fmod_ret
/// should fail\n")` for `fmod_ret_freplace`: the kernel loads the first
/// three and ends the other five, the last three at the attach target before
/// it walks the program.
const _: () = {
    #[inline(never)]
    fn new_do_bind(
        ctx: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let sa = [0_u8; 16];
        bpf_bind(ctx, sa.as_ptr(), 16);
        0
    }

    #[inline(never)]
    fn security_new_get_constant(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        val: i64,
        test_get_constant: &mut u64,
    ) -> u64 {
        if val != 123 {
            return 0;
        }
        let global = ptr::from_mut(test_get_constant);
        // SAFETY: the `volatile` accesses write and read the 8 bytes of the
        // global.
        let constant = unsafe {
            global.write_volatile(1);
            global.read_volatile()
        };
        i64::from(low32(constant).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn test_freplace_void(_skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        0
    }

    #[inline(never)]
    fn new_handle_kprobe(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        val: Option<&mut [u8; 12]>,
    ) -> u64 {
        let _key: i32 = 0;
        let Some(val) = val else {
            return 1;
        };
        let _lock = val.as_mut_ptr();
        ended()
    }

    #[inline(never)]
    fn new_connect_v4_prog(
        _ctx: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
    ) -> u64 {
        bounded(255, 0, 1)
    }

    #[inline(never)]
    fn replace_btf_unreliable_kprobe(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn test_freplace_int_with_void(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn fmod_ret_test(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_MODIFY_RETURN,
        >,
    ) -> u64 {
        ended()
    }

    holds!(new_do_bind, test_freplace_void => [LinuxSafe, XDP]);
    pending!(security_new_get_constant => [LinuxSafe, XDP]);
    breaks!(
        new_handle_kprobe,
        new_connect_v4_prog,
        replace_btf_unreliable_kprobe,
        test_freplace_int_with_void,
        fmod_ret_test,
        => [LinuxSafe, XDP]
    );
};

/// `progs/freplace_global_func.c:8` to `:18`: the global function
/// `test_ctx_global_func(struct __sk_buff *skb)` returns the `volatile`
/// frame `int retval = 1`, and `new_test_pkt_access`
/// (`freplace/test_pkt_access` of `progs/test_pkt_access.c`) returns its
/// answer for the context. `progs/freplace_progmap.c:14` to `:24`:
/// `xdp_drop_prog` (`xdp/cpumap`) returns `XDP_DROP` (1), and
/// `xdp_cpumap_prog` (`freplace` on `xdp_dummy_prog` of
/// `progs/xdp_dummy.c`) returns `bpf_redirect_map(&cpu_map, 0, XDP_PASS)`.
/// `prog_tests/fexit_bpf2bpf.c` states `ASSERT_OK(err, "obj_load")` for
/// `func_replace_global_func` and `ASSERT_OK(err, "obj_load")` on
/// `freplace_progmap__load` for `func_replace_progmap`: the kernel loads the
/// three programs.
const _: () = {
    static CPU_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_CPUMAP, 4, 8, 1, 0);

    #[inline(never)]
    fn test_ctx_global_func(
        _skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> i32 {
        global();
        let retval: i32 = 1;
        // SAFETY: the `volatile` read of the frame local.
        unsafe { ptr::from_ref(&retval).read_volatile() }
    }

    #[inline(never)]
    fn new_test_pkt_access(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        i64::from(test_ctx_global_func(ptr::from_ref(skb))).cast_unsigned()
    }

    #[inline(never)]
    fn xdp_drop_prog(_ctx: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_CPUMAP>) -> u64 {
        1
    }

    #[inline(never)]
    fn xdp_cpumap_prog(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let cpu_map = &raw const CPU_MAP;
        bpf_redirect_map(cpu_map, 0, 2)
    }

    holds!(xdp_drop_prog, xdp_cpumap_prog => [LinuxSafe, XDP]);
    pending!(new_test_pkt_access => [LinuxSafe, XDP]);
};

/// `progs/freplace_dead_global_func.c:8`, `freplace_prog`: the `freplace`
/// program returns 0. `prog_tests/global_func_dead_code.c` sets its attach
/// target to the global functions of `chained_global_func_calls_success`
/// (`progs/verifier_global_subprogs.c`) and states `ASSERT_OK(err,
/// "skel_good_load")` for `global_good` and `ASSERT_ERR(err,
/// "skel_dead_load")` with "Subprog global_dead doesn't exist" for
/// `global_dead`, which the compiler eliminates: the kernel loads the first
/// and ends the second at its attach target.
const _: () = {
    const _: () = {
        #[inline(never)]
        fn freplace_prog(
            _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        ) -> u64 {
            0
        }

        holds!(freplace_prog => [LinuxSafe, XDP]);
    };

    const _: () = {
        #[inline(never)]
        fn freplace_prog(
            _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        ) -> u64 {
            ended()
        }

        breaks!(freplace_prog => [LinuxSafe, XDP]);
    };
};

/// `progs/test_trace_ext.c:13` and `progs/test_trace_ext_tracing.c:8` to
/// `:25`: `test_pkt_md_access_new` (`freplace/test_pkt_md_access`) stores
/// `skb->len` (0 of `struct __sk_buff`) into `ext_called`; `fentry` and
/// `fexit` on that extension store `skb->len` of their `struct sk_buff *`
/// argument (112 of the kernel `struct sk_buff`, a probe load) into
/// `fentry_called` and `fexit_called`. Each returns 0.
/// `prog_tests/trace_ext.c` states `CHECK(err, "setup", "freplace/
/// test_pkt_md_access load failed\n")` and `ASSERT_OK(err, "tracing/
/// test_pkt_md_access_new load")`: the kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn test_pkt_md_access_new(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        ext_called: &mut u64,
    ) -> u64 {
        *ext_called = load32(ptr::from_ref(skb).cast::<u8>(), 0);
        0
    }

    #[inline(never)]
    fn fentry(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        fentry_called: &mut u64,
    ) -> u64 {
        let skb = kernel_pointer::<kernel::SkBuff>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let len: u32 = btf_member(skb, field!(SkBuff, len));
        *fentry_called = u64::from(len);
        0
    }

    #[inline(never)]
    fn fexit(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        fexit_called: &mut u64,
    ) -> u64 {
        let skb = kernel_pointer::<kernel::SkBuff>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let len: u32 = btf_member(skb, field!(SkBuff, len));
        *fexit_called = u64::from(len);
        0
    }

    holds!(test_pkt_md_access_new => [LinuxSafe, XDP]);
    holds!(fentry, fexit => [LinuxSafe, XDP]);
};

/// `progs/summarization.c:8` to `:78` and `progs/summarization_freplace.c:8`
/// to `:33`: `main_changes_with_subprogs` (`?tc`) calls the global functions
/// `changes_pkt_data`, which answers `bpf_skb_pull_data(sk, 0)`, and the
/// `__weak` `does_not_change_pkt_data`, which answers 0;
/// `main_might_sleep_with_subprogs` (`?uprobe.s`) calls `might_sleep(ctx
/// __arg_ctx)`, which answers the `int` `bpf_copy_from_user(&i, 4, NULL)`
/// writes, and the `__weak` `does_not_sleep`; each returns 0. The
/// extension programs of `summarization_freplace.c` (`?freplace`) spell the
/// same four functions. `prog_tests/summarization.c` loads a main program,
/// then one extension over one of its global functions, per subtest of
/// `test_summarization_freplace` (`ARRAY_SIZE(mains)` 2 and
/// `ARRAY_SIZE(replacements)` 2, so the first two rows of each table): it
/// states `ASSERT_OK(err, "summarization__load")` for both main programs,
/// `ASSERT_OK(err, "summarization_freplace__load")` where the replaced
/// function changes packet data or the extension leaves it unchanged,
/// `ASSERT_ERR` with "Extension program changes packet data" for
/// `changes_pkt_data` over `does_not_change_pkt_data`, and `ASSERT_EQ(err,
/// -EINVAL, "err")` with "sleepable helper bpf_copy_from_user#" for
/// `might_sleep`, the sleepable call an extension program ends. Each row
/// names the load by its subtest. `main_changes`, `main_does_not_change`,
/// `main_might_sleep` and `main_does_not_sleep` stand in the last rows of
/// the tables, which the loops leave unreached, so the file states no
/// verdict on them.
const _: () = {
    #[inline(never)]
    fn changes_pkt_data(sk: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i64 {
        global();
        bpf_skb_pull_data(sk.cast::<u8>(), 0).cast_signed()
    }

    #[inline(never)]
    fn does_not_change_pkt_data(
        _sk: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> i64 {
        global();
        0
    }

    #[inline(never)]
    fn main_changes_with_subprogs(sk: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let sk = ptr::from_ref(sk);
        changes_pkt_data(sk);
        does_not_change_pkt_data(sk);
        0
    }

    #[inline(never)]
    fn might_sleep(_ctx: *const PtRegs<BPF_PROG_TYPE_KPROBE>) -> i64 {
        global();
        let mut i: i32 = 0;
        bpf_copy_from_user((&raw mut i).cast(), 4, ptr::null());
        i64::from(i)
    }

    #[inline(never)]
    fn does_not_sleep(_ctx: *const PtRegs<BPF_PROG_TYPE_KPROBE>) -> i64 {
        global();
        0
    }

    #[inline(never)]
    fn main_might_sleep_with_subprogs(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> u64 {
        sleepable();
        let ctx = ptr::from_ref(ctx);
        might_sleep(ctx);
        does_not_sleep(ctx);
        0
    }

    holds!(main_might_sleep_with_subprogs => [LinuxSafe, XDP]);
    pending!(main_changes_with_subprogs => [LinuxSafe, XDP]);

    #[inline(never)]
    fn changes_pkt_data_with_changes_pkt_data(
        sk: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        bpf_skb_pull_data(ptr::from_ref(sk).cast::<u8>(), 0)
    }

    #[inline(never)]
    fn changes_pkt_data_with_does_not_change_pkt_data(
        _sk: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn does_not_change_pkt_data_with_changes_pkt_data(
        _sk: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn does_not_change_pkt_data_with_does_not_change_pkt_data(
        _sk: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn might_sleep_with_might_sleep(
        _ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> u64 {
        let _i: i32 = 0;
        ended()
    }

    #[inline(never)]
    fn might_sleep_with_does_not_sleep(
        _ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn does_not_sleep_with_might_sleep(
        _ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> u64 {
        let _i: i32 = 0;
        ended()
    }

    #[inline(never)]
    fn does_not_sleep_with_does_not_sleep(
        _ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> u64 {
        0
    }

    holds!(
        changes_pkt_data_with_does_not_change_pkt_data,
        does_not_change_pkt_data_with_does_not_change_pkt_data,
        might_sleep_with_does_not_sleep,
        does_not_sleep_with_does_not_sleep,
        => [LinuxSafe, XDP]
    );
    pending!(changes_pkt_data_with_changes_pkt_data => [LinuxSafe, XDP]);
    breaks!(
        does_not_change_pkt_data_with_changes_pkt_data,
        might_sleep_with_might_sleep,
        does_not_sleep_with_might_sleep,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_module_attach.c:11` to `:127`, the programs on the
/// `bpf_testmod` functions and tracepoints: `handle_raw_tp` and
/// `handle_raw_tp_bare` (`raw_tp/bpf_testmod_test_read`,
/// `raw_tp/bpf_testmod_test_write_bare_tp`) store the `len` (16 of `struct
/// bpf_testmod_test_read_ctx` and `struct bpf_testmod_test_write_ctx`,
/// [`kernel::BpfTestmodTestReadCtx`] and [`kernel::BpfTestmodTestWriteCtx`])
/// their second argument points to, read through `BPF_CORE_READ`
/// (`bpf_probe_read_kernel` at `&ctx->len`), into the global `sz`;
/// `handle_raw_tp_writable_bare` (`raw_tp.w`) copies `val` (4 of the 8-byte
/// `struct bpf_testmod_test_writable_ctx`) into
/// `raw_tp_writable_bare_in_val` and stores `raw_tp_writable_bare_early_ret`
/// into `early_ret` (0) and `raw_tp_writable_bare_out_val` into `val`;
/// `handle_tp_btf` (`tp_btf`) stores `read_ctx->len`, a load of the field
/// through the trusted [`kernel::BpfTestmodTestReadCtx`] the kernel hands a
/// `tp_btf` program;
/// `handle_fentry`, `handle_fentry_manual`, `handle_fentry_explicit`,
/// `handle_fentry_explicit_manual` and `handle_fmod_ret` store their sixth
/// argument `len` into `sz`; `handle_fexit` stores `len` and the return
/// value into `sz` and `retval`; `handle_fexit_ret`
/// (`fexit/bpf_testmod_return_ptr`) reads 8 bytes at the returned `struct
/// file *` and at 256 past it through `bpf_probe_read_kernel` and loads the
/// `int` at 0 and `f_mode` (4 of `struct file` on the x86-64 kernel BTF)
/// through it, probe loads; `kprobe_multi` returns 0. Each program returns
/// 0. Each program reads its arguments from its context, the 8-byte argument
/// array of the BTF prototype it attaches to: 2 for the tracepoints
/// `bpf_testmod_test_read` and `bpf_testmod_test_write_bare` (`task`,
/// `ctx`), 6 for `bpf_testmod_test_read` (`file`, `kobj`, `bin_attr`, `buf`,
/// `off`, `len`, `len` the `size_t` at 40), 7 for its `fexit` (the `int`
/// return value at 48), and 2 for the `fexit` of `bpf_testmod_return_ptr`
/// (`arg`, and the returned `struct file *` at 8).
/// `prog_tests/module_attach.c` turns each program on through
/// `bpf_program__set_autoload` and states `ASSERT_OK(err, "module_attach
/// load")`: the kernel loads the twelve programs.
const _: () = {
    #[inline(always)]
    fn core_read_len(len: *const u8) -> u64 {
        let mut value: u64 = 0;
        bpf_probe_read_kernel((&raw mut value).cast(), 8, len);
        value
    }

    #[inline(never)]
    fn handle_raw_tp(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        sz: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let read_ctx =
            kernel_pointer::<kernel::BpfTestmodTestReadCtx>(load64(context, 8));
        *sz = low32(core_read_len(field_of(
            read_ctx,
            field!(BpfTestmodTestReadCtx, len),
        )));
        0
    }

    #[inline(never)]
    fn handle_raw_tp_bare(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        sz: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let write_ctx = kernel_pointer::<kernel::BpfTestmodTestWriteCtx>(
            load64(context, 8),
        );
        *sz = low32(core_read_len(field_of(
            write_ctx,
            field!(BpfTestmodTestWriteCtx, len),
        )));
        0
    }

    #[inline(never)]
    fn handle_raw_tp_writable_bare(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE,
        >,
        writable: &mut [u8; 8],
        raw_tp_writable_bare_in_val: &mut i32,
        raw_tp_writable_bare_early_ret: &i32,
        raw_tp_writable_bare_out_val: &i32,
    ) -> u64 {
        let writable = writable.as_mut_ptr();
        *raw_tp_writable_bare_in_val = low32(load32(writable, 4)).cast_signed();
        store8(writable, 0, u64::from(*raw_tp_writable_bare_early_ret != 0));
        store32(
            writable,
            4,
            u64::from(raw_tp_writable_bare_out_val.cast_unsigned()),
        );
        0
    }

    #[inline(never)]
    fn handle_tp_btf(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        sz: &mut u32,
    ) -> u64 {
        let read_ctx = trusted_argument::<kernel::BpfTestmodTestReadCtx>(
            ptr::from_ref(context).cast::<u8>(),
            1,
        );
        *sz = low32(read_ctx.len);
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro read_len($($name:ident: $attach:ident),+) {
        $(
            #[inline(never)]
            fn $name(
                context: &BpfRawTracepointArgs<
                    6,
                    BPF_PROG_TYPE_TRACING,
                    $attach,
                >,
                sz: &mut u32,
            ) -> u64 {
                let len = load64(ptr::from_ref(context).cast::<u8>(), 40);
                *sz = low32(len);
                0
            }
        )+
    }

    read_len!(
        handle_fentry: BPF_TRACE_FENTRY,
        handle_fentry_manual: BPF_TRACE_FENTRY,
        handle_fentry_explicit: BPF_TRACE_FENTRY,
        handle_fentry_explicit_manual: BPF_TRACE_FENTRY,
        handle_fmod_ret: BPF_MODIFY_RETURN
    );

    #[inline(never)]
    fn handle_fexit(
        context: &BpfRawTracepointArgs<
            7,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        sz: &mut u32,
        retval: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let len = load64(context, 40);
        let ret = low32(load32(context, 48)).cast_signed();
        *sz = low32(len);
        *retval = ret;
        0
    }

    #[inline(never)]
    fn handle_fexit_ret(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
    ) -> u64 {
        let ret = kernel_pointer::<kernel::File>(load64(
            ptr::from_ref(context).cast::<u8>(),
            8,
        ));
        let mut buf: i64 = 0;
        bpf_probe_read_kernel((&raw mut buf).cast(), 8, ret.cast());
        bpf_probe_read_kernel((&raw mut buf).cast(), 8, field_of(ret, 256));
        let _: i32 = btf_member(ret, 0);
        let _: i32 = btf_member(ret, field!(File, f_mode));
        0
    }

    #[inline(never)]
    fn kprobe_multi(
        _ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>,
    ) -> u64 {
        0
    }

    holds!(
        handle_raw_tp_writable_bare,
        handle_fentry,
        handle_fentry_manual,
        handle_fentry_explicit,
        handle_fentry_explicit_manual,
        handle_fmod_ret,
        kprobe_multi,
        => [LinuxSafe, XDP]
    );
    holds!(handle_fexit => [LinuxSafe, XDP]);
    holds!(handle_raw_tp, handle_raw_tp_bare, handle_tp_btf => [LinuxSafe, XDP]);
    pending!(handle_fexit_ret => [LinuxSafe, XDP]);
};

/// `progs/fentry_recursive_target.c:13` and `:22`,
/// `progs/fentry_recursive.c:12` and `progs/clone_attach_btf_id.c:9`: `test1`
/// (`fentry/bpf_testmod_fentry_test1`), `fentry_target` (`raw_tp/sys_enter`),
/// `recursive_attach` (`fentry`, its target set by the loader) and
/// `fentry_handler` (`fentry/bpf_fentry_test1`) return 0.
/// `prog_tests/recursive_attach.c` states `ASSERT_OK_PTR(target_skel,
/// "fentry_recursive_target__open_and_load")`, `ASSERT_OK(err,
/// "fentry_recursive__load")` for `recursive_attach` on `test1`
/// (`recursive_fentry`, the first link of the chain) and on `fentry_target`
/// (`fentry_attach_btf_presence`, `fentry_attach_stress`), and
/// `ASSERT_ERR(err, "fentry_recursive__load")` for `recursive_attach` on the
/// `recursive_attach` of the first link, an `fentry` program on an `fentry`
/// program the kernel ends at its attach target; `prog_tests/
/// clone_attach_btf_id.c` states `ASSERT_GE(fd1, 0, "clone_default")` for
/// the clone of `fentry_handler`: the kernel loads the first four and ends
/// the last.
const _: () = {
    #[inline(never)]
    fn test1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        _a: i32,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn fentry_target(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        _regs: *const u8,
        _id: i64,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn fentry_handler(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        _a: i32,
    ) -> u64 {
        0
    }

    holds!(test1, fentry_target, fentry_handler => [LinuxSafe, XDP]);

    const _: () = {
        #[inline(never)]
        fn recursive_attach(
            _context: &BpfRawTracepointArgs<
                1,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY,
            >,
            _a: i32,
        ) -> u64 {
            0
        }

        holds!(recursive_attach => [LinuxSafe, XDP]);
    };

    const _: () = {
        #[inline(never)]
        fn recursive_attach(
            _context: &BpfRawTracepointArgs<
                1,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY,
            >,
        ) -> u64 {
            ended()
        }

        breaks!(recursive_attach => [LinuxSafe, XDP]);
    };
};

/// `progs/recursion.c:23`, `on_delete`: the `fentry/htab_map_delete_elem`
/// program adds 1 to `pass1` where its `struct bpf_map *` argument equals
/// the map `hash1`, and to `pass2` where it equals `hash2`, deleting the
/// zeroed key from `hash2` there; it returns 0. `prog_tests/recursion.c`
/// states `ASSERT_OK_PTR(skel, "skel_open_and_load")`: the kernel loads the
/// program, which takes `map` and `key` of `htab_map_delete_elem` as its
/// context.
const _: () = {
    static HASH1: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 1, 0);

    static HASH2: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 1, 0);

    #[inline(never)]
    fn on_delete(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pass1: &mut i32,
        pass2: &mut i32,
    ) -> u64 {
        let map = kernel_pointer::<kernel::BpfMap>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let hash1 = &raw const HASH1;
        let hash2 = &raw const HASH2;
        let key: i32 = 0;
        if map == hash1.cast() {
            *pass1 = pass1.wrapping_add(1);
            return 0;
        }
        if map == hash2.cast() {
            *pass2 = pass2.wrapping_add(1);
            bpf_map_delete_elem(hash2, (&raw const key).cast());
            return 0;
        }
        0
    }

    holds!(on_delete => [LinuxSafe, XDP]);
};

/// `progs/kfree_skb.c:57` to `:153`: `trace_kfree_skb` (`tp_btf/kfree_skb`)
/// reads through its `struct sk_buff *` argument, by the CO-RE offsets of
/// the x86-64 kernel BTF (`dev` 16, `cb` 40, `len` 112, `queue_mapping` 124,
/// `__pkt_type_offset` 128, `data` 208, `users` 220; `ifindex` 224 and
/// `ifalias` 312 of `struct net_device`; `next` 0 and `func` 8 of `struct
/// callback_head`), `users`, `data`, `dev`, `cb[8]` and the `u32` at `cb +
/// 8` through the trusted `skb` (loads of the fields the kernel admits
/// inside `struct sk_buff`), `dev->ifalias->rcuhead.next` and its `func`
/// through the untrusted `dev` (probe loads), and `dev->ifindex` into the
/// zeroed frame `struct meta` (12 bytes: `ifindex` 0, `cb32_0` 4, `cb8_0`
/// 8); copies the byte at `__pkt_type_offset` (which the
/// program masks with 7 for a format argument) and the 2 bytes at `data +
/// 12` through `bpf_probe_read_kernel`; prints
/// five formats through `bpf_printk` (29, 34, 23, 39 and 20 bytes with the
/// zero byte; their arguments the kernel takes as any value); returns 0
/// where `users` differs from 1, the protocol from `bpf_htons(0x86dd)` or
/// the `ifindex` from 1, and otherwise outputs `meta` with the first 72 bytes
/// of the packet through `bpf_skb_output(skb, &perf_buf_map, (72ull << 32) |
/// BPF_F_CURRENT_CPU, &meta, 12)`. `fentry_eth_type_trans` and
/// `fexit_eth_type_trans` read `skb->len` and `dev->ifindex` and set
/// `result.fentry_test_ok` (where they are 74 and 1) or
/// `result.fexit_test_ok` (60, `bpf_htons(0x86dd)` for `protocol`, and 1).
/// Each program returns 0. `prog_tests/kfree_skb.c` states
/// `ASSERT_OK_PTR(skel, "kfree_skb_skel")` on `kfree_skb__open_and_load`: the
/// kernel loads the three programs.
const _: () = {
    static PERF_BUF_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 0, 0);

    /// A load of `size` bytes at `base + off` through a BTF pointer, the
    /// probe load the kernel translates it to.
    #[inline(always)]
    fn probe_load<T>(base: *const T, off: usize, size: u32) -> u64 {
        let mut value: u64 = 0;
        bpf_probe_read_kernel(
            (&raw mut value).cast(),
            u64::from(size),
            base.cast::<u8>().wrapping_add(off),
        );
        value
    }

    #[inline(always)]
    fn pointer(value: u64) -> *const u8 {
        ptr::with_exposed_provenance(offset(value))
    }

    #[inline(never)]
    fn trace_kfree_skb(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let perf_buf_map = &raw const PERF_BUF_MAP;
        let skb = trusted_argument::<kernel::SkBuff>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let kskb = skb.as_ptr();
        let mut meta = [0_u8; 12];
        let mut _pkt_type: u8 = 0;
        let mut pkt_data: u16 = 0;
        let users = skb.users;
        let data = pointer(skb.data);
        let dev = kernel_pointer::<kernel::NetDevice>(skb.dev);
        let ifalias: *const kernel::DevIfalias =
            pointer(probe_load(dev, field!(NetDevice, ifalias), 8)).cast();
        let ptr = probe_load(ifalias, field!(DevIfalias, rcuhead.next), 8);
        let _func = probe_load(
            pointer(ptr).cast::<kernel::CallbackHead>(),
            field!(CallbackHead, func),
            8,
        );
        let cb8 = field_of(kskb, field!(SkBuff, cb));
        let cb32 = field_of(kskb, field!(SkBuff, cb));
        store32(
            meta.as_mut_ptr(),
            0,
            probe_load(dev, field!(NetDevice, ifindex), 4),
        );
        store8(meta.as_mut_ptr(), 8, load8(cb8, 8));
        store32(meta.as_mut_ptr(), 4, load32(cb32, 8));
        bpf_probe_read_kernel(
            (&raw mut _pkt_type).cast(),
            1,
            field_of(kskb, field!(SkBuff, __pkt_type_offset)),
        );
        bpf_probe_read_kernel(
            (&raw mut pkt_data).cast(),
            2,
            data.wrapping_add(12),
        );
        bpf_trace_printk(b"rcuhead.next %llx func %llx\n\0".as_ptr(), 29);
        let _len = probe_load(kskb, field!(SkBuff, len), 4);
        bpf_trace_printk(b"skb->len %d users %d pkt_type %x\n\0".as_ptr(), 34);
        let _queue_mapping = probe_load(kskb, field!(SkBuff, queue_mapping), 2);
        bpf_trace_printk(b"skb->queue_mapping %d\n\0".as_ptr(), 23);
        bpf_trace_printk(
            b"dev->ifindex %d data %llx pkt_data %x\n\0".as_ptr(),
            39,
        );
        bpf_trace_printk(b"cb8_0:%x cb32_0:%x\n\0".as_ptr(), 20);
        if users != 1 || pkt_data != 0xdd86 || load32(meta.as_ptr(), 0) != 1 {
            return 0;
        }
        bpf_skb_output(
            kskb.cast(),
            perf_buf_map,
            (72_u64 << 32) | 0xffff_ffff,
            meta.as_ptr(),
            12,
        );
        0
    }

    #[inline(never)]
    fn fentry_eth_type_trans(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        result: &mut [bool; 2],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let skb = kernel_pointer::<kernel::SkBuff>(load64(context, 0));
        let dev = kernel_pointer::<kernel::NetDevice>(load64(context, 8));
        let len = btf_member::<_, u32>(skb, field!(SkBuff, len)).cast_signed();
        let ifindex: i32 = btf_member(dev, field!(NetDevice, ifindex));
        if len != 74 || ifindex != 1 {
            return 0;
        }
        result[0] = true;
        0
    }

    #[inline(never)]
    fn fexit_eth_type_trans(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        result: &mut [bool; 2],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let skb = kernel_pointer::<kernel::SkBuff>(load64(context, 0));
        let dev = kernel_pointer::<kernel::NetDevice>(load64(context, 8));
        let protocol = low16(load16(context, 16));
        let len = btf_member::<_, u32>(skb, field!(SkBuff, len)).cast_signed();
        let ifindex: i32 = btf_member(dev, field!(NetDevice, ifindex));
        if len != 60 || protocol != 0xdd86 || ifindex != 1 {
            return 0;
        }
        result[1] = true;
        0
    }

    holds!(fentry_eth_type_trans, fexit_eth_type_trans => [LinuxSafe, XDP]);
    pending!(trace_kfree_skb => [LinuxSafe, XDP]);
};

/// `progs/test_fill_link_info.c:23` to `:67`: `kprobe_run`, `uprobe_run`,
/// `tp_run`, `event_run`, `kmulti_run`, `umulti_run` and `tmulti_run`
/// (`kprobe`, `uprobe`, `tracepoint`, `perf_event`, `kprobe.multi`,
/// `uprobe.multi`, `fentry.multi`) return 0; the global function `unused`,
/// which only keeps the four `__kconfig` externs in the BTF, stands outside
/// every program, so the kernel leaves it unwalked.
/// `prog_tests/fill_link_info.c` states `ASSERT_OK_PTR(skel, "skel_open")`
/// on `test_fill_link_info__open_and_load`: the kernel loads the seven
/// programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro run($($name:ident: $context:ty),+) {
        $(
            #[inline(never)]
            fn $name(_ctx: &$context) -> u64 {
                0
            }
        )+

        holds!($($name),+ => [LinuxSafe, XDP]);
    }

    run!(
        kprobe_run: PtRegs<BPF_PROG_TYPE_KPROBE>,
        uprobe_run: PtRegs<BPF_PROG_TYPE_KPROBE>,
        tp_run: TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        event_run: BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        kmulti_run: PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>,
        umulti_run: PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        tmulti_run:
            BpfRawTracepointArgs<0, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY_MULTI>
    );
};

/// `progs/test_kernel_flag.c:16`, `bpf`: the `lsm.s/bpf` program returns 0
/// where its `kernel` argument stands clear or the thread id (the low half
/// of `bpf_get_current_pid_tgid()`) differs from the global
/// `monitored_tid`, and `-EINVAL` (-22) otherwise, inside the `[-4095, 0]`
/// of an `lsm` hook. Its context holds the 4 arguments of the hook (`int
/// cmd`, `union bpf_attr *attr`, `unsigned int size`, `bool kernel` at 24)
/// and the return slot. `prog_tests/kernel_flag.c` states
/// `ASSERT_OK_PTR(lsm_skel, "lsm_skel")` on `test_kernel_flag__open_and_load`:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn bpf(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Bpf,
        >,
        monitored_tid: &u32,
        pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let kernel = load8(ptr::from_ref(context).cast::<u8>(), 24) != 0;
        let tid = low32(pid_tgid & 0xFFFFFFFF);
        if !kernel || tid != *monitored_tid {
            bounded(0, -4095, 0)
        } else {
            bounded((-22_i64).cast_unsigned(), -4095, 0)
        }
    }

    holds!(bpf => [LinuxSafe, XDP]);
};

/// `progs/livepatch_trampoline.c:12` to `:30`: `fentry_cmdline` and
/// `fexit_cmdline` (`fentry/cmdline_proc_show`, `fexit/...`) return 0 for a
/// process other than `my_pid` and set `fentry_hit` or `fexit_hit`
/// otherwise. `prog_tests/livepatch_trampoline.c` states `ASSERT_OK_PTR(skel,
/// "skel_open_and_load")`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn fentry_cmdline(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        my_pid: &i32,
        fentry_hit: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        if i64::from(*my_pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *fentry_hit = 1;
        0
    }

    #[inline(never)]
    fn fexit_cmdline(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        my_pid: &i32,
        fexit_hit: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        if i64::from(*my_pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *fexit_hit = 1;
        0
    }

    holds!(fentry_cmdline, fexit_cmdline => [LinuxSafe, XDP]);
};

/// `progs/tramp_prog_detach.c:12` to `:56`: `do_sleepable` returns 0 for a
/// process other than the global `pid`, and otherwise stores
/// `bpf_ktime_get_ns()` into `ts` and copies 1 byte of user memory at
/// `fault_addr` into the frame `dst` through `bpf_copy_from_user`;
/// `do_victim` stores the time alone. `fentry_sleepable` and
/// `fexit_sleepable` (`fentry.s`, `fexit.s` on `bpf_fentry_test1`) return
/// the answer of `do_sleepable`, `fentry_victim` and `fexit_victim` that of
/// `do_victim`. `prog_tests/tramp_prog_detach.c` turns each on through
/// `bpf_program__set_autoload` and states `ASSERT_OK(err, "load")`: the
/// kernel loads the four programs. The `fentry` programs take the 1 argument
/// of `bpf_fentry_test1(int a)` as their context and the `fexit` programs
/// the argument and the return value, a context the four programs leave
/// unread.
const _: () = {
    #[inline(always)]
    fn do_sleepable(
        pid: i32,
        fault_addr: *const u8,
        ts: &mut u64,
        pid_tgid: u64,
        now: u64,
    ) -> i32 {
        let mut dst: u8 = 0;
        if pid_tgid >> 32 != i64::from(pid).cast_unsigned() {
            return 0;
        }
        *ts = now;
        bpf_copy_from_user((&raw mut dst).cast(), 1, fault_addr);
        0
    }

    #[inline(always)]
    fn do_victim(pid: i32, ts: &mut u64, pid_tgid: u64, now: u64) -> i32 {
        if pid_tgid >> 32 != i64::from(pid).cast_unsigned() {
            return 0;
        }
        *ts = now;
        0
    }

    #[inline(never)]
    fn fentry_sleepable(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        pid: &i32,
        fault_addr: &*const u8,
        ts: &mut u64,
        pid_tgid: u64,
        now: u64,
    ) -> u64 {
        sleepable();
        i64::from(do_sleepable(*pid, *fault_addr, ts, pid_tgid, now))
            .cast_unsigned()
    }

    #[inline(never)]
    fn fentry_victim(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        pid: &i32,
        ts: &mut u64,
        pid_tgid: u64,
        now: u64,
    ) -> u64 {
        i64::from(do_victim(*pid, ts, pid_tgid, now)).cast_unsigned()
    }

    #[inline(never)]
    fn fexit_sleepable(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT>,
        pid: &i32,
        fault_addr: &*const u8,
        ts: &mut u64,
        pid_tgid: u64,
        now: u64,
    ) -> u64 {
        sleepable();
        i64::from(do_sleepable(*pid, *fault_addr, ts, pid_tgid, now))
            .cast_unsigned()
    }

    #[inline(never)]
    fn fexit_victim(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT>,
        pid: &i32,
        ts: &mut u64,
        pid_tgid: u64,
        now: u64,
    ) -> u64 {
        i64::from(do_victim(*pid, ts, pid_tgid, now)).cast_unsigned()
    }

    holds!(fentry_sleepable, fentry_victim, fexit_sleepable, fexit_victim => [LinuxSafe, XDP]);
};

/// A load of `size` bytes at `base + off` through a BTF pointer the hook
/// passes, the probe load the kernel translates it to.
#[inline(always)]
fn btf_load<T>(base: *const T, off: usize, size: u32) -> u64 {
    let mut value: u64 = 0;
    bpf_probe_read_kernel(
        (&raw mut value).cast(),
        u64::from(size),
        base.cast::<u8>().wrapping_add(off),
    );
    value
}

/// The address a BTF pointer field holds, as the pointer it names.
#[inline(always)]
fn btf_pointer(value: u64) -> *const u8 {
    ptr::with_exposed_provenance(offset(value))
}

/// `progs/lsm.c:76` to `:183`: `test_int_hook` (`lsm/file_mprotect`) returns
/// its `ret` argument (which the kernel bounds to the `[-4095, 0]` of the
/// hook) where it is nonzero or where `vma->vm_mm` (`struct
/// vm_area_struct`) is null, and otherwise sets `ret` to `-EPERM` and adds 1
/// to `mprotect_count` where `vm_start` and `vm_end` enclose
/// `mm->start_stack` (`struct mm_struct`) and the pid equals
/// `monitored_pid`; `test_void_hook` (`lsm.s/bprm_committed_creds`) adds 1
/// to `bprm_count` for that pid, copies 64 bytes of user memory at
/// `bprm->vma->vm_mm->arg_start` and at `bprm->mm->arg_start` (`vma` and
/// `mm` of `struct linux_binprm`) into the frame `args`
/// through `bpf_copy_from_user`, and zeroes the 8-byte value at the key 0 of
/// `array`, `hash`, `lru_hash`, `percpu_array`, `percpu_hash`,
/// `lru_percpu_hash` and of the inner map `outer_arr` and `outer_hash` hold
/// at 0, each past its null check; `test_task_free` (`lsm/task_free`) returns
/// 0; `test_sys_setdomainname` (`fentry.s/__x64_sys_setdomainname`) copies 4
/// bytes of user memory at `di` of its `struct pt_regs *` argument into
/// the frame `buf` and adds 1 to `copy_test` where `si` (`int`) is -2
/// with an answer of 0 and `buf` 1234, or -3 or -4 with `-EFAULT` (-14). Each
/// field load reaches its field by name, a probe load. `prog_tests/test_lsm.c`
/// states `ASSERT_OK_PTR(skel, "lsm_skel_load")` on `lsm__open_and_load`: the
/// kernel loads the four programs. Each program takes the argument array of its
/// target as its context: `file_mprotect` gives `vma`, `reqprot`, `prot` and
/// the `int` return slot at 24, `bprm_committed_creds` and `task_free` (`void`
/// hooks) their one pointer, and `__x64_sys_setdomainname` its `struct pt_regs
/// *`.
const _: () = {
    static ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);
    static HASH: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 1, 0);
    static LRU_HASH: BpfMap = BpfMap::new(BPF_MAP_TYPE_LRU_HASH, 4, 8, 1, 0);
    static PERCPU_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1, 0);
    static PERCPU_HASH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_HASH, 4, 8, 1, 0);
    static LRU_PERCPU_HASH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_PERCPU_HASH, 4, 8, 1, 0);
    static OUTER_ARR: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&OUTER_ARR_INNER);
    static OUTER_ARR_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);
    static OUTER_HASH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 0, 1, 0)
            .inner(&OUTER_HASH_INNER);
    static OUTER_HASH_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);

    #[repr(C)]
    struct Maps {
        array: *const BpfMap,
        hash: *const BpfMap,
        lru_hash: *const BpfMap,
        percpu_array: *const BpfMap,
        percpu_hash: *const BpfMap,
        lru_percpu_hash: *const BpfMap,
        outer_arr: *const BpfMap,
        outer_hash: *const BpfMap,
    }

    #[inline(never)]
    fn test_int_hook(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileMprotect,
        >,
        monitored_pid: &i32,
        mprotect_count: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let vma = trusted_argument::<kernel::VmAreaStruct>(context, 0).as_ptr();
        let mut ret = low32(load32(context, 24)).cast_signed();
        let mm = kernel_pointer::<kernel::MmStruct>(btf_load(
            vma,
            field!(VmAreaStruct, vm_mm),
            8,
        ));
        if ret != 0 || mm.is_null() {
            return i64::from(ret).cast_unsigned();
        }
        let pid = low32(pid_tgid >> 32).cast_signed();
        let start_stack = btf_load(mm, field!(MmStruct, start_stack), 8);
        let is_stack = btf_load(vma, field!(VmAreaStruct, vm_start), 8)
            <= start_stack
            && btf_load(vma, field!(VmAreaStruct, vm_end), 8) >= start_stack;
        if is_stack && *monitored_pid == pid {
            *mprotect_count = mprotect_count.wrapping_add(1);
            ret = -1;
        }
        i64::from(ret).cast_unsigned()
    }

    #[inline(always)]
    fn zero_value(map: *const BpfMap, key: &u32) {
        let value = bpf_map_lookup_elem(map, ptr::from_ref(key).cast());
        if !value.is_null() {
            store64(value, 0, 0);
        }
    }

    #[inline(never)]
    fn test_void_hook(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::BprmCommittedCreds,
        >,
        monitored_pid: &i32,
        bprm_count: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr();
        let maps = &Maps {
            array: &raw const ARRAY,
            hash: &raw const HASH,
            lru_hash: &raw const LRU_HASH,
            percpu_array: &raw const PERCPU_ARRAY,
            percpu_hash: &raw const PERCPU_HASH,
            lru_percpu_hash: &raw const LRU_PERCPU_HASH,
            outer_arr: &raw const OUTER_ARR,
            outer_hash: &raw const OUTER_HASH,
        };
        let pid = low32(pid_tgid >> 32);
        let mut args = MaybeUninit::<[u8; 64]>::uninit();
        let key: u32 = 0;
        if monitored_pid.cast_unsigned() == pid {
            *bprm_count = bprm_count.wrapping_add(1);
        }
        let vma = kernel_pointer::<kernel::VmAreaStruct>(btf_load(
            bprm,
            field!(LinuxBinprm, vma),
            8,
        ));
        let vm_mm = kernel_pointer::<kernel::MmStruct>(btf_load(
            vma,
            field!(VmAreaStruct, vm_mm),
            8,
        ));
        bpf_copy_from_user(
            args.as_mut_ptr().cast(),
            64,
            btf_pointer(btf_load(vm_mm, field!(MmStruct, arg_start), 8)),
        );
        let mm = kernel_pointer::<kernel::MmStruct>(btf_load(
            bprm,
            field!(LinuxBinprm, mm),
            8,
        ));
        bpf_copy_from_user(
            args.as_mut_ptr().cast(),
            64,
            btf_pointer(btf_load(mm, field!(MmStruct, arg_start), 8)),
        );
        zero_value(maps.array, &key);
        zero_value(maps.hash, &key);
        zero_value(maps.lru_hash, &key);
        zero_value(maps.percpu_array, &key);
        zero_value(maps.percpu_hash, &key);
        zero_value(maps.lru_percpu_hash, &key);
        let inner_map =
            bpf_map_lookup_elem(maps.outer_arr, (&raw const key).cast());
        if !inner_map.is_null() {
            zero_value(inner_map.cast(), &key);
        }
        let inner_map =
            bpf_map_lookup_elem(maps.outer_hash, (&raw const key).cast());
        if !inner_map.is_null() {
            zero_value(inner_map.cast(), &key);
        }
        0
    }

    #[inline(never)]
    fn test_task_free(
        _ctx: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::TaskFree,
        >,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn test_sys_setdomainname(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        copy_test: &mut i32,
    ) -> u64 {
        sleepable();
        let regs = kernel_pointer::<kernel::PtRegs>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let ptr = btf_pointer(btf_member(regs, field!(PtRegs, di)));
        let len = low32(btf_member(regs, field!(PtRegs, si))).cast_signed();
        let mut buf: i32 = 0;
        let ret =
            bpf_copy_from_user((&raw mut buf).cast(), 4, ptr).cast_signed();
        if len == -2 && ret == 0 && buf == 1234 {
            *copy_test = copy_test.wrapping_add(1);
        }
        if len == -3 && ret == -14 {
            *copy_test = copy_test.wrapping_add(1);
        }
        if len == -4 && ret == -14 {
            *copy_test = copy_test.wrapping_add(1);
        }
        0
    }

    holds!(test_task_free => [LinuxSafe, XDP]);
    holds!(test_int_hook => [LinuxSafe, XDP]);
    pending!(test_void_hook, test_sys_setdomainname => [LinuxSafe, XDP]);
};

/// `progs/lsm_bdev.c:39` to `:96`: `bdev_setintegrity`
/// (`lsm.s/bdev_setintegrity`) copies 1 byte of user memory at null into the
/// frame `buf` through `bpf_copy_from_user`, looks up `verity_devices` (hash,
/// the 8-byte `struct verity_info`: `has_roothash` 0, `sig_valid` 1,
/// `setintegrity_cnt` 4) at `bdev->bd_dev` (`struct block_device`, a
/// probe load), inserting the zeroed frame value with `BPF_NOEXIST` (1) and
/// looking up again at null (returning 0 at a second null), sets
/// `has_roothash` for `LSM_INT_DMVERITY_ROOTHASH` (1) or `sig_valid` to
/// `value != NULL` for `LSM_INT_DMVERITY_SIG_VALID` (0), and adds 1 to
/// `setintegrity_cnt` through `__sync_fetch_and_add`; `bdev_free_security`
/// (`lsm/bdev_free_security`, a `void` hook) deletes the device;
/// `bdev_alloc_security` (`lsm.s/bdev_alloc_security`) copies the byte and
/// adds 1 to `alloc_count` the same way. The `int` programs return 0.
/// `prog_tests/lsm_bdev.c` states `ASSERT_OK_PTR(skel, "skel
/// open_and_load")`: the kernel loads the three programs. Each program takes
/// the argument array of its hook as its context, the return slot after the
/// arguments of an `int` hook: `bdev`, the `enum` `type`, `value`, `size` and
/// the return slot for `bdev_setintegrity`, `bdev` for `bdev_free_security`,
/// and `bdev` and the return slot for `bdev_alloc_security`.
const _: () = {
    static VERITY_DEVICES: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 64, 0);

    #[inline(never)]
    fn bdev_setintegrity(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::BdevSetintegrity,
        >,
    ) -> u64 {
        sleepable();
        let verity_devices = &raw const VERITY_DEVICES;
        let context = ptr::from_ref(context).cast::<u8>();
        let bdev = trusted_argument::<kernel::BlockDevice>(context, 0).as_ptr();
        let r#type = low32(load32(context, 8));
        let value = btf_pointer(load64(context, 16));
        let zero = [0_u8; 8];
        let mut buf: u8 = 0;
        bpf_copy_from_user((&raw mut buf).cast(), 1, ptr::null());
        let dev = low32(btf_load(bdev, field!(BlockDevice, bd_dev), 4));
        let mut info =
            bpf_map_lookup_elem(verity_devices, (&raw const dev).cast());
        if info.is_null() {
            bpf_map_update_elem(
                verity_devices,
                (&raw const dev).cast(),
                zero.as_ptr(),
                1,
            );
            info = bpf_map_lookup_elem(verity_devices, (&raw const dev).cast());
            if info.is_null() {
                return 0;
            }
        }
        if r#type == 1 {
            store8(info, 0, 1);
        } else if r#type == 0 {
            store8(info, 1, u64::from(!value.is_null()));
        }
        // SAFETY: the atomic adds to the 4 bytes of `setintegrity_cnt` of the
        // value, past its null check.
        unsafe { AtomicU32::from_ptr(info.wrapping_add(4).cast()) }
            .fetch_add(1, Relaxed);
        0
    }

    #[inline(never)]
    fn bdev_free_security(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::BdevFreeSecurity,
        >,
    ) -> u64 {
        let verity_devices = &raw const VERITY_DEVICES;
        let bdev = kernel_pointer::<kernel::BlockDevice>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let dev = low32(btf_load(bdev, field!(BlockDevice, bd_dev), 4));
        bpf_map_delete_elem(verity_devices, (&raw const dev).cast());
        0
    }

    #[inline(never)]
    fn bdev_alloc_security(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::BdevAllocSecurity,
        >,
        alloc_count: &mut u32,
    ) -> u64 {
        sleepable();
        let mut buf: u8 = 0;
        bpf_copy_from_user((&raw mut buf).cast(), 1, ptr::null());
        // SAFETY: the atomic adds to the 4 bytes of the global.
        unsafe { AtomicU32::from_ptr(ptr::from_mut(alloc_count)) }
            .fetch_add(1, Relaxed);
        0
    }

    holds!(bdev_alloc_security => [LinuxSafe, XDP]);
    pending!(bdev_setintegrity, bdev_free_security => [LinuxSafe, XDP]);
};

/// `progs/lsm_cgroup.c:39` to `:222`: `test_local_storage` adds 1 to the
/// 8-byte value `bpf_get_local_storage(&cgroup_storage, 0)` answers past its
/// null check; `real_create` returns 0 for `AF_PACKET` (17) with a nonzero
/// protocol, 1 for a null `sock->sk` (`struct socket`), 0 where
/// `bpf_setsockopt(sk, SOL_SOCKET, SO_PRIORITY, &prio, 4)` (1, 12, the
/// frame `prio = 123`) or the `bpf_getsockopt` of the zeroed `prio` fails or
/// reads other than 123, or where `test_local_storage` answers 0, and 1
/// otherwise; `real_bind` returns 1 for a null `sk`, a `skc_family` other
/// than `AF_PACKET` or a set `sk_kern_sock` (bit 1 of the byte that holds it
/// in `struct sock`), copies the 20-byte `struct sockaddr_ll` at `address` into
/// the zeroed frame `sa` through `bpf_probe_read_kernel`, and returns 0
/// where its `sll_protocol` (2) is nonzero or `test_local_storage` answers
/// 0, and 1 otherwise. `socket_post_create` and `socket_post_create2`
/// (`lsm_cgroup/socket_post_create`), `socket_bind` and `socket_bind2`
/// (`lsm_cgroup/socket_bind`) add 1 to their `called_*` counter and return
/// those answers; `socket_alloc` (`lsm_cgroup/sk_alloc_security`) adds 1 and
/// returns 1 where one of `CONFIG_SECURITY_SELINUX`, `CONFIG_SECURITY_SMACK`
/// and `CONFIG_SECURITY_APPARMOR` (the `__kconfig` externs, set on this
/// kernel) holds; `socket_clone` (`lsm_cgroup/inet_csk_clone`) returns 1,
/// past `bpf_setsockopt` and `bpf_getsockopt` of `prio = 234` on `newsk`,
/// `test_local_storage` and its counter; `skipcap_first` and `socket_first`
/// return 0; `skipcap_second` and `socket_second` store `bpf_get_retval()`
/// into `skipcap_retval` and `socket_retval`, run `bpf_set_retval(0)` and
/// return 1. Each program takes the argument array of its hook as its
/// context, the return slot after the arguments of an `int` hook: 6 slots
/// for `socket_post_create` (`sock`, the `int` arguments `family` at 8 and
/// `protocol` at 24), 4 for `socket_bind` (`sock`, `address`) and for
/// `sk_alloc_security` (`family` at 8), 2 for the `void` hook
/// `inet_csk_clone` (`newsk`) and for `inode_xattr_skipcap`, 5 for
/// `socket_create`. Each program returns inside the `[0, 1]` of an
/// `lsm_cgroup` hook ([`bounded`]); each field load reaches its field by
/// name, a probe load. `prog_tests/lsm_cgroup.c` states
/// `ASSERT_OK_PTR(skel, "open_and_load")` on `lsm_cgroup__open_and_load`:
/// the kernel loads the ten programs.
const _: () = {
    static CGROUP_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGROUP_STORAGE, 8, 8, 0, 0);

    const CONFIG_SECURITY_SELINUX: bool = true;
    const CONFIG_SECURITY_SMACK: bool = true;
    const CONFIG_SECURITY_APPARMOR: bool = true;

    #[inline(always)]
    fn test_local_storage() -> i32 {
        let val = bpf_get_local_storage(&raw const CGROUP_STORAGE, 0);
        if val.is_null() {
            return 0;
        }
        store64(val, 0, load64(val, 0).wrapping_add(1));
        1
    }

    #[inline(always)]
    fn real_create(
        sock: Trusted<'_, kernel::Socket>,
        family: i32,
        protocol: i32,
    ) -> i32 {
        let mut prio: i32 = 123;
        if family == 17 && protocol != 0 {
            return 0;
        }
        let sk = kernel_pointer::<kernel::Sock>(sock.sk).cast::<u8>();
        if sk.is_null() {
            return 1;
        }
        if bpf_setsockopt(sk, 1, 12, (&raw const prio).cast(), 4).cast_signed()
            != 0
        {
            return 0;
        }
        prio = 0;
        if bpf_getsockopt(sk, 1, 12, (&raw mut prio).cast(), 4).cast_signed()
            != 0
        {
            return 0;
        }
        if prio != 123 {
            return 0;
        }
        if test_local_storage() == 0 {
            return 0;
        }
        1
    }

    #[inline(always)]
    fn real_bind(sock: Trusted<'_, kernel::Socket>, address: *const u8) -> i32 {
        let mut sa = [0_u8; 20];
        let sk = kernel_pointer::<kernel::Sock>(sock.sk);
        if sk.is_null() {
            return 1;
        }
        if btf_load(sk, field!(Sock, __sk_common.skc_family), 2) != 17 {
            return 1;
        }
        if (btf_load(sk, field!(Sock, sk_kern_sock), 1) >> 1) & 1 != 0 {
            return 1;
        }
        bpf_probe_read_kernel(sa.as_mut_ptr(), 20, address);
        if load16(sa.as_ptr(), 2) != 0 {
            return 0;
        }
        if test_local_storage() == 0 {
            return 0;
        }
        1
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro create($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(
                context: &BpfRawTracepointArgs<
                    6,
                    BPF_PROG_TYPE_LSM,
                    BPF_LSM_CGROUP,
                    lsm::SocketPostCreate,
                >,
                called: &mut i32,
            ) -> u64 {
                let context = ptr::from_ref(context).cast::<u8>();
                let sock = trusted_argument::<kernel::Socket>(context, 0);
                let family = low32(load32(context, 8)).cast_signed();
                let protocol = low32(load32(context, 24)).cast_signed();
                *called = called.wrapping_add(1);
                let ret = real_create(sock, family, protocol);
                bounded(i64::from(ret).cast_unsigned(), 0, 1)
            }
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro bind($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(
                context: &BpfRawTracepointArgs<
                    4,
                    BPF_PROG_TYPE_LSM,
                    BPF_LSM_CGROUP,
                    lsm::SocketBind,
                >,
                called: &mut i32,
            ) -> u64 {
                let context = ptr::from_ref(context).cast::<u8>();
                let sock = trusted_argument::<kernel::Socket>(context, 0);
                let address =
                    trusted_argument::<kernel::Sockaddr>(context, 1).as_ptr().cast::<u8>();
                *called = called.wrapping_add(1);
                let ret = real_bind(sock, address);
                bounded(i64::from(ret).cast_unsigned(), 0, 1)
            }
        )+
    }

    create!(socket_post_create, socket_post_create2);
    bind!(socket_bind, socket_bind2);

    #[inline(never)]
    fn socket_alloc(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_CGROUP,
            lsm::SkAllocSecurity,
        >,
        called_socket_alloc: &mut i32,
    ) -> u64 {
        let family =
            low32(load32(ptr::from_ref(context).cast::<u8>(), 8)).cast_signed();
        *called_socket_alloc = called_socket_alloc.wrapping_add(1);
        if CONFIG_SECURITY_SELINUX
            || CONFIG_SECURITY_SMACK
            || CONFIG_SECURITY_APPARMOR
        {
            return bounded(1, 0, 1);
        }
        if family == 1 {
            return bounded(0, 0, 1);
        }
        if test_local_storage() == 0 {
            return bounded(0, 0, 1);
        }
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn socket_clone(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_CGROUP,
            lsm::InetCskClone,
        >,
        called_socket_clone: &mut i32,
    ) -> u64 {
        let newsk = trusted_argument::<kernel::Sock>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr()
        .cast::<u8>();
        let mut prio: i32 = 234;
        if newsk.is_null() {
            return bounded(1, 0, 1);
        }
        if bpf_setsockopt(newsk, 1, 12, (&raw const prio).cast(), 4)
            .cast_signed()
            != 0
        {
            return bounded(1, 0, 1);
        }
        prio = 0;
        if bpf_getsockopt(newsk, 1, 12, (&raw mut prio).cast(), 4).cast_signed()
            != 0
        {
            return bounded(1, 0, 1);
        }
        if prio != 234 {
            return bounded(1, 0, 1);
        }
        if test_local_storage() == 0 {
            return bounded(1, 0, 1);
        }
        *called_socket_clone = called_socket_clone.wrapping_add(1);
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn skipcap_first(
        _ctx: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_CGROUP,
            lsm::InodeXattrSkipcap,
        >,
    ) -> u64 {
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn skipcap_second(
        _ctx: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_CGROUP,
            lsm::InodeXattrSkipcap,
        >,
        skipcap_retval: &mut i32,
    ) -> u64 {
        *skipcap_retval = low32(bpf_get_retval()).cast_signed();
        bpf_set_retval(0);
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn socket_first(
        _ctx: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_CGROUP,
            lsm::SocketCreate,
        >,
    ) -> u64 {
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn socket_second(
        _ctx: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_CGROUP,
            lsm::SocketCreate,
        >,
        socket_retval: &mut i32,
    ) -> u64 {
        *socket_retval = low32(bpf_get_retval()).cast_signed();
        bpf_set_retval(0);
        bounded(1, 0, 1)
    }

    holds!(
        skipcap_first,
        skipcap_second,
        socket_first,
        socket_second,
        => [LinuxSafe, XDP]
    );
    holds!(socket_alloc => [LinuxSafe, XDP]);
    holds!(socket_post_create, socket_bind => [LinuxSafe, XDP]);
    pending!(socket_post_create2, socket_bind2, socket_clone => [LinuxSafe, XDP]);
};

/// `progs/ima.c:30` to `:103`: `ima_test_common(file)` takes, for the pid
/// of the global `monitored_pid`, the 8-byte hash
/// `bpf_ima_inode_hash(file->f_inode, &ima_hash, 8)` (`f_inode` of
/// `struct file`) writes, or `bpf_ima_file_hash(file, ...)` where
/// `use_ima_file_hash` holds, returns at an answer below 0 or a zero hash,
/// and otherwise reserves 8 bytes of `ringbuf`, stores the hash and submits
/// them past the null check; `ima_test_deny` answers `-EPERM` for that pid
/// where `test_deny` holds and 0 otherwise. `bprm_committed_creds`
/// (`lsm.s/bprm_committed_creds`, a `void` hook) runs `ima_test_common` on
/// `bprm->file` (`struct linux_binprm`); `bprm_creds_for_exec`
/// (`lsm.s`) does so where `enable_bprm_creds_for_exec` holds and returns 0;
/// `kernel_read_file` (`lsm.s`) returns 0 unless `enable_kernel_read_file`
/// and `contents` hold and `id` is `READING_POLICY` (5), then returns the
/// negative answer of `ima_test_deny` or runs `ima_test_common` and returns
/// 0, inside the `[-4095, 0]` of the hook. Each field load reaches its field
/// by name, a probe load. Each program takes the
/// argument array of its hook as its context: `bprm` alone for the `void`
/// hook `bprm_committed_creds`, `bprm` and the return slot for
/// `bprm_creds_for_exec`, and `file`, the `enum kernel_read_file_id id` at 8,
/// the `bool contents` at 16 and the return slot for `kernel_read_file`.
/// `prog_tests/test_ima.c`
/// states `CHECK(!skel, "skel_load", "skeleton failed\n")` on
/// `ima__open_and_load`: the kernel loads the three programs.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[repr(C)]
    struct Bss {
        monitored_pid: u32,
        use_ima_file_hash: bool,
        enable_bprm_creds_for_exec: bool,
        enable_kernel_read_file: bool,
        test_deny: bool,
    }

    #[inline(always)]
    fn ima_test_common(file: *const kernel::File, bss: &Bss, pid_tgid: u64) {
        let mut ima_hash: u64 = 0;
        let pid = low32(pid_tgid >> 32);
        if pid == bss.monitored_pid {
            let ret = if bss.use_ima_file_hash {
                low32(
                    bpf_ima_file_hash(
                        file.cast(),
                        (&raw mut ima_hash).cast(),
                        8,
                    )
                    .cast_signed()
                    .cast_unsigned(),
                )
            } else {
                let f_inode =
                    btf_pointer(btf_load(file, field!(File, f_inode), 8));
                low32(
                    bpf_ima_inode_hash(f_inode, (&raw mut ima_hash).cast(), 8)
                        .cast_signed()
                        .cast_unsigned(),
                )
            };
            if ret.cast_signed() < 0 || ima_hash == 0 {
                return;
            }
            let sample = bpf_ringbuf_reserve(&raw const RINGBUF, 8, 0);
            if sample.is_null() {
                return;
            }
            store64(sample, 0, ima_hash);
            bpf_ringbuf_submit(sample, 0);
        }
    }

    #[inline(always)]
    fn ima_test_deny(bss: &Bss, pid_tgid: u64) -> i32 {
        let pid = low32(pid_tgid >> 32);
        if pid == bss.monitored_pid && bss.test_deny {
            return -1;
        }
        0
    }

    #[inline(never)]
    fn bprm_committed_creds(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::BprmCommittedCreds,
        >,
        bss: &Bss,
        pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr();
        ima_test_common(
            kernel_pointer(btf_load(bprm, field!(LinuxBinprm, file), 8)),
            bss,
            pid_tgid,
        );
        0
    }

    #[inline(never)]
    fn bprm_creds_for_exec(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::BprmCredsForExec,
        >,
        bss: &Bss,
        pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr();
        if !bss.enable_bprm_creds_for_exec {
            return bounded(0, -4095, 0);
        }
        ima_test_common(
            kernel_pointer(btf_load(bprm, field!(LinuxBinprm, file), 8)),
            bss,
            pid_tgid,
        );
        bounded(0, -4095, 0)
    }

    #[inline(never)]
    fn kernel_read_file(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::KernelReadFile,
        >,
        bss: &Bss,
        deny_pid_tgid: u64,
        pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        let file = trusted_argument::<kernel::File>(context, 0).as_ptr();
        let id = low32(load32(context, 8));
        let contents = load8(context, 16) != 0;
        if !bss.enable_kernel_read_file {
            return bounded(0, -4095, 0);
        }
        if !contents {
            return bounded(0, -4095, 0);
        }
        if id != 5 {
            return bounded(0, -4095, 0);
        }
        let ret = ima_test_deny(bss, deny_pid_tgid);
        if ret < 0 {
            return bounded32(i64::from(ret).cast_unsigned(), -4095, 0);
        }
        ima_test_common(file, bss, pid_tgid);
        bounded(0, -4095, 0)
    }

    pending!(
        bprm_committed_creds,
        bprm_creds_for_exec,
        kernel_read_file,
        => [LinuxSafe, XDP]
    );
};

/// `progs/bprm_opts.c:20`, `secure_exec`: the `lsm/bprm_creds_for_exec`
/// program takes the `int` storage of `secure_exec_task_map` (a task storage
/// map) for `bpf_get_current_task_btf()` with
/// `BPF_LOCAL_STORAGE_GET_F_CREATE` (1), and runs `bpf_bprm_opts_set(bprm,
/// BPF_F_BPRM_SECUREEXEC)` (1) where it stands non-null and nonzero; it
/// returns 0. `prog_tests/test_bprm_opts.c` states `CHECK(!skel,
/// "skel_load", "skeleton failed\n")` on `bprm_opts__open_and_load`: the
/// kernel loads the program. The program takes the argument array of
/// `bprm_creds_for_exec` as its context, `bprm` and the return slot.
const _: () = {
    static SECURE_EXEC_TASK_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 4, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn secure_exec(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::BprmCredsForExec,
        >,
    ) -> u64 {
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr()
        .cast::<u8>();
        let secure_exec_task_map = &raw const SECURE_EXEC_TASK_MAP;
        let secureexec = bpf_task_storage_get(
            secure_exec_task_map,
            bpf_get_current_task_btf(),
            ptr::null_mut(),
            1,
        );
        if !secureexec.is_null() && load32(secureexec, 0) != 0 {
            bpf_bprm_opts_set(bprm, 1);
        }
        bounded(0, -4095, 0)
    }

    pending!(secure_exec => [LinuxSafe, XDP]);
};

/// `progs/test_deny_namespace.c:16`, `test_userns_create`: the
/// `lsm.s/userns_create` program reads `cred->cap_effective` (`struct cred`,
/// a probe load), returns 0 where its `ret` argument is nonzero or where bit
/// 21 (`CAP_SYS_ADMIN`) of the capabilities stands set, and `-EPERM`
/// otherwise, inside the `[-4095, 0]` of the hook. The program takes the
/// argument array of `userns_create` as its context, `cred` and the `int`
/// return slot at 8.
/// `prog_tests/deny_namespace.c` states `ASSERT_OK_PTR(skel, "skel load")`
/// on `test_deny_namespace__open_and_load`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn test_userns_create(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::UsernsCreate,
        >,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        let cred = trusted_argument::<kernel::Cred>(context, 0).as_ptr();
        let ret = low32(load32(context, 8)).cast_signed();
        let caps = btf_load(cred, field!(Cred, cap_effective), 8);
        let cap_mask: u64 = 1 << 21;
        if ret != 0 {
            return bounded(0, -4095, 0);
        }
        if caps & cap_mask != 0 {
            return bounded(0, -4095, 0);
        }
        bounded((-1_i64).cast_unsigned(), -4095, 0)
    }

    pending!(test_userns_create => [LinuxSafe, XDP]);
};

/// `progs/test_helper_restricted.c:31` to `:123`: `timer_work` takes the
/// value of `timers` (an array, the 16-byte `struct bpf_timer` at 0) at the
/// `const int key = 0` and, past its null check, runs `bpf_timer_init(&t,
/// &timers, CLOCK_MONOTONIC)` (1), `bpf_timer_set_callback(&t, timer_cb)`
/// (`timer_cb` returns 0), `bpf_timer_start(&t, 10E9, 0)` and
/// `bpf_timer_cancel(&t)`; `spin_lock_work` takes the value of `locks` (the
/// 4-byte `struct bpf_spin_lock`) and runs `bpf_spin_lock` and
/// `bpf_spin_unlock` on it past its null check. `raw_tp_timer`,
/// `tp_timer`, `kprobe_timer` and `perf_event_timer` run `timer_work`, and
/// `raw_tp_spin_lock`, `tp_spin_lock`, `kprobe_spin_lock` and
/// `perf_event_spin_lock` run `spin_lock_work`, from `raw_tp`, `tp`,
/// `kprobe` and `perf_event` programs, each returning 0.
/// `prog_tests/helper_restricted.c` turns every program on through
/// `bpf_program__set_autoload` and states `ASSERT_ERR(err,
/// "load_should_fail")` on the object: `check_map_prog_compatibility` of
/// `kernel/bpf/verifier.c` ends a tracing program on a map that holds a
/// `struct bpf_spin_lock` ("tracing progs cannot use bpf_spin_lock yet"),
/// and keeps no such limit on a `struct bpf_timer`, so the kernel loads the
/// four timer programs and ends the four spin lock programs, which read as
/// [`ended`] where they reach the lock.
const _: () = {
    /// `struct timer` (`progs/test_helper_restricted.c`, 16 bytes): `t` 0.
    #[repr(C)]
    struct Timer {
        t: BpfTimer,
    }

    /// `struct lock` (`progs/test_helper_restricted.c`, 4 bytes): `l` 0.
    #[repr(C)]
    struct Lock {
        l: BpfSpinLock,
    }

    static TIMERS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<Timer>();
    static LOCKS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0).value::<Lock>();

    #[inline(never)]
    extern "C" fn timer_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        0
    }

    #[inline(always)]
    fn timer_work() {
        let timers = &raw const TIMERS;
        let key: i32 = 0;
        let timer = bpf_map_lookup_elem(timers, (&raw const key).cast());
        if !timer.is_null() {
            bpf_timer_init(timer, timers, 1);
            bpf_timer_set_callback(timer, timer_cb);
            bpf_timer_start(timer, 10_000_000_000, 0);
            bpf_timer_cancel(timer);
        }
    }

    #[inline(always)]
    fn spin_lock_work() {
        let locks = &raw const LOCKS;
        let key: i32 = 0;
        let lock = bpf_map_lookup_elem(locks, (&raw const key).cast());
        if !lock.is_null() {
            ended();
        }
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro timer($($name:ident: $context:ty),+) {
        $(
            #[inline(never)]
            fn $name(_ctx: &$context) -> u64 {
                timer_work();
                0
            }
        )+

        pending!($($name),+ => [LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro spin_lock($($name:ident: $context:ty),+) {
        $(
            #[inline(never)]
            fn $name(_ctx: &$context) -> u64 {
                spin_lock_work();
                0
            }
        )+

        breaks!($($name),+ => [LinuxSafe, XDP]);
    }

    timer!(
        raw_tp_timer: BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        tp_timer: TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        kprobe_timer: PtRegs<BPF_PROG_TYPE_KPROBE>,
        perf_event_timer: BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>
    );
    spin_lock!(
        raw_tp_spin_lock: BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        tp_spin_lock: TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        kprobe_spin_lock: PtRegs<BPF_PROG_TYPE_KPROBE>,
        perf_event_spin_lock: BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>
    );
};

/// `progs/trigger_bench.c:15` to `:190`: `inc_counter` adds 1 to the `long`
/// of `hits[cpu & CPU_MASK]` (`CPU_MASK` 255, 256 counters of 128 bytes, the
/// `__sync_add_and_fetch` whose answer the program drops) for the processor
/// `bpf_get_smp_processor_id()` answers; `do_stacktrace` returns where the
/// `.rodata` `stacktrace` stands 0 and otherwise writes the stack into the
/// 1024-byte value of `stack_heap` through `bpf_get_stack` past its null
/// check; `handle` runs both. `bench_trigger_uprobe`,
/// `bench_trigger_uprobe_multi` and `bench_trigger_usdt` run `inc_counter`;
/// `trigger_kernel_count` runs `inc_counter` and `bpf_get_numa_node_id()`
/// `batch_iters` times, `trigger_driver` the helper alone and
/// `trigger_driver_kfunc` the kfunc `bpf_modify_return_test_tp(0)`;
/// `bench_trigger_kprobe`, `bench_trigger_kretprobe`,
/// `bench_trigger_kprobe_multi`, `bench_trigger_kretprobe_multi`,
/// `bench_trigger_fentry`, `bench_trigger_fexit`, `bench_trigger_tp` and
/// `bench_trigger_rawtp` run `handle`; `bench_kprobe_multi_empty` and
/// `bench_kretprobe_multi_empty` return 0; `bench_trigger_fmodret` runs
/// `handle` and returns -22. The others return 0. `benchs/bench_trigger.c`
/// turns each benchmark's program on through `bpf_program__set_autoload`,
/// writes the `.rodata` `batch_iters` (100 by default, up to
/// `MAX_TRIG_BATCH_ITERS` 1000) and `stacktrace` (0 by default) and calls
/// `exit(1)` past a failing `trigger_bench__load`: the kernel loads the
/// seventeen programs under the default setting.
const _: () = {
    use core::sync::atomic::AtomicI64;

    const STACKTRACE: i32 = 0;
    const BATCH_ITERS: i32 = 100;

    #[inline(always)]
    fn inc_counter(hits: &mut [[i64; 16]; 256]) {
        let cpu = low32(bpf_get_smp_processor_id()).cast_signed();
        let slot =
            &raw mut hits[offset(u64::from((cpu & 255).cast_unsigned()))][0];
        // SAFETY: the atomic adds to the 8 bytes of `value` of the counter.
        unsafe { AtomicI64::from_ptr(slot) }.fetch_add(1, Relaxed);
    }

    #[inline(always)]
    fn do_stacktrace<C>(ctx: *const C, stack_heap: Option<&mut [u8; 1024]>) {
        if STACKTRACE == 0 {
            return;
        }
        let _key: u32 = 0;
        if let Some(ptr) = stack_heap {
            bpf_get_stack(ctx.cast(), ptr.as_mut_ptr(), 1024, 0);
        }
    }

    #[inline(always)]
    fn handle<C>(
        ctx: *const C,
        hits: &mut [[i64; 16]; 256],
        stack_heap: Option<&mut [u8; 1024]>,
    ) {
        inc_counter(hits);
        do_stacktrace(ctx, stack_heap);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro counted($($name:ident: $context:ty),+) {
        $(
            #[inline(never)]
            fn $name(_ctx: &$context, hits: &mut [[i64; 16]; 256]) -> u64 {
                inc_counter(hits);
                0
            }
        )+

        pending!($($name),+ => [LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro handled($($name:ident: $r0:literal, $context:ty;)+) {
        $(
            #[inline(never)]
            fn $name(
                ctx: &$context,
                hits: &mut [[i64; 16]; 256],
                stack_heap: Option<&mut [u8; 1024]>,
            ) -> u64 {
                handle(core::ptr::from_ref(ctx), hits, stack_heap);
                i64::from($r0).cast_unsigned()
            }
        )+

        pending!($($name),+ => [LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro empty($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(_ctx: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>) -> u64 {
                0
            }
        )+

        holds!($($name),+ => [LinuxSafe, XDP]);
    }

    counted!(
        bench_trigger_uprobe: PtRegs<BPF_PROG_TYPE_KPROBE>,
        bench_trigger_uprobe_multi: PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI>,
        bench_trigger_usdt: PtRegs<BPF_PROG_TYPE_KPROBE>
    );
    handled! {
        bench_trigger_kprobe: 0, PtRegs<BPF_PROG_TYPE_KPROBE>;
        bench_trigger_kretprobe: 0, PtRegs<BPF_PROG_TYPE_KPROBE>;
        bench_trigger_kprobe_multi: 0, PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>;
        bench_trigger_kretprobe_multi: 0, PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>;
        bench_trigger_fentry: 0,
            BpfRawTracepointArgs<5, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>;
        bench_trigger_fexit: 0,
            BpfRawTracepointArgs<6, BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT>;
        bench_trigger_fmodret: -22,
            BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_MODIFY_RETURN>;
        bench_trigger_tp: 0, TraceEntry<BPF_PROG_TYPE_TRACEPOINT>;
        bench_trigger_rawtp: 0,
            BpfRawTracepointArgs<1, BPF_PROG_TYPE_RAW_TRACEPOINT>;
    }
    empty!(bench_kprobe_multi_empty, bench_kretprobe_multi_empty);

    #[inline(never)]
    fn trigger_kernel_count(
        _ctx: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        hits: &mut [[i64; 16]; 256],
    ) -> u64 {
        let mut i: i32 = 0;
        while i < BATCH_ITERS {
            inc_counter(hits);
            bpf_get_numa_node_id();
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn trigger_driver(
        _ctx: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut i: i32 = 0;
        while i < BATCH_ITERS {
            bpf_get_numa_node_id();
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn trigger_driver_kfunc(
        _ctx: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut i: i32 = 0;
        while i < BATCH_ITERS {
            bpf_modify_return_test_tp(0);
            i += 1;
        }
        0
    }

    holds!(trigger_driver, trigger_driver_kfunc => [LinuxSafe, XDP]);
    pending!(trigger_kernel_count => [LinuxSafe, XDP]);
};

/// `progs/bpf_mod_race.c:42` to `:100`, `progs/ksym_race.c:9` and
/// `progs/kfunc_call_race.c:8`: `check_thread_id` compares the `tgid` of
/// `bpf_get_current_task_btf()` with the `tgid` of the `.rodata` struct
/// `bpf_mod_race_config`, which the loader writes before the load (`tgid`
/// its pid, `inject_error` -4242, `fault_addr` an `mmap` address, the pid
/// and the address arguments of the body); `widen_race`
/// (`fmod_ret.s/bpf_fentry_test1`) returns 0 for another thread, and
/// otherwise sets `bpf_blocking` to 1, copies 1 byte of user memory at
/// `fault_addr` into the frame `dst` through `bpf_copy_from_user` and returns
/// `inject_error`; `fexit_init_module` (`fexit/do_init_module`) sets
/// `bpf_blocking` to 2 for the thread; `fexit_module_get`
/// (`fexit/btf_try_get_module`) stores `!!mod` into `res_try_get_module`;
/// both return 0. `ksym_fail` (`tc`) returns the `int` the per-CPU module
/// ksym `bpf_testmod_ksym_percpu` holds through `bpf_this_cpu_ptr`, and
/// `kfunc_call_fail` (`tc`) calls the module kfunc
/// `bpf_testmod_test_mod_kfunc(0)` and returns 0. `prog_tests/bpf_mod_race.c`
/// states `ASSERT_OK(bpf_mod_race__load(skel), "bpf_mod___load")`, and,
/// while `widen_race` holds the `__init` function of `bpf_testmod` blocked
/// (`MODULE_STATE_COMING`), `ASSERT_EQ(skel_fail, NULL, ...)` with `ENXIO`
/// for `ksym_race__open_and_load` and `kfunc_call_race__open_and_load`: the
/// kernel loads the three programs and ends the other two at the module
/// BTF the verifier finds unavailable, before it walks them.
const _: () = {
    const INJECT_ERROR: i32 = -4242;

    #[inline(always)]
    fn check_thread_id(tgid: i32) -> bool {
        let task = bpf_get_current_task_btf();
        task.tgid == tgid
    }

    #[inline(never)]
    fn widen_race(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_MODIFY_RETURN,
        >,
        _a: i32,
        _ret: i32,
        tgid: i32,
        fault_addr: *const u8,
        bpf_blocking: &mut i32,
    ) -> u64 {
        sleepable();
        let mut dst: u8 = 0;
        if !check_thread_id(tgid) {
            return 0;
        }
        *bpf_blocking = 1;
        bpf_copy_from_user((&raw mut dst).cast(), 1, fault_addr);
        i64::from(INJECT_ERROR).cast_unsigned()
    }

    #[inline(never)]
    fn fexit_init_module(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        _mod: *const u8,
        _ret: i32,
        tgid: i32,
        bpf_blocking: &mut i32,
    ) -> u64 {
        if !check_thread_id(tgid) {
            return 0;
        }
        *bpf_blocking = 2;
        0
    }

    #[inline(never)]
    fn fexit_module_get(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        _btf: *const u8,
        module: *const u8,
        res_try_get_module: &mut i32,
    ) -> u64 {
        *res_try_get_module = i32::from(!module.is_null());
        0
    }

    #[inline(never)]
    fn ksym_fail(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn kfunc_call_fail(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        ended()
    }

    holds!(widen_race, fexit_init_module => [LinuxSafe, XDP]);
    holds!(fexit_module_get => [LinuxSafe, XDP]);
    breaks!(ksym_fail, kfunc_call_fail => [LinuxSafe, XDP]);
};

/// `progs/test_subprogs_extable.c:15` to `:51`:
/// `handle_fexit_ret_subprogs`, `handle_fexit_ret_subprogs2` and
/// `handle_fexit_ret_subprogs3` (`fexit/bpf_testmod_return_ptr`) load the
/// `int` at 0 and `f_mode` through the returned `struct file *` (probe
/// loads), run `bpf_for_each_map_elem(&test_array, test_cb, NULL, 0)` over
/// the 8-entry array whose callback returns 1, add 1 to the global
/// `triggered` and return 0. Each takes the `int arg` and the return slot
/// of `bpf_testmod_return_ptr` as its context. `prog_tests/subprogs_extable.c`
/// states `ASSERT_OK_PTR(skel, "skel_open_and_load")`: the kernel loads the
/// three programs.
const _: () = {
    #[inline(never)]
    extern "C" fn test_cb(
        _map: *const BpfMap,
        _key: *const u8,
        _val: *mut u8,
        _data: *mut u8,
    ) -> i64 {
        bounded(1, 0, 1).cast_signed()
    }

    static TEST_ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 8, 0);

    #[rustc_macro_transparency = "semiopaque"]
    macro extable($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(
                context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT>,
                triggered: &mut u32,
            ) -> u64 {
                let test_array = &raw const TEST_ARRAY;
                let ret = kernel_pointer::<kernel::File>(load64(
                    ptr::from_ref(context).cast::<u8>(),
                    8,
                ));
                let _: i32 = btf_member(ret, 0);
                let _: i32 = btf_member(ret, field!(File, f_mode));
                bpf_for_each_map_elem(test_array, test_cb, ptr::null_mut(), 0);
                *triggered = triggered.wrapping_add(1);
                0
            }
        )+

        pending!($($name),+ => [LinuxSafe, XDP]);
    }

    extable!(
        handle_fexit_ret_subprogs,
        handle_fexit_ret_subprogs2,
        handle_fexit_ret_subprogs3
    );
};

/// `progs/test_d_path.c:22` to `:88`: `prog_stat`
/// (`fentry/security_inode_getattr`) and `prog_close` (`fentry/filp_close`)
/// set `called_stat` or `called_close`, return 0 for a process other than
/// `my_pid` or where `cnt_stat` or `cnt_close` reaches `MAX_FILES` (7), and
/// otherwise write the path of `path` or of `&file->f_path` into the
/// 128-byte `paths_stat[cnt]` or `paths_close[cnt]` through `bpf_d_path`,
/// store the answer into `rets_stat[cnt]` or `rets_close[cnt]` and add 1 to
/// the count; `prog_fallocate` (`fentry/vfs_fallocate`) writes the path of
/// `&file->f_path` into the zeroed 128-byte frame `path_fallocate` and sets
/// `path_match_fallocate` where the answer stands at 0 and above and the
/// first byte nonzero. Each returns 0. Each program takes the argument array
/// of its target as its context: the 1 argument of
/// `security_inode_getattr(const struct path *path)`, the 2 of
/// `filp_close(struct file *filp, fl_owner_t id)` and the 4 of
/// `vfs_fallocate(struct file *file, int mode, loff_t offset, loff_t len)`;
/// `&file->f_path` stands 64 bytes past the file (`f_path` of `struct file`
/// on the x86-64 kernel BTF). The `.bss` globals read as the fields of one
/// `#[repr(C)]` struct. `prog_tests/d_path.c` states
/// `ASSERT_OK_PTR(*skel, ...)` on `test_d_path__open_and_load`: the kernel
/// loads the three programs.
const _: () = {
    #[repr(C)]
    struct Bss {
        my_pid: i32,
        cnt_stat: u32,
        cnt_close: u32,
        paths_stat: [[u8; 128]; 7],
        paths_close: [[u8; 128]; 7],
        rets_stat: [i32; 7],
        rets_close: [i32; 7],
        called_stat: i32,
        called_close: i32,
        path_match_fallocate: i32,
    }

    #[inline(never)]
    fn prog_stat(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        bss: &mut Bss,
        pid_tgid: u64,
    ) -> u64 {
        let path = btf_pointer(load64(ptr::from_ref(context).cast::<u8>(), 0));
        let pid = low32(pid_tgid >> 32).cast_signed();
        let cnt = bss.cnt_stat;
        bss.called_stat = 1;
        if pid != bss.my_pid {
            return 0;
        }
        if cnt >= 7 {
            return 0;
        }
        let index = offset(u64::from(cnt));
        let ret = bpf_d_path(path, bss.paths_stat[index].as_mut_ptr(), 128)
            .cast_signed();
        bss.rets_stat[index] = low32(ret.cast_unsigned()).cast_signed();
        bss.cnt_stat = bss.cnt_stat.wrapping_add(1);
        0
    }

    #[inline(never)]
    fn prog_close(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        bss: &mut Bss,
        pid_tgid: u64,
    ) -> u64 {
        let file = btf_pointer(load64(ptr::from_ref(context).cast::<u8>(), 0));
        let f_path = file.wrapping_add(64);
        let pid = low32(pid_tgid >> 32).cast_signed();
        let cnt = bss.cnt_close;
        bss.called_close = 1;
        if pid != bss.my_pid {
            return 0;
        }
        if cnt >= 7 {
            return 0;
        }
        let index = offset(u64::from(cnt));
        let ret = bpf_d_path(f_path, bss.paths_close[index].as_mut_ptr(), 128)
            .cast_signed();
        bss.rets_close[index] = low32(ret.cast_unsigned()).cast_signed();
        bss.cnt_close = bss.cnt_close.wrapping_add(1);
        0
    }

    #[inline(never)]
    fn prog_fallocate(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        bss: &mut Bss,
        pid_tgid: u64,
    ) -> u64 {
        let file = btf_pointer(load64(ptr::from_ref(context).cast::<u8>(), 0));
        let f_path = file.wrapping_add(64);
        let pid = low32(pid_tgid >> 32).cast_signed();
        let mut path_fallocate = [0_u8; 128];
        if pid != bss.my_pid {
            return 0;
        }
        let ret = low32(
            bpf_d_path(f_path, path_fallocate.as_mut_ptr(), 128)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        if ret < 0 {
            return 0;
        }
        if path_fallocate[0] == 0 {
            return 0;
        }
        bss.path_match_fallocate = 1;
        0
    }

    pending!(prog_stat, prog_close, prog_fallocate => [LinuxSafe, XDP]);
};

/// `progs/security_bpf_map.c:37` to `:69`: `fmod_bpf_map`
/// (`fmod_ret/security_bpf_map`) returns 0 where the `u32` value of
/// `prot_status_map` at 0 stands null or zero, `-EPERM` (-1) where its `struct
/// bpf_map *` argument equals `prot_map` and `fmode` carries `FMODE_WRITE`
/// (2), and 0 otherwise; `fentry_dummy1` (`fentry/bpf_fentry_test1`) writes
/// `a` and `a + 1` at the key 0 of `prot_map` and `not_prot_map` with
/// `BPF_ANY` and returns 0. `prog_tests/bpftool_maps_access.c` states
/// `ASSERT_OK_PTR(skel, "open and load skeleton")` on
/// `security_bpf_map__open_and_load`: the kernel loads both programs.
const _: () = {
    static PROT_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 3, 0);
    static NOT_PROT_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 3, 0);

    #[inline(never)]
    fn fmod_bpf_map(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_MODIFY_RETURN,
        >,
        status: Option<&[u8; 4]>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let map = kernel_pointer::<kernel::BpfMap>(load64(ctx, 0)).cast::<u8>();
        let fmode = low32(load32(ctx, 8)).cast_signed();
        let prot_map = &raw const PROT_MAP;
        let _key: u32 = 0;
        let Some(status) = status else {
            return 0;
        };
        if load32(status.as_ptr(), 0) == 0 {
            return 0;
        }
        if map == prot_map.cast() && fmode & 2 != 0 {
            return (-1_i64).cast_unsigned();
        }
        0
    }

    #[inline(never)]
    fn fentry_dummy1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        a: i32,
    ) -> u64 {
        let prot_map = &raw const PROT_MAP;
        let not_prot_map = &raw const NOT_PROT_MAP;
        let key: u32 = 0;
        let val1 = a.cast_unsigned();
        let val2 = a.wrapping_add(1).cast_unsigned();
        bpf_map_update_elem(
            prot_map,
            (&raw const key).cast(),
            (&raw const val1).cast(),
            0,
        );
        bpf_map_update_elem(
            not_prot_map,
            (&raw const key).cast(),
            (&raw const val2).cast(),
            0,
        );
        0
    }

    holds!(fentry_dummy1 => [LinuxSafe, XDP]);
    holds!(fmod_bpf_map => [LinuxSafe, XDP]);
};

/// `progs/ksock_lsm.c:15` to `:66` with `progs/ksock_common.h`: `ksock_setup`
/// (`syscall`) creates a kernel socket through `bpf_ksock_create` from the
/// zeroed 4-byte `struct bpf_ksock_create_opts` (`AF_INET` 2, `SOCK_DGRAM`
/// 2, `IPPROTO_UDP` 17), returning `err` at null; connects it through
/// `bpf_ksock_connect` to the zeroed 28-byte `union bpf_ksock_addr` holding
/// `AF_INET`, `bpf_htons(remote_port)` and `ipv4_remote` (0, 2, 4),
/// releasing it and returning the error where the connect fails; and swaps
/// it into the kptr `ctx` (0) of the value of `__ksock_ctx_map` through
/// `ksock_ctx_insert` (`bpf_kptr_xchg`, releasing the socket at a null value
/// and the old one where it stands non-null, answering `-ENOENT` (-2) and
/// `-EEXIST` (-17)), returning a failure other than `-EEXIST` and 0
/// otherwise. `ksock_socket_bind` (`lsm.s/socket_bind`) returns its `ret`
/// argument where it is nonzero or where the pid differs from `target_pid`;
/// otherwise it takes the socket `ksock_ctx_get` acquires (`bpf_ksock_acquire`
/// of the kptr inside `bpf_rcu_read_lock`), stores `-ENOENT` into `send_ret`
/// at null, and otherwise stores the answer of `bpf_ksock_send(ks,
/// send_data, 32)` and releases the socket; it returns `ret`, the `int`
/// return slot at 24 past the 3 arguments of `socket_bind(struct socket
/// *sock, struct sockaddr *address, int addrlen)` in its context.
/// `__ksock_ctx_map` is an array of 1 entry of a 4-byte key and the 8-byte
/// `struct __ksock_ctx_value`.
/// `prog_tests/ksock.c` states `ASSERT_OK_PTR(skel, "skel open_and_load")` on
/// `ksock_lsm__open_and_load`: the kernel loads both programs.
const _: () = {
    /// `struct __ksock_ctx_value` (`progs/ksock_common.h`, 8 bytes): `ctx` 0.
    #[repr(C)]
    struct KsockCtxValue {
        ctx: Kptr<kernel::BpfKsock>,
    }

    static __KSOCK_CTX_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0).value::<KsockCtxValue>();

    #[inline(always)]
    fn ksock_ctx_value_lookup() -> *mut u8 {
        let ksock_ctx_map = &raw const __KSOCK_CTX_MAP;
        let key: u32 = 0;
        bpf_map_lookup_elem(ksock_ctx_map, (&raw const key).cast())
    }

    #[inline(always)]
    fn ksock_ctx_get() -> Option<Referenced<'static, kernel::BpfKsock>> {
        let mut ks = None;
        let v = ksock_ctx_value_lookup();
        if v.is_null() {
            return None;
        }
        bpf_rcu_read_lock();
        let tmp = load_kptr(v, 0);
        if !tmp.is_null() {
            ks = bpf_ksock_acquire(kernel_object(
                tmp.cast::<kernel::BpfKsock>(),
            ));
        }
        bpf_rcu_read_unlock();
        ks
    }

    #[inline(always)]
    fn ksock_ctx_insert(ctx: Referenced<'static, kernel::BpfKsock>) -> i32 {
        let v = ksock_ctx_value_lookup();
        if v.is_null() {
            bpf_ksock_release(ctx);
            return -2;
        }
        let old = bpf_kptr_xchg(member!(v, KsockCtxValue, ctx), Some(ctx));
        if let Some(old) = old {
            bpf_ksock_release(old);
            return -17;
        }
        0
    }

    #[inline(never)]
    fn ksock_setup(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        ipv4_remote: &u32,
        remote_port: &u16,
    ) -> u64 {
        sleepable();
        let mut create_opts = [0_u8; 4];
        let mut addr = [0_u8; 28];
        let mut err: i32 = 0;
        create_opts[0] = 2;
        create_opts[1] = 2;
        create_opts[2] = 17;
        let Some(ks) = bpf_ksock_create(create_opts.as_ptr(), 4, &raw mut err)
        else {
            return i64::from(err).cast_unsigned();
        };
        store16(addr.as_mut_ptr(), 0, 2);
        store16(addr.as_mut_ptr(), 2, u64::from(remote_port.swap_bytes()));
        store32(addr.as_mut_ptr(), 4, u64::from(*ipv4_remote));
        err = low32(bpf_ksock_connect(&ks, addr.as_ptr(), 28)).cast_signed();
        if err != 0 {
            bpf_ksock_release(ks);
            return i64::from(err).cast_unsigned();
        }
        err = ksock_ctx_insert(ks);
        if err != 0 && err != -17 {
            return i64::from(err).cast_unsigned();
        }
        0
    }

    #[inline(never)]
    fn ksock_socket_bind(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::SocketBind,
        >,
        send_data: &[u8; 32],
        target_pid: &i32,
        send_ret: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let ret = low32(load32(ptr::from_ref(context).cast::<u8>(), 24))
            .cast_signed();
        let pid = low32(pid_tgid >> 32);
        if ret != 0 || pid != target_pid.cast_unsigned() {
            return i64::from(ret).cast_unsigned();
        }
        let Some(ks) = ksock_ctx_get() else {
            *send_ret = -2;
            return i64::from(ret).cast_unsigned();
        };
        *send_ret =
            low32(bpf_ksock_send(&ks, send_data.as_ptr(), 32)).cast_signed();
        bpf_ksock_release(ks);
        i64::from(ret).cast_unsigned()
    }

    pending!(ksock_setup, ksock_socket_bind => [LinuxSafe, XDP]);
};

/// `progs/test_sk_storage_tracing.c:30` to `:111`:
/// `trace_inet_sock_set_state` (`tp_btf/inet_sock_set_state`) returns 0 for
/// `newstate` `BPF_TCP_CLOSE` (7), and otherwise takes the 24-byte `struct
/// sk_stg` storage of `sk_stg_map` for `sk` with
/// `BPF_SK_STORAGE_GET_F_CREATE` (1), stores `newstate` into
/// `last_notclose_state` (4) past its null check and deletes the storage of
/// `del_sk_stg_map`; `set_task_info(sk)` takes the storage the same way,
/// stores the low half of `bpf_get_current_pid_tgid()` into `pid` (0) and
/// copies the 16-byte `comm` of the task `bpf_get_current_task()` answers
/// (`struct task_struct`, through `bpf_core_read_str`, the probe string
/// read) into `comm` (8) and into the
/// global `task_comm`; `trace_inet_csk_listen_start` and `trace_tcp_connect`
/// (`fentry`) run it for `sk`, `inet_csk_accept` (`fexit`) for the returned
/// `accepted_sk`; `tcp_retransmit_synack` and `tcp_bad_csum` (`tp_btf`) take
/// the storage without creating it for `sk` and `req->sk` (`struct
/// request_sock`), and for `skb->sk` (`struct sk_buff`). Each returns
/// 0. `prog_tests/sk_storage_tracing.c` states `ASSERT_OK_PTR(skel,
/// "test_sk_storage_tracing")`: the kernel loads the six programs. Each
/// program takes the argument array of its target as its context:
/// `inet_sock_set_state` gives `sk`, `oldstate` and `newstate` (16),
/// `inet_csk_listen_start` and `tcp_connect` their `sk`, `inet_csk_accept`
/// `sk`, `arg` and the returned socket (16), `tcp_retransmit_synack` `sk`
/// and `req`, and `tcp_bad_csum` its `skb`.
const _: () = {
    static SK_STG_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 24, 0, BPF_F_NO_PREALLOC);
    static DEL_SK_STG_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 4, 0, BPF_F_NO_PREALLOC);

    #[inline(always)]
    fn set_task_info(
        sk: *const kernel::Sock,
        task_comm: &mut [u8; 16],
        pid_tgid: u64,
    ) {
        let stg = bpf_sk_storage_get(
            &raw const SK_STG_MAP,
            sk.cast(),
            ptr::null_mut(),
            1,
        );
        if stg.is_null() {
            return;
        }
        store32(stg, 0, pid_tgid);
        let task = kernel_pointer::<kernel::TaskStruct>(bpf_get_current_task());
        bpf_probe_read_kernel_str(
            stg.wrapping_add(8),
            16,
            field_of(task, field!(TaskStruct, comm)),
        );
        bpf_probe_read_kernel_str(
            task_comm.as_mut_ptr(),
            16,
            field_of(task, field!(TaskStruct, comm)),
        );
    }

    #[inline(never)]
    fn trace_inet_sock_set_state(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::Sock>(context, 0).as_ptr();
        let newstate = low32(load32(context, 16)).cast_signed();
        let sk_stg_map = &raw const SK_STG_MAP;
        let del_sk_stg_map = &raw const DEL_SK_STG_MAP;
        if newstate == 7 {
            return 0;
        }
        let stg = bpf_sk_storage_get(sk_stg_map, sk.cast(), ptr::null_mut(), 1);
        if stg.is_null() {
            return 0;
        }
        store32(stg, 4, u64::from(newstate.cast_unsigned()));
        bpf_sk_storage_delete(del_sk_stg_map, sk.cast());
        0
    }

    #[inline(never)]
    fn trace_inet_csk_listen_start(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        task_comm: &mut [u8; 16],
        pid_tgid: u64,
    ) -> u64 {
        let sk = kernel_pointer::<kernel::Sock>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        set_task_info(sk, task_comm, pid_tgid);
        0
    }

    #[inline(never)]
    fn trace_tcp_connect(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        task_comm: &mut [u8; 16],
        pid_tgid: u64,
    ) -> u64 {
        let sk = kernel_pointer::<kernel::Sock>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        set_task_info(sk, task_comm, pid_tgid);
        0
    }

    #[inline(never)]
    fn inet_csk_accept(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        task_comm: &mut [u8; 16],
        pid_tgid: u64,
    ) -> u64 {
        let accepted_sk = kernel_pointer::<kernel::Sock>(load64(
            ptr::from_ref(context).cast::<u8>(),
            16,
        ));
        set_task_info(accepted_sk, task_comm, pid_tgid);
        0
    }

    #[inline(never)]
    fn tcp_retransmit_synack(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let sk_stg_map = &raw const SK_STG_MAP;
        let context = ptr::from_ref(context).cast::<u8>();
        let sk = trusted_argument::<kernel::Sock>(context, 0).as_ptr();
        let req = trusted_argument::<kernel::RequestSock>(context, 1).as_ptr();
        bpf_sk_storage_get(sk_stg_map, sk.cast(), ptr::null_mut(), 0);
        bpf_sk_storage_get(
            sk_stg_map,
            kernel_pointer(btf_load(req, field!(RequestSock, sk), 8)),
            ptr::null_mut(),
            0,
        );
        0
    }

    #[inline(never)]
    fn tcp_bad_csum(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let sk_stg_map = &raw const SK_STG_MAP;
        let skb = trusted_argument::<kernel::SkBuff>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr();
        bpf_sk_storage_get(
            sk_stg_map,
            kernel_pointer(btf_load(skb, field!(SkBuff, sk), 8)),
            ptr::null_mut(),
            0,
        );
        0
    }

    pending!(
        trace_inet_sock_set_state,
        trace_inet_csk_listen_start,
        trace_tcp_connect,
        inet_csk_accept,
        tcp_retransmit_synack,
        tcp_bad_csum,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_tcp_estats.c:40` to `:257`, `_dummy_tracepoint`: a
/// `tp/dummy/tracepoint` program over the mocked structs of the source
/// (`struct sock_common`: `skc_family` 0, `skc_daddr` 8, `skc_dport` 16,
/// `skc_v6_daddr` 20, `skc_v6_rcv_saddr` 36; `struct inet_sock`:
/// `inet_saddr` 56, `inet_sport` 60) that returns 0 for a null `arg->sock`
/// (8 of `struct dummy_tracepoint_args`) and otherwise records a 64-byte
/// `struct tcp_estats_basic_event` into `ev_record_map` (`BPF_MAP_TYPE_HASH` of
/// 1024) at the key `bpf_get_prandom_u32()`: the zeroed event takes `magic`
/// `TCP_ESTATS_MAGIC` (0xBAADBEEF, 16), `ts` `bpf_ktime_get_ns()` (8),
/// `event_type` `TCP_ESTATS_TX_RESET` (8, at 20), and the packed connection
/// id at 24 takes the ports (`localport` 60, `remport` 62) and, for an
/// `AF_INET6` (10) family, the address type 2 and the sixteen bytes of each
/// IPv6 address, or the address type 1 and the four bytes of each IPv4
/// address (`localaddress` 28, `remaddress` 44), each byte, port and family
/// read through `bpf_probe_read_kernel` (`_(P)`). `prog_tests/tcp_estats.c`
/// states `ASSERT_OK(err, "")` on `bpf_prog_test_load` as
/// `BPF_PROG_TYPE_TRACEPOINT`: the kernel loads the program.
const _: () = {
    static EV_RECORD_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 64, 1024, 0);

    #[inline(always)]
    fn unaligned_u32_set(ev: &mut [u8; 64], to: usize, from: *const u8) {
        let mut i = 0;
        while i < 4 {
            ev[to + i] = low8(btf_load(from, i, 1));
            i += 1;
        }
    }

    #[inline(never)]
    fn _dummy_tracepoint(arg: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>) -> u64 {
        let sock =
            kernel_pointer::<u8>(load64(ptr::from_ref(arg).cast::<u8>(), 8));
        let ev_record_map = &raw const EV_RECORD_MAP;
        if sock.is_null() {
            return 0;
        }
        let sk = sock;
        let key = low32(bpf_get_prandom_u32());
        let mut ev = [0_u8; 64];
        let event = ev.as_mut_ptr();
        store32(event, 16, 0xBAADBEEF);
        store64(event, 8, bpf_ktime_get_ns());
        store32(event, 20, 8);
        store16(event, 24 + 36, btf_load(sk, 60, 2));
        store16(event, 24 + 38, btf_load(sk, 16, 2));
        if btf_load(sk, 0, 2) == 10 {
            store32(event, 24, 2);
            let mut word = 0;
            while word < 4 {
                unaligned_u32_set(
                    &mut ev,
                    28 + 4 * word,
                    sk.wrapping_add(36 + 4 * word),
                );
                unaligned_u32_set(
                    &mut ev,
                    44 + 4 * word,
                    sk.wrapping_add(20 + 4 * word),
                );
                word += 1;
            }
        } else {
            store32(event, 24, 1);
            unaligned_u32_set(&mut ev, 28, sk.wrapping_add(56));
            unaligned_u32_set(&mut ev, 44, sk.wrapping_add(8));
        }
        bpf_map_update_elem(
            ev_record_map,
            (&raw const key).cast(),
            ev.as_ptr(),
            0,
        );
        0
    }

    holds!(_dummy_tracepoint => [LinuxSafe, XDP]);
};

/// `tools/testing/selftests/net/af_unix/scm_rights_denial_lsm.bpf.c:24` to
/// `:36`, `scm_rights_deny`: an `lsm/file_receive` program that takes the
/// tgid from `bpf_get_current_pid_tgid() >> 32`, loads `file->f_inode->i_ino`
/// (`f_inode` of `struct file`, `i_ino` of `struct inode`, both read
/// through `preserve_access_index`, each by name), looks the inode number up in
/// the `BPF_MAP_TYPE_HASH` `denied_inodes` (16 `__u64` keys of `__u32` values)
/// and returns `-EPERM` (-1) where the value stands non-null and equals the
/// tgid, 0 otherwise. `scm_rights_denial_lsm.c` states
/// `ASSERT_EQ(0, bpf_object__load(self->obj))` and attaches the program
/// through `bpf_program__attach_lsm`: the kernel loads the program, which
/// takes `file` and the `int` return slot of `file_receive` as its context.
const _: () = {
    static DENIED_INODES: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 4, 16, 0);

    #[inline(never)]
    fn scm_rights_deny(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileReceive,
        >,
        pid_tgid: u64,
    ) -> u64 {
        let denied_inodes = &raw const DENIED_INODES;
        let file = trusted_argument::<kernel::File>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr();
        let tgid = low32(pid_tgid >> 32);
        let f_inode = kernel_pointer::<kernel::Inode>(btf_load(
            file,
            field!(File, f_inode),
            8,
        ));
        let ino = btf_load(f_inode, field!(Inode, i_ino), 8);
        let owner = bpf_map_lookup_elem(denied_inodes, (&raw const ino).cast());
        if !owner.is_null() && low32(load32(owner, 0)) == tgid {
            return (-1_i64).cast_unsigned();
        }
        0
    }

    pending!(scm_rights_deny => [LinuxSafe, XDP]);
};
