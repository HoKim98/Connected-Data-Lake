//! Kfuncs: the kernel functions a program calls through BTF, which the
//! kernel admits for the program types and the loader capabilities that
//! register them, checks argument by argument against the BTF of their
//! prototype (trusted, RCU or referenced pointers of the named type,
//! nonnull where the parameter carries no `__nullable`, constant strings,
//! memory and its size), and whose acquired references the program releases
//! once on every path.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_kfunc_prog_types.c`: `task_kfunc_raw_tp`,
//!   `task_kfunc_syscall`, `task_kfunc_tracepoint`, `task_kfunc_perf_event`,
//!   `cgrp_kfunc_raw_tp`, `cgrp_kfunc_syscall`, `cgrp_kfunc_tracepoint`,
//!   `cgrp_kfunc_perf_event`, `cpumask_kfunc_raw_tp`, `cpumask_kfunc_syscall`,
//!   `cpumask_kfunc_tracepoint`, `cpumask_kfunc_perf_event`.
//! - `progs/verifier_kfunc_perfmon.c`: `rdonly_cast_noperfmon`,
//!   `probe_read_kernel_dynptr_noperfmon`, `stream_vprintk_noperfmon`,
//!   `get_kmem_cache_noperfmon`, `arg_untrusted_read_noperfmon`.
//! - `progs/crypto_basic.c`: `crypto_release`, `crypto_acquire`.
//! - `progs/kfunc_implicit_args.c`: `test_kfunc_implicit_arg`,
//!   `test_kfunc_implicit_arg_impl_illegal`, `test_kfunc_implicit_arg_legacy`,
//!   `test_kfunc_implicit_arg_legacy_impl`.
//! - `progs/sock_destroy_prog_fail.c`: `trace_tcp_destroy_sock`.
//! - `progs/unsupported_ops.c`: `unsupported_ops`.
//! - `progs/cgrp_kfunc_failure.c`: `cgrp_kfunc_acquire_untrusted`,
//!   `cgrp_kfunc_acquire_no_null_check`, `cgrp_kfunc_acquire_fp`,
//!   `cgrp_kfunc_acquire_unsafe_kretprobe`,
//!   `cgrp_kfunc_acquire_trusted_walked`, `cgrp_kfunc_acquire_null`,
//!   `cgrp_kfunc_acquire_unreleased`, `cgrp_kfunc_xchg_unreleased`,
//!   `cgrp_kfunc_rcu_get_release`, `cgrp_kfunc_release_untrusted`,
//!   `cgrp_kfunc_release_fp`, `cgrp_kfunc_release_null`,
//!   `cgrp_kfunc_release_unacquired`.
//! - `progs/task_kfunc_failure.c`: `task_kfunc_acquire_untrusted`,
//!   `task_kfunc_acquire_fp`, `task_kfunc_acquire_unsafe_kretprobe`,
//!   `task_kfunc_acquire_unsafe_kretprobe_rcu`, `task_kfunc_acquire_null`,
//!   `task_kfunc_acquire_unreleased`, `task_kfunc_xchg_unreleased`,
//!   `task_kfunc_acquire_release_no_null_check`,
//!   `task_kfunc_release_untrusted`, `task_kfunc_release_fp`,
//!   `task_kfunc_release_null`, `task_kfunc_release_unacquired`,
//!   `task_kfunc_obj_drop_with_kptr`, `task_kfunc_obj_drop_nmi_with_kptr`,
//!   `task_kfunc_from_pid_no_null_check`, `task_kfunc_from_vpid_no_null_check`,
//!   `task_kfunc_from_lsm_task_free`, `task_access_comm1` to
//!   `task_access_comm4`, `task_kfunc_release_in_map`,
//!   `task_kfunc_acquire_after_final_spin_unlock`,
//!   `task_kfunc_acquire_after_preempt_enable`,
//!   `task_kfunc_acquire_after_irq_restore`.
//! - `progs/cpumask_failure.c`: `test_alloc_no_release`,
//!   `test_alloc_double_release`, `test_acquire_wrong_cpumask`,
//!   `test_mutate_cpumask`, `test_insert_remove_no_release`,
//!   `test_cpumask_null`, `test_global_mask_out_of_rcu`,
//!   `test_global_mask_no_null_check`, `test_global_mask_rcu_no_null_check`,
//!   `test_invalid_nested_array`, `test_populate_invalid_destination`,
//!   `test_populate_invalid_source`, `test_populate_borrowed_destination`.
//! - `progs/test_bpf_nf_fail.c`: `alloc_release`, `insert_insert`,
//!   `lookup_insert`, `write_not_allowlisted_field`,
//!   `set_timeout_after_insert`, `set_status_after_insert`,
//!   `change_timeout_after_alloc`, `change_status_after_alloc`,
//!   `lookup_null_bpf_tuple`, `lookup_null_bpf_opts`,
//!   `xdp_lookup_null_bpf_tuple`, `xdp_lookup_null_bpf_opts`.
//! - `progs/cgroup_read_xattr.c`: `trusted_cgroup_ptr_sleepable`,
//!   `trusted_cgroup_ptr_non_sleepable`, `use_css_iter_non_sleepable`,
//!   `use_css_iter_sleepable_missing_rcu_lock`,
//!   `use_css_iter_sleepable_with_rcu_lock`, `use_bpf_cgroup_ancestor`,
//!   `cgroup_skb`.
//! - `progs/sock_read_xattr.c`: `trusted_sock_ptr_sleepable`,
//!   `trusted_sock_ptr_non_sleepable`, `read_sock_xattr`.
//! - `progs/string_kfuncs_success.c`: the 48 `__test` programs,
//!   `test_strcmp_eq` to `test_strncasestr_empty`.
//! - `progs/stream.c`: `stream_exhaust`, `stream_cond_break`,
//!   `stream_deadlock`, `stream_syscall`, `stream_arena_write_fault`,
//!   `stream_arena_read_fault`, `stream_arena_load_acquire_fault`,
//!   `stream_arena_xchg_fault`, `stream_arena_cmpxchg_fault`,
//!   `stream_arena_subprog_fault`, `stream_arena_callback_fault`,
//!   `stream_print_stack_kfunc`, `stream_print_stack_invalid_id`,
//!   `stream_print_kfuncs_locked`.
//! - `progs/stream_fail.c`: `stream_vprintk_null_arg`,
//!   `stream_vprintk_scalar_arg`, `stream_vprintk_string_arg`.
//! - `progs/mem_rdonly_untrusted.c`: `btf_id_to_ptr_mem`, `ldx_is_ok_bad_addr`,
//!   `ldx_is_ok_good_addr`, `offset_not_tracked`, `stx_not_ok`,
//!   `atomic_not_ok`, `atomic_rmw_not_ok`, `kfunc_param_not_ok`,
//!   `helper_param_not_ok`, `mixed_mem_type`,
//!   `mixed_mem_untrusted_btf_id_type`, `mixed_mem_btf_id_type`,
//!   `mixed_rdonly_mem_btf_id_type`, `mixed_mem_mem_type`,
//!   `mixed_map_value_mem_type`, `mixed_stack_mem_type`, `diff_size_access`,
//!   `misaligned_access`, `null_check`, `ldx_is_ok_commuted_addr`.
//! - `progs/test_wakeup_source.c`: `iterate_wakeupsources`.
//! - `progs/wakeup_source_fail.c`: `wakeup_source_lock_no_unlock`,
//!   `wakeup_source_access_lock_fields`, `wakeup_source_unlock_no_lock`,
//!   `wakeup_source_unlock_null`, `wakeup_source_unsafe_dereference`.
//! - `progs/kfunc_call_fail.c`, `progs/kfunc_call_test.c`,
//!   `progs/kfunc_call_test_subprog.c`, `progs/kfunc_call_destructive.c`, with
//!   the verdicts the `kfunc_tests[]` table and the "subprog" and "destructive"
//!   paths of `prog_tests/kfunc_call.c` state: `kfunc_syscall_test_fail`,
//!   `kfunc_syscall_test_null_fail`, `kfunc_call_test_get_mem_fail_rdonly`,
//!   `kfunc_call_test_get_mem_fail_use_after_free`,
//!   `kfunc_call_test_get_mem_fail_oob`,
//!   `kfunc_call_test_get_mem_fail_zero_size`,
//!   `kfunc_call_test_get_mem_fail_oversized`,
//!   `kfunc_call_test_get_mem_fail_not_const`,
//!   `kfunc_call_test_mem_acquire_fail`,
//!   `kfunc_call_test_pointer_arg_type_mismatch`,
//!   `kfunc_call_test_spin_lock_unsafe`, `kfunc_call_test_spin_lock_safe`,
//!   `kfunc_call_test1`, `kfunc_call_test2`, `kfunc_call_test4`,
//!   `kfunc_call_test5`, `kfunc_call_test5_asm`, `kfunc_call_test_ref_btf_id`,
//!   `kfunc_call_test_get_mem`, `kfunc_syscall_test`,
//!   `kfunc_syscall_test_null`, `kfunc_call_test_static_unused_arg`,
//!   `kfunc_call_ctx`, `kfunc_call_test_pass`; `kfunc_call_test1` of the
//!   subprog object; and `kfunc_destructive_test` under its two loads.
//! - `progs/string_kfuncs_failure1.c`, which `RUN_TESTS` of
//!   `prog_tests/string_kfuncs.c` loads with its `__retval` annotations: the 24
//!   `test_*_null*`, 24 `test_*_user_ptr*` and 24 `test_*_pagefault*` programs,
//!   `test_strcmp_null1` to `test_strncasestr_pagefault2`.
//! - `progs/string_kfuncs_failure2.c`, with the verdict
//!   `prog_tests/string_kfuncs.c` states on
//!   `string_kfuncs_failure2__open_and_load`: the 17 `test_*_too_long`
//!   programs, `test_strcmp_too_long` to `test_strncasestr_too_long`.
//! - `progs/cgrp_ls_negative.c` and `progs/cgrp_ls_sleepable.c`, with the
//!   verdicts `prog_tests/cgrp_local_storage.c` states on their loads:
//!   `on_enter`; `cgroup_iter`, `cgrp1_no_rcu_lock`, `no_rcu_lock`,
//!   `yes_rcu_lock`, `fexit_update`.
//! - `progs/cpumask_success.c`, with the verdict `prog_tests/cpumask.c` states
//!   on `cpumask_success__load` for each row of `cpumask_success_testcases`:
//!   `test_alloc_free_cpumask`, `test_set_clear_cpu`, `test_setall_clear_cpu`,
//!   `test_first_firstzero_cpu`, `test_firstand_nocpu`,
//!   `test_test_and_set_clear`, `test_and_or_xor`, `test_intersects_subset`,
//!   `test_copy_any_anyand`, `test_insert_leave`, `test_insert_remove_release`,
//!   `test_global_mask_rcu`, `test_global_mask_array_one_rcu`,
//!   `test_global_mask_array_rcu`, `test_global_mask_array_l2_rcu`,
//!   `test_global_mask_nested_rcu`, `test_global_mask_nested_deep_rcu`,
//!   `test_global_mask_nested_deep_array_rcu`, `test_cpumask_weight`,
//!   `test_refcount_null_tracking`, `test_populate_reject_small_mask`,
//!   `test_populate_reject_unaligned`, `test_populate`.
//! - `progs/task_kfunc_success.c`, with the verdict `prog_tests/task_kfunc.c`
//!   states on `task_kfunc_success__load`: `test_task_kfunc_flavor_relo`,
//!   `test_task_kfunc_flavor_relo_not_found`,
//!   `test_task_acquire_release_argument`, `test_task_acquire_release_current`,
//!   `test_task_acquire_leave_in_map`, `test_task_xchg_release`,
//!   `test_task_map_acquire_release`, `test_task_current_acquire_release`,
//!   `test_task_from_pid_arg`, `test_task_from_pid_current`,
//!   `test_task_from_pid_invalid`, `task_kfunc_acquire_trusted_walked`, the
//!   eight `task_kfunc_acquire_after_*` programs,
//!   `test_task_from_vpid_current`, `test_task_from_vpid_invalid`.
//! - `progs/cgrp_kfunc_success.c`, with the verdict `prog_tests/cgrp_kfunc.c`
//!   states on `cgrp_kfunc_success__load`:
//!   `test_cgrp_acquire_release_argument`, `test_cgrp_acquire_leave_in_map`,
//!   `test_cgrp_xchg_release`, `test_cgrp_get_release`,
//!   `test_cgrp_get_ancestors`, `test_cgrp_from_id`, `test_cgrp_from_id_ns`.
//! - `progs/kfunc_module_order.c`, with the verdict
//!   `prog_tests/kfunc_module_order.c` states on its `__open_and_load`:
//!   `call_kfunc_xy`, `call_kfunc_yx`.
//! - `progs/crypto_sanity.c` with `progs/crypto_common.h`, with the verdict
//!   `prog_tests/crypto_sanity.c` states on its `__open_and_load`:
//!   `skb_crypto_setup`, `decrypt_sanity`, `encrypt_sanity`.
//! - `progs/crypto_bench.c` with `progs/crypto_common.h`, with the verdict
//!   `benchs/bench_bpf_crypto.c` states on `crypto_bench__load`:
//!   `crypto_setup`, `crypto_encrypt`, `crypto_decrypt`.
//! - `progs/kfunc_implicit_args_tracing.c`, with the verdict
//!   `prog_tests/kfunc_implicit_args_tracing.c` states:
//!   `trace_implicit_arg_fentry`, `trace_implicit_arg_fexit`,
//!   `trigger_implicit_arg`.
//! - `progs/sock_destroy_prog.c`, with the verdict `prog_tests/sock_destroy.c`
//!   states: `sock_connect`, `iter_tcp6_client`, `iter_tcp6_server`,
//!   `iter_tcp6_timewait`, `iter_udp6_client`, `iter_udp6_server`.
//! - `progs/test_bpf_nf.c`, with the verdict `prog_tests/bpf_nf.c` states on
//!   `test_bpf_nf__open_and_load`: `nf_xdp_ct_test`, `nf_skb_ct_test`.
//! - `progs/read_cgroupfs_xattr.c`, with the verdict
//!   `prog_tests/cgroup_xattr.c` states: `test_file_open`.
//! - `progs/test_get_xattr.c`, `progs/test_set_remove_xattr.c` and
//!   `progs/test_fsverity.c`, with the verdicts `prog_tests/fs_kfuncs.c`
//!   states: `test_file_open`, `test_inode_getxattr`; `test_inode_getxattr`,
//!   `test_inode_setxattr`; `test_file_open`.
//! - `progs/test_sig_in_xattr.c` and `progs/test_verify_pkcs7_sig.c` with
//!   `progs/err.h`, with the verdicts `prog_tests/verify_pkcs7_sig.c` states:
//!   `test_file_open`; `bpf`.
//! - `progs/test_lookup_key.c`, with the verdict `prog_tests/lookup_key.c`
//!   states: `bpf`.
//! - `progs/test_task_under_cgroup.c`, with the verdict
//!   `prog_tests/task_under_cgroup.c` states: `tp_btf_run`, `lsm_run`.
//! - `progs/test_cgroup1_hierarchy.c`, with the verdict
//!   `prog_tests/cgroup1_hierarchy.c` states: `lsm_run`, `lsm_s_run`,
//!   `fentry_run`.
//! - `progs/cgroup_hierarchical_stats.c`, with the verdict
//!   `prog_tests/cgroup_hierarchical_stats.c` states: `counter`, `flusher`,
//!   `dumper`.
//! - `progs/type_cast.c`, with the verdicts `prog_tests/type_cast.c` states on
//!   each autoloaded program: `md_xdp`, `md_skb`, `untrusted_ptr`, `kctx_u64`.
//! - `progs/jit_probe_mem.c`, with the verdict `prog_tests/jit_probe_mem.c`
//!   states: `test_jit_probe_mem`.
//! - `progs/test_ptr_untrusted.c`, with the verdict
//!   `prog_tests/ptr_untrusted.c` states: `lsm_run`, `raw_tp_run`.
//!
//! A program without a verdict annotation takes the success the loader
//! takes by default, and the programs of `progs/test_bpf_nf_fail.c` take
//! the error messages `prog_tests/bpf_nf.c` lists for them. A trusted
//! pointer of an object other than a task (`struct cgroup`, `struct
//! bpf_cpumask`, `struct socket`) reads as a raw pointer argument of the
//! body (`cgrp: *mut u8`), and a scalar argument of a `kprobe` program as a
//! `u64` argument. A kfunc call the program type or the loader capabilities
//! leave out (`calling kernel function ... is not allowed`, `is allowed only
//! to CAP_PERFMON and CAP_SYS_ADMIN`, `cannot find address for kernel
//! function`) and an argument of a type other than the parameter names
//! (`R1 is fp expected STRUCT cgroup`, `expects referenced PTR_TO_BTF_ID`,
//! `must be referenced`, `must be a rcu pointer`) reads as [`ended`]; so
//! does a pointer the kernel holds possibly null handed to a parameter that
//! reads as a reference. A load the program reaches through a pointer of
//! the kernel's own memory on one path and through a map value or a frame
//! pointer on another (`same insn cannot be used with different pointers`)
//! reads as [`ended`] on the path of the kernel memory, and a load through
//! untrusted or read-only untrusted memory (`bpf_rdonly_cast`, a pointer
//! the kernel walks to through BTF) reads as the probe load the kernel
//! translates it to. The address of a kernel field a program hands to a
//! probe (`&cgrp->self.id`) and a field offset the loader writes
//! (`bpf_core_field_offset`, `bpf_core_type_id_kernel`) read as arguments
//! of the body. A program the source runs for the privileged
//! loader with `__success` and for a loader holding `CAP_BPF` alone with
//! `__failure_unpriv` breaks, the second loader ending the call. The
//! globals of a program that reaches many read as the fields of one
//! `#[repr(C)]` struct (`Bss`), the exit of an `lsm` program as the
//! [`bounded`] value of `[-4095, 0]` the kernel admits for the hook, a
//! `__kconfig` extern and a BTF type id the loader writes as an argument,
//! and a field load through a pointer the kernel types by BTF as the probe
//! load at the offset of the x86-64 kernel BTF.

use core::{
    mem::MaybeUninit,
    ptr,
    sync::atomic::{AtomicU64, Ordering::SeqCst},
};

use super::*;

/// `task_kfunc_load_test` of `progs/verifier_kfunc_prog_types.c`: the task
/// of the pid of the current task, a second reference to it past its null
/// check, and both released.
#[inline(always)]
fn task_kfunc_load_test() {
    let current = bpf_get_current_task_btf();
    let ref_1 = bpf_task_from_pid(i64::from(current.pid).cast_unsigned());
    if ref_1.is_null() {
        return;
    }
    // SAFETY: `ref_1` names the task `bpf_task_from_pid` answers, past its
    // null check, a trusted task the program holds a reference to.
    let ref_2 = bpf_task_acquire(unsafe { &*ref_1 });
    if !ref_2.is_null() {
        bpf_task_release(ref_2);
    }
    bpf_task_release(ref_1);
}

/// `cgrp_kfunc_load_test` of `progs/verifier_kfunc_prog_types.c`: the cgroup
/// of id 0, a second reference to it past its null check, and both released.
#[inline(always)]
fn cgrp_kfunc_load_test() {
    let cgrp = bpf_cgroup_from_id(0);
    if cgrp.is_null() {
        return;
    }
    let r#ref = bpf_cgroup_acquire(cgrp);
    if r#ref.is_null() {
        bpf_cgroup_release(cgrp);
        return;
    }
    bpf_cgroup_release(r#ref);
    bpf_cgroup_release(cgrp);
}

/// `cpumask_kfunc_load_test` of `progs/verifier_kfunc_prog_types.c`: a
/// fresh cpumask, a second reference to it, the bit 0 set and read, and
/// both released.
#[inline(always)]
fn cpumask_kfunc_load_test() {
    let alloc = bpf_cpumask_create();
    if alloc.is_null() {
        return;
    }
    let r#ref = bpf_cpumask_acquire(alloc);
    bpf_cpumask_set_cpu(0, alloc);
    bpf_cpumask_test_cpu(0, r#ref);
    bpf_cpumask_release(r#ref);
    bpf_cpumask_release(alloc);
}

/// `progs/verifier_kfunc_prog_types.c:34` to `:170`: the task, cgroup and
/// cpumask kfuncs each called from a `raw_tp`, a `syscall`, a `tracepoint`
/// and a `perf_event` program. `__success`: the kernel loads the twelve
/// programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro load($($name:ident: $body:ident;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                $body();
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    load!(
        task_kfunc_raw_tp: task_kfunc_load_test;
        task_kfunc_syscall: task_kfunc_load_test;
        task_kfunc_tracepoint: task_kfunc_load_test;
        task_kfunc_perf_event: task_kfunc_load_test;
        cgrp_kfunc_raw_tp: cgrp_kfunc_load_test;
        cgrp_kfunc_syscall: cgrp_kfunc_load_test;
        cgrp_kfunc_tracepoint: cgrp_kfunc_load_test;
        cgrp_kfunc_perf_event: cgrp_kfunc_load_test;
        cpumask_kfunc_raw_tp: cpumask_kfunc_load_test;
        cpumask_kfunc_syscall: cpumask_kfunc_load_test;
        cpumask_kfunc_tracepoint: cpumask_kfunc_load_test;
        cpumask_kfunc_perf_event: cpumask_kfunc_load_test;
    );
};

/// `progs/verifier_kfunc_perfmon.c:13` to `:73`, the kfuncs and accesses of
/// the loader that holds `CAP_PERFMON`: byte `0x7fff` of `bpf_rdonly_cast(0,
/// 0)`; `bpf_probe_read_kernel_dynptr` into a dynptr over the 8 bytes of
/// `dynptr_buf`; `bpf_stream_printk(BPF_STDOUT, "%pB", kaddr)`, which
/// expands to `bpf_stream_vprintk`; `!!bpf_get_kmem_cache(kaddr)`; and a
/// global function reading the first byte of its `__arg_untrusted`
/// argument, handed 0. `SEC("socket")` with `__success`,
/// `__caps_unpriv(CAP_BPF)` and `__failure_unpriv` with
/// `__msg_unpriv("bpf_rdonly_cast is allowed only to CAP_PERFMON and
/// CAP_SYS_ADMIN")` and the matching messages of
/// `bpf_probe_read_kernel_dynptr`, `bpf_stream_vprintk`,
/// `bpf_get_kmem_cache` and `rdonly_untrusted_mem access`: the kernel loads
/// the five programs and ends each call for the loader holding `CAP_BPF`
/// alone.
///
/// The unprivileged loader with `CAP_BPF` reads as
/// `rdonly_cast_noperfmon_unprivileged`,
/// `probe_read_kernel_dynptr_noperfmon_unprivileged`,
/// `stream_vprintk_noperfmon_unprivileged`,
/// `get_kmem_cache_noperfmon_unprivileged` and
/// `arg_untrusted_read_noperfmon_unprivileged`: the kernel ends the loads for
/// it.
const _: () = {
    #[inline(never)]
    fn rdonly_cast_noperfmon() -> u64 {
        let p = bpf_rdonly_cast(ptr::null(), 0);
        i64::from(low8(probe8(p, 0x7fff)).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn rdonly_cast_noperfmon_unprivileged() -> u64 {
        unprivileged();
        capable(CAP_BPF);
        let p = bpf_rdonly_cast(ptr::null(), 0);
        i64::from(low8(probe8(p, 0x7fff)).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn probe_read_kernel_dynptr_noperfmon(
        dynptr_buf: &mut [u8; 8],
        user_ptr: &*const u8,
    ) -> u64 {
        let mut dptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_mem(
            dynptr_buf.as_mut_ptr(),
            8,
            0,
            dptr.as_mut_ptr().cast(),
        );
        bpf_probe_read_kernel_dynptr(dptr.as_ptr().cast(), 0, 8, *user_ptr);
        0
    }

    #[inline(never)]
    fn probe_read_kernel_dynptr_noperfmon_unprivileged(
        dynptr_buf: &mut [u8; 8],
        user_ptr: &*const u8,
    ) -> u64 {
        unprivileged();
        capable(CAP_BPF);
        let mut dptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_mem(
            dynptr_buf.as_mut_ptr(),
            8,
            0,
            dptr.as_mut_ptr().cast(),
        );
        bpf_probe_read_kernel_dynptr(dptr.as_ptr().cast(), 0, 8, *user_ptr);
        0
    }

    #[inline(never)]
    fn stream_vprintk_noperfmon(kaddr: &u64) -> u64 {
        static FMT: [u8; 4] = *b"%pB\0";
        let param: [u64; 1] = [*kaddr];
        bpf_stream_vprintk(1, FMT.as_ptr(), param.as_ptr().cast(), 8);
        0
    }

    #[inline(never)]
    fn stream_vprintk_noperfmon_unprivileged(kaddr: &u64) -> u64 {
        unprivileged();
        capable(CAP_BPF);
        static FMT: [u8; 4] = *b"%pB\0";
        let param: [u64; 1] = [*kaddr];
        bpf_stream_vprintk(1, FMT.as_ptr(), param.as_ptr().cast(), 8);
        0
    }

    #[inline(never)]
    fn get_kmem_cache_noperfmon(kaddr: &u64) -> u64 {
        u64::from(!bpf_get_kmem_cache(*kaddr).is_null())
    }

    #[inline(never)]
    fn get_kmem_cache_noperfmon_unprivileged(kaddr: &u64) -> u64 {
        unprivileged();
        capable(CAP_BPF);
        u64::from(!bpf_get_kmem_cache(*kaddr).is_null())
    }

    #[inline(never)]
    fn subprog_untrusted_read(p: *const u8) -> i32 {
        global();
        i32::from(low8(probe8(p, 0)).cast_signed())
    }

    #[inline(never)]
    fn arg_untrusted_read_noperfmon() -> u64 {
        i64::from(subprog_untrusted_read(ptr::null())).cast_unsigned()
    }

    #[inline(never)]
    fn arg_untrusted_read_noperfmon_unprivileged() -> u64 {
        unprivileged();
        capable(CAP_BPF);
        i64::from(subprog_untrusted_read(ptr::null())).cast_unsigned()
    }

    holds!(
        rdonly_cast_noperfmon,
        probe_read_kernel_dynptr_noperfmon,
        stream_vprintk_noperfmon,
        get_kmem_cache_noperfmon,
        arg_untrusted_read_noperfmon,
        => [LinuxSafe, XDP]
    );
    breaks!(
        rdonly_cast_noperfmon_unprivileged,
        probe_read_kernel_dynptr_noperfmon_unprivileged,
        stream_vprintk_noperfmon_unprivileged,
        get_kmem_cache_noperfmon_unprivileged,
        arg_untrusted_read_noperfmon_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/crypto_basic.c:12` to `:66`: a crypto context created over the
/// parameters `"skcipher"`, `"ecb(aes)"` and a 16-byte key, its null check
/// writing `err` into the global `status`, then released; and the same
/// context acquired a second time, past its null check, with the second
/// reference released and the first one kept. `SEC("syscall")` without a
/// verdict annotation and with `__failure __msg("Unreleased reference")`:
/// the kernel loads the first program and ends the second at its exit.
const _: () = {
    /// The 408 bytes of `struct bpf_crypto_params`: `type` (14 bytes) at 0,
    /// `reserved` at 14, `algo` (128 bytes) at 16, `key` (256 bytes) at
    /// 144, `key_len` at 400 and `authsize` at 404, built by the
    /// initializer of the program.
    #[inline(always)]
    fn params() -> [u8; 408] {
        let mut params = [0_u8; 408];
        let kind = *b"skcipher";
        let algo = *b"ecb(aes)";
        let mut i = 0;
        while i < 8 {
            params[i] = kind[i];
            params[16 + i] = algo[i];
            i += 1;
        }
        params[400] = 16;
        params
    }

    #[inline(never)]
    fn crypto_release(status: &mut i32) -> u64 {
        let params = params();
        let mut err: i32 = 0;
        *status = 0;
        let cctx = bpf_crypto_ctx_create(params.as_ptr(), 408, &raw mut err);
        if cctx.is_null() {
            *status = err;
            return 0;
        }
        bpf_crypto_ctx_release(cctx);
        0
    }

    #[inline(never)]
    fn crypto_acquire(status: &mut i32) -> u64 {
        let params = params();
        let mut err: i32 = 0;
        *status = 0;
        let mut cctx =
            bpf_crypto_ctx_create(params.as_ptr(), 408, &raw mut err);
        if cctx.is_null() {
            *status = err;
            return 0;
        }
        cctx = bpf_crypto_ctx_acquire(cctx);
        if cctx.is_null() {
            return (-22_i64).cast_unsigned();
        }
        bpf_crypto_ctx_release(cctx);
        0
    }

    holds!(crypto_release => [LinuxSafe, XDP]);
    breaks!(crypto_acquire => [LinuxSafe, XDP]);
};

/// `progs/kfunc_implicit_args.c:15` to `:41`, the kfuncs whose last
/// parameter `struct bpf_prog_aux *aux` the kernel fills:
/// `bpf_kfunc_implicit_arg(5)`; its `_impl` form, which the kernel exports
/// for the kfuncs of the legacy form alone; `bpf_kfunc_implicit_arg_legacy(3,
/// 4)`; and `bpf_kfunc_implicit_arg_legacy_impl(5, 6, NULL)`.
/// `SEC("syscall")` with `__retval(5)`, `__failure __msg("cannot find
/// address for kernel function bpf_kfunc_implicit_arg_impl")`,
/// `__retval(7)` and `__retval(11)`: the kernel loads the three programs
/// apart from the second, whose call it ends.
const _: () = {
    #[inline(never)]
    fn test_kfunc_implicit_arg() -> u64 {
        i64::from(low32(bpf_kfunc_implicit_arg(5)).cast_signed())
            .cast_unsigned()
    }

    #[inline(never)]
    fn test_kfunc_implicit_arg_impl_illegal() -> u64 {
        ended()
    }

    #[inline(never)]
    fn test_kfunc_implicit_arg_legacy() -> u64 {
        i64::from(low32(bpf_kfunc_implicit_arg_legacy(3, 4)).cast_signed())
            .cast_unsigned()
    }

    #[inline(never)]
    fn test_kfunc_implicit_arg_legacy_impl() -> u64 {
        i64::from(
            low32(bpf_kfunc_implicit_arg_legacy_impl(5, 6, ptr::null_mut()))
                .cast_signed(),
        )
        .cast_unsigned()
    }

    holds!(
        test_kfunc_implicit_arg,
        test_kfunc_implicit_arg_legacy,
        test_kfunc_implicit_arg_legacy_impl,
        => [LinuxSafe, XDP]
    );
    breaks!(test_kfunc_implicit_arg_impl_illegal => [LinuxSafe, XDP]);
};

/// `progs/sock_destroy_prog_fail.c:13` and `progs/unsupported_ops.c:11`:
/// `bpf_sock_destroy` called from a `tp_btf/tcp_destroy_sock` program, a
/// program type outside its kfunc set; and a `struct_ops` program attached
/// to the member `unsupported_ops` of `struct bpf_testmod_ops`, which the
/// struct leaves out. `__failure __msg("calling kernel function
/// bpf_sock_destroy is not allowed")` and `__failure __msg("attach to
/// unsupported member unsupported_ops of struct bpf_testmod_ops")`: the
/// kernel ends the call and the program.
const _: () = {
    #[inline(never)]
    fn trace_tcp_destroy_sock(_sk: *mut u8) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn unsupported_ops() -> u64 {
        ended()
    }

    breaks!(trace_tcp_destroy_sock, unsupported_ops, => [LinuxSafe, XDP]);
};

/// `cgrps_kfunc_map_value_lookup(cgrp)` of `progs/cgrp_kfunc_common.h`: the
/// `s32` id at `&cgrp->self.id` probed into a local and looked up in the
/// `BPF_MAP_TYPE_HASH` map `__cgrps_kfunc_map`, whose 8-byte value holds the
/// `struct cgroup __kptr *cgrp` at 0.
#[inline(always)]
fn cgrps_kfunc_map_value_lookup(
    map: *const BpfMap,
    self_id: *const u8,
) -> *mut u8 {
    let mut id: i32 = 0;
    let status =
        bpf_probe_read_kernel((&raw mut id).cast(), 4, self_id).cast_signed();
    if status != 0 {
        return ptr::null_mut();
    }
    bpf_map_lookup_elem(map, (&raw const id).cast())
}

/// `cgrps_kfunc_map_insert(cgrp)` of `progs/cgrp_kfunc_common.h`: an entry
/// with a null kptr inserted under the id of `cgrp` (`BPF_NOEXIST`), looked
/// up, and a new reference to `cgrp` swapped into it, the entry deleted
/// where the lookup or the acquire answers null and the old kptr released
/// where it stands nonnull.
#[inline(always)]
fn cgrps_kfunc_map_insert(
    map: *const BpfMap,
    cgrp: *mut u8,
    self_id: *const u8,
) -> i64 {
    let mut id: i32 = 0;
    let mut status =
        bpf_probe_read_kernel((&raw mut id).cast(), 4, self_id).cast_signed();
    if status != 0 {
        return status;
    }
    let local = [0_u8; 8];
    status =
        bpf_map_update_elem(map, (&raw const id).cast(), local.as_ptr(), 1)
            .cast_signed();
    if status != 0 {
        return status;
    }
    let v = bpf_map_lookup_elem(map, (&raw const id).cast());
    if v.is_null() {
        bpf_map_delete_elem(map, (&raw const id).cast());
        return -2;
    }
    let acquired = bpf_cgroup_acquire(cgrp);
    if acquired.is_null() {
        bpf_map_delete_elem(map, (&raw const id).cast());
        return -2;
    }
    let old = bpf_kptr_xchg(v, acquired);
    if !old.is_null() {
        bpf_cgroup_release(old);
        return -17;
    }
    0
}

/// `insert_lookup_cgrp(cgrp)` of `progs/cgrp_kfunc_failure.c`: the entry of
/// `cgrp` inserted and looked up, null where the insert answers an error.
#[inline(always)]
fn insert_lookup_cgrp(
    map: *const BpfMap,
    cgrp: *mut u8,
    self_id: *const u8,
) -> *mut u8 {
    let status =
        low32(cgrps_kfunc_map_insert(map, cgrp, self_id).cast_unsigned());
    if status != 0 {
        return ptr::null_mut();
    }
    cgrps_kfunc_map_value_lookup(map, self_id)
}

/// `progs/cgrp_kfunc_failure.c:31` to `:247`, the cgroup kfuncs of a
/// `tp_btf/cgroup_mkdir` program (`cgrp` trusted, `path` its second
/// argument), each pointer the address `self_id` of `&cgrp->self.id`
/// probes: `bpf_cgroup_acquire` on the kptr of the entry of `cgrp`, on the
/// argument with the answer released before its null check, on a frame
/// address, on the argument of a `kretprobe/cgroup_destroy_locked` program,
/// on `cgrp->old_dom_cgrp` and on `NULL`; an acquired cgroup kept to the
/// exit; a kptr swapped out of the entry and kept; `bpf_cgroup_release` on
/// the kptr loaded under `bpf_rcu_read_lock`, on the kptr of the entry
/// without its null check, on a frame address, on the old kptr a swap
/// answers without its null check and on the argument itself.
/// `__failure` with `__msg("Possibly NULL pointer passed to trusted R1")`,
/// `__msg("R1 is fp expected STRUCT cgroup")`, `__msg("calling kernel
/// function bpf_cgroup_acquire is not allowed")`,
/// `__msg("cgrp_kfunc_acquire_trusted_walked")`, `__msg("Unreleased
/// reference")` and `__msg("release kfunc bpf_cgroup_release expects
/// referenced PTR_TO_BTF_ID passed to R1")`: the kernel ends the thirteen
/// programs. Each `tp_btf/cgroup_mkdir` program takes the 2 arguments of the
/// tracepoint (`cgrp` at 0, `path` at 8) as its context; `self_id` stands 72
/// bytes past `cgrp`, and `__cgrps_kfunc_map` reads as the static of the
/// block.
const _: () = {
    static __CGRPS_KFUNC_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 1, 0);

    #[inline(never)]
    fn cgrp_kfunc_acquire_untrusted(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let map = &raw const __CGRPS_KFUNC_MAP;
        let cgrp: *mut u8 = ptr::with_exposed_provenance_mut(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        let self_id = cgrp.wrapping_add(72).cast_const();
        let v = insert_lookup_cgrp(map, cgrp, self_id);
        if v.is_null() {
            return 0;
        }
        let acquired = bpf_cgroup_acquire(load_kptr(v, 0));
        if !acquired.is_null() {
            bpf_cgroup_release(acquired);
        }
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_acquire_no_null_check(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let cgrp: *mut u8 = ptr::with_exposed_provenance_mut(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        let acquired = bpf_cgroup_acquire(cgrp);
        bpf_cgroup_release(acquired);
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_acquire_fp(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let path: *const u8 = ptr::with_exposed_provenance(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            8,
        )));
        let _stack_cgrp = ptr::from_ref(&path);
        ended();
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_acquire_unsafe_kretprobe(_cgrp: u64) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_acquire_trusted_walked(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP>,
    ) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_acquire_null() -> u64 {
        let acquired = bpf_cgroup_acquire(ptr::null_mut());
        if !acquired.is_null() {
            bpf_cgroup_release(acquired);
        }
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_acquire_unreleased(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let cgrp: *mut u8 = ptr::with_exposed_provenance_mut(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        let _acquired = bpf_cgroup_acquire(cgrp);
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_xchg_unreleased(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let map = &raw const __CGRPS_KFUNC_MAP;
        let cgrp: *mut u8 = ptr::with_exposed_provenance_mut(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        let self_id = cgrp.wrapping_add(72).cast_const();
        let v = insert_lookup_cgrp(map, cgrp, self_id);
        if v.is_null() {
            return 0;
        }
        let kptr = bpf_kptr_xchg(v, ptr::null_mut());
        if kptr.is_null() {
            return 0;
        }
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_rcu_get_release(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let map = &raw const __CGRPS_KFUNC_MAP;
        let cgrp: *mut u8 = ptr::with_exposed_provenance_mut(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        let self_id = cgrp.wrapping_add(72).cast_const();
        let v = insert_lookup_cgrp(map, cgrp, self_id);
        if v.is_null() {
            return 0;
        }
        bpf_rcu_read_lock();
        let kptr = load_kptr(v, 0);
        if !kptr.is_null() {
            ended();
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_release_untrusted(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let map = &raw const __CGRPS_KFUNC_MAP;
        let cgrp: *mut u8 = ptr::with_exposed_provenance_mut(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        let self_id = cgrp.wrapping_add(72).cast_const();
        let v = insert_lookup_cgrp(map, cgrp, self_id);
        if v.is_null() {
            return 0;
        }
        bpf_cgroup_release(load_kptr(v, 0));
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_release_fp(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let path: *const u8 = ptr::with_exposed_provenance(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            8,
        )));
        let _acquired = ptr::from_ref(&path);
        ended();
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_release_null(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let map = &raw const __CGRPS_KFUNC_MAP;
        let cgrp: *mut u8 = ptr::with_exposed_provenance_mut(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        let self_id = cgrp.wrapping_add(72).cast_const();
        let mut id: i32 = 0;
        let mut status =
            bpf_probe_read_kernel((&raw mut id).cast(), 4, self_id)
                .cast_signed();
        if status != 0 {
            return 0;
        }
        let local = [0_u8; 8];
        status =
            bpf_map_update_elem(map, (&raw const id).cast(), local.as_ptr(), 1)
                .cast_signed();
        if status != 0 {
            return status.cast_unsigned();
        }
        let v = bpf_map_lookup_elem(map, (&raw const id).cast());
        if v.is_null() {
            return (-2_i64).cast_unsigned();
        }
        let acquired = bpf_cgroup_acquire(cgrp);
        if acquired.is_null() {
            return (-2_i64).cast_unsigned();
        }
        let old = bpf_kptr_xchg(v, acquired);
        bpf_cgroup_release(old);
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_release_unacquired(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP>,
    ) -> u64 {
        ended();
        0
    }

    breaks!(
        cgrp_kfunc_acquire_untrusted,
        cgrp_kfunc_acquire_no_null_check,
        cgrp_kfunc_acquire_fp,
        cgrp_kfunc_acquire_unsafe_kretprobe,
        cgrp_kfunc_acquire_trusted_walked,
        cgrp_kfunc_acquire_null,
        cgrp_kfunc_acquire_unreleased,
        cgrp_kfunc_xchg_unreleased,
        cgrp_kfunc_rcu_get_release,
        cgrp_kfunc_release_untrusted,
        cgrp_kfunc_release_fp,
        cgrp_kfunc_release_null,
        cgrp_kfunc_release_unacquired,
        => [LinuxSafe, XDP]
    );
};

/// `tasks_kfunc_map_value_lookup(p)` of `progs/task_kfunc_common.h`: the
/// `s32` pid of `p` probed into a local and looked up in the
/// `BPF_MAP_TYPE_HASH` map `__tasks_kfunc_map`, whose 8-byte value holds the
/// `struct task_struct __kptr *task` at 0.
#[inline(always)]
fn tasks_kfunc_map_value_lookup(map: *const BpfMap, p: &TaskStruct) -> *mut u8 {
    let mut pid: i32 = 0;
    let status = bpf_probe_read_kernel(
        (&raw mut pid).cast(),
        4,
        ptr::from_ref(&p.pid).cast(),
    )
    .cast_signed();
    if status != 0 {
        return ptr::null_mut();
    }
    bpf_map_lookup_elem(map, (&raw const pid).cast())
}

/// `tasks_kfunc_map_insert(p)` of `progs/task_kfunc_common.h`: an entry with
/// a null kptr inserted under the pid of `p` (`BPF_NOEXIST`), looked up, and
/// a new reference to `p` swapped into it, the entry deleted where the
/// lookup answers null and the old kptr released where it stands nonnull.
#[inline(always)]
fn tasks_kfunc_map_insert(map: *const BpfMap, p: &TaskStruct) -> i64 {
    let mut pid: i32 = 0;
    let mut status = bpf_probe_read_kernel(
        (&raw mut pid).cast(),
        4,
        ptr::from_ref(&p.pid).cast(),
    )
    .cast_signed();
    if status != 0 {
        return status;
    }
    let local = [0_u8; 8];
    status =
        bpf_map_update_elem(map, (&raw const pid).cast(), local.as_ptr(), 1)
            .cast_signed();
    if status != 0 {
        return status;
    }
    let v = bpf_map_lookup_elem(map, (&raw const pid).cast());
    if v.is_null() {
        bpf_map_delete_elem(map, (&raw const pid).cast());
        return -2;
    }
    let acquired = bpf_task_acquire(p);
    if acquired.is_null() {
        return -2;
    }
    let old = bpf_kptr_xchg(v, acquired.cast());
    if !old.is_null() {
        bpf_task_release(old.cast());
        return -17;
    }
    0
}

/// `insert_lookup_task(task)` of `progs/task_kfunc_failure.c`: the entry of
/// `task` inserted and looked up, null where the insert answers an error.
#[inline(always)]
fn insert_lookup_task(map: *const BpfMap, task: &TaskStruct) -> *mut u8 {
    let status = low32(tasks_kfunc_map_insert(map, task).cast_unsigned());
    if status != 0 {
        return ptr::null_mut();
    }
    tasks_kfunc_map_value_lookup(map, task)
}

/// `progs/task_kfunc_failure.c:31` to `:235`, the task kfuncs of a
/// `tp_btf/task_newtask` program (`task` trusted, `clone_flags` its second
/// argument): `bpf_task_acquire` on the kptr of the entry of `task`, on a
/// frame address, on the argument of a `kretprobe/free_task` program
/// outside and inside an RCU region past its null check, and on `NULL`; an
/// acquired task kept to the exit; a kptr swapped out of the entry and
/// kept; an acquired task released before its null check; and
/// `bpf_task_release` on the kptr of the entry, on a frame address, on the
/// old kptr a swap answers without its null check and on the argument
/// itself. `__failure` with `__msg("Possibly NULL pointer passed to trusted
/// R1")`, `__msg("R1 is fp expected STRUCT task_struct")`,
/// `__msg("calling kernel function bpf_task_acquire is not allowed")`,
/// `__msg("Unreleased reference")` and `__msg("release kfunc
/// bpf_task_release expects referenced PTR_TO_BTF_ID passed to R1")`: the
/// kernel ends the twelve programs. Each `tp_btf/task_newtask` program takes
/// the 2 arguments of the tracepoint (`struct task_struct *task` at 0, `u64
/// clone_flags` at 8) as its context, and `__tasks_kfunc_map` reads as the
/// static of the block.
const _: () = {
    static __TASKS_KFUNC_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 1, 0);

    #[inline(never)]
    fn task_kfunc_acquire_untrusted(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let map = &raw const __TASKS_KFUNC_MAP;
        // SAFETY: the 8 bytes at 0 of the context hold the trusted task the
        // tracepoint passes.
        let task: &TaskStruct = unsafe {
            &*ptr::with_exposed_provenance::<TaskStruct>(offset(load64(
                ptr::from_ref(context).cast::<u8>(),
                0,
            )))
        };
        let v = insert_lookup_task(map, task);
        if v.is_null() {
            return 0;
        }
        let _task = load_kptr(v, 0);
        ended();
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_fp(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let clone_flags = load64(ptr::from_ref(context).cast::<u8>(), 8);
        let _stack_task = ptr::from_ref(&clone_flags);
        ended();
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_unsafe_kretprobe(_task: u64) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_unsafe_kretprobe_rcu(task: u64) -> u64 {
        bpf_rcu_read_lock();
        if task == 0 {
            bpf_rcu_read_unlock();
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_null() -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_unreleased(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        // SAFETY: the 8 bytes at 0 of the context hold the trusted task the
        // tracepoint passes.
        let task: &TaskStruct = unsafe {
            &*ptr::with_exposed_provenance::<TaskStruct>(offset(load64(
                ptr::from_ref(context).cast::<u8>(),
                0,
            )))
        };
        let _acquired = bpf_task_acquire(task);
        0
    }

    #[inline(never)]
    fn task_kfunc_xchg_unreleased(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let map = &raw const __TASKS_KFUNC_MAP;
        // SAFETY: the 8 bytes at 0 of the context hold the trusted task the
        // tracepoint passes.
        let task: &TaskStruct = unsafe {
            &*ptr::with_exposed_provenance::<TaskStruct>(offset(load64(
                ptr::from_ref(context).cast::<u8>(),
                0,
            )))
        };
        let v = insert_lookup_task(map, task);
        if v.is_null() {
            return 0;
        }
        let kptr = bpf_kptr_xchg(v, ptr::null_mut());
        if kptr.is_null() {
            return 0;
        }
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_release_no_null_check(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        // SAFETY: the 8 bytes at 0 of the context hold the trusted task the
        // tracepoint passes.
        let task: &TaskStruct = unsafe {
            &*ptr::with_exposed_provenance::<TaskStruct>(offset(load64(
                ptr::from_ref(context).cast::<u8>(),
                0,
            )))
        };
        let acquired = bpf_task_acquire(task);
        bpf_task_release(acquired);
        0
    }

    #[inline(never)]
    fn task_kfunc_release_untrusted(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let map = &raw const __TASKS_KFUNC_MAP;
        // SAFETY: the 8 bytes at 0 of the context hold the trusted task the
        // tracepoint passes.
        let task: &TaskStruct = unsafe {
            &*ptr::with_exposed_provenance::<TaskStruct>(offset(load64(
                ptr::from_ref(context).cast::<u8>(),
                0,
            )))
        };
        let v = insert_lookup_task(map, task);
        if v.is_null() {
            return 0;
        }
        bpf_task_release(load_kptr(v, 0).cast());
        0
    }

    #[inline(never)]
    fn task_kfunc_release_fp(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let clone_flags = load64(ptr::from_ref(context).cast::<u8>(), 8);
        let _acquired = ptr::from_ref(&clone_flags);
        ended();
        0
    }

    #[inline(never)]
    fn task_kfunc_release_null(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let map = &raw const __TASKS_KFUNC_MAP;
        // SAFETY: the 8 bytes at 0 of the context hold the trusted task the
        // tracepoint passes.
        let task: &TaskStruct = unsafe {
            &*ptr::with_exposed_provenance::<TaskStruct>(offset(load64(
                ptr::from_ref(context).cast::<u8>(),
                0,
            )))
        };
        let mut pid: i32 = 0;
        let mut status = bpf_probe_read_kernel(
            (&raw mut pid).cast(),
            4,
            ptr::from_ref(&task.pid).cast(),
        )
        .cast_signed();
        if status != 0 {
            return 0;
        }
        let local = [0_u8; 8];
        status = bpf_map_update_elem(
            map,
            (&raw const pid).cast(),
            local.as_ptr(),
            1,
        )
        .cast_signed();
        if status != 0 {
            return status.cast_unsigned();
        }
        let v = bpf_map_lookup_elem(map, (&raw const pid).cast());
        if v.is_null() {
            return (-2_i64).cast_unsigned();
        }
        let acquired = bpf_task_acquire(task);
        if acquired.is_null() {
            return (-17_i64).cast_unsigned();
        }
        let old = bpf_kptr_xchg(v, acquired.cast());
        bpf_task_release(old.cast());
        0
    }

    #[inline(never)]
    fn task_kfunc_release_unacquired(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP>,
    ) -> u64 {
        ended();
        0
    }

    breaks!(
        task_kfunc_acquire_untrusted,
        task_kfunc_acquire_fp,
        task_kfunc_acquire_unsafe_kretprobe,
        task_kfunc_acquire_unsafe_kretprobe_rcu,
        task_kfunc_acquire_null,
        task_kfunc_acquire_unreleased,
        task_kfunc_xchg_unreleased,
        task_kfunc_acquire_release_no_null_check,
        task_kfunc_release_untrusted,
        task_kfunc_release_fp,
        task_kfunc_release_null,
        task_kfunc_release_unacquired,
        => [LinuxSafe, XDP]
    );
};

/// `progs/task_kfunc_failure.c:237` to `:317`: `bpf_obj_drop` of a `struct
/// __tasks_kfunc_map_value` allocated with `bpf_obj_new`, which holds a
/// task kptr, with the kptr left empty and with a task swapped into it;
/// `bpf_task_release` of `bpf_task_from_pid(task->pid)` and of
/// `bpf_task_from_vpid(task->pid)` before their null check; and
/// `bpf_task_acquire` on the task of an `lsm/task_free` program.
/// `__failure` with `__msg("bpf_obj_drop cannot be used in tracing programs
/// on types with NMI unsafe fields")` (twice), `__msg("Possibly NULL
/// pointer passed to trusted R1")` (twice) and `__msg("R1 must be a rcu
/// pointer")`: the kernel ends the five programs.
const _: () = {
    #[inline(never)]
    fn task_kfunc_obj_drop_with_kptr(local_type_id: u64) -> u64 {
        let local = bpf_obj_new(local_type_id);
        if local.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn task_kfunc_obj_drop_nmi_with_kptr(
        local_type_id: u64,
        task: &TaskStruct,
    ) -> u64 {
        let local = bpf_obj_new(local_type_id);
        if local.is_null() {
            return 0;
        }
        let acquired = bpf_task_acquire(task);
        if !acquired.is_null() {
            let old = bpf_kptr_xchg(local, acquired.cast());
            if !old.is_null() {
                bpf_task_release(old.cast());
            }
        }
        ended();
        0
    }

    #[inline(never)]
    fn task_kfunc_from_pid_no_null_check(task: &TaskStruct) -> u64 {
        let acquired = bpf_task_from_pid(i64::from(task.pid).cast_unsigned());
        bpf_task_release(acquired);
        0
    }

    #[inline(never)]
    fn task_kfunc_from_vpid_no_null_check(task: &TaskStruct) -> u64 {
        let acquired = bpf_task_from_vpid(i64::from(task.pid).cast_unsigned());
        bpf_task_release(acquired);
        0
    }

    #[inline(never)]
    fn task_kfunc_from_lsm_task_free(_task: *const TaskStruct) -> u64 {
        ended();
        0
    }

    breaks!(
        task_kfunc_obj_drop_with_kptr,
        task_kfunc_obj_drop_nmi_with_kptr,
        task_kfunc_from_pid_no_null_check,
        task_kfunc_from_vpid_no_null_check,
        task_kfunc_from_lsm_task_free,
        => [LinuxSafe, XDP]
    );
};

/// `progs/task_kfunc_failure.c:319` to `:453`: `bpf_strncmp` over 17 bytes
/// of the 16-byte `task->comm` and over 16 bytes at `task->comm + 1`;
/// `bpf_probe_read_kernel` into `task->comm`; `bpf_strncmp` over
/// `task->comm` of an `fentry/__set_task_comm` program, whose task the
/// kernel types as a legacy pointer; `bpf_task_release` on the kptr of the
/// entry loaded under `bpf_rcu_read_lock` past its null check; and
/// `bpf_task_acquire`, in a sleepable `fentry.s` program, on the kptr of
/// `task_kptr_lock_map` (the 16 bytes of `struct task_kptr_lock_value`,
/// `lock` 0 and `task` 8) loaded under `bpf_spin_lock`,
/// `bpf_preempt_disable` or `bpf_local_irq_save` and checked past the end
/// of that region. `__failure` with `__msg("access beyond the end of member
/// comm")` (twice), `__msg("write into memory")`, `__msg("R1 type=ptr_
/// expected")`, `__msg("release kfunc bpf_task_release expects referenced
/// PTR_TO_BTF_ID passed to R1")` and `__msg("R1 must be a rcu pointer")`
/// (three times): the kernel ends the eight programs.
const _: () = {
    #[inline(never)]
    fn task_access_comm1(_task: &TaskStruct) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn task_access_comm2(_task: &TaskStruct) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn task_access_comm3(_task: &TaskStruct) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn task_access_comm4(_task: *const TaskStruct) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn task_kfunc_release_in_map(map: *const u8, task: &TaskStruct) -> u64 {
        if tasks_kfunc_map_insert(map.cast(), task) != 0 {
            return 0;
        }
        let v = tasks_kfunc_map_value_lookup(map.cast(), task);
        if v.is_null() {
            return 0;
        }
        bpf_rcu_read_lock();
        let local = load_kptr(v, 0);
        if local.is_null() {
            bpf_rcu_read_unlock();
            return 0;
        }
        ended();
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_after_final_spin_unlock(
        v: Option<&mut [u8; 16]>,
    ) -> u64 {
        let _key: i32 = 0;
        let Some(v) = v else {
            return 0;
        };
        bpf_spin_lock(v.as_mut_ptr());
        let task = load_kptr(v.as_ptr(), 8);
        bpf_spin_unlock(v.as_mut_ptr());
        if task.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_after_preempt_enable(
        v: Option<&mut [u8; 16]>,
    ) -> u64 {
        let _key: i32 = 0;
        let Some(v) = v else {
            return 0;
        };
        bpf_preempt_disable();
        let task = load_kptr(v.as_ptr(), 8);
        bpf_preempt_enable();
        if task.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_after_irq_restore(v: Option<&mut [u8; 16]>) -> u64 {
        let mut flags: u64 = 0;
        let _key: i32 = 0;
        let Some(v) = v else {
            return 0;
        };
        bpf_local_irq_save(&raw mut flags);
        let task = load_kptr(v.as_ptr(), 8);
        bpf_local_irq_restore(&raw mut flags);
        if task.is_null() {
            return 0;
        }
        ended();
        0
    }

    breaks!(
        task_access_comm1,
        task_access_comm2,
        task_access_comm3,
        task_access_comm4,
        task_kfunc_release_in_map,
        task_kfunc_acquire_after_final_spin_unlock,
        task_kfunc_acquire_after_preempt_enable,
        task_kfunc_acquire_after_irq_restore,
        => [LinuxSafe, XDP]
    );
};

/// `create_cpumask()` of `progs/cpumask_common.h`: a fresh cpumask, null
/// with `err` 1 where the create answers null and with `err` 2, the mask
/// released, where it reads nonempty.
#[inline(always)]
fn create_cpumask(err: &mut i32) -> *mut u8 {
    let cpumask = bpf_cpumask_create();
    if cpumask.is_null() {
        *err = 1;
        return ptr::null_mut();
    }
    if !(bpf_cpumask_empty(cpumask) != 0) {
        *err = 2;
        bpf_cpumask_release(cpumask);
        return ptr::null_mut();
    }
    cpumask
}

/// `cpumask_map_insert(mask)` of `progs/cpumask_common.h`: an entry with a
/// null kptr written at key 0 of the array map `__cpumask_map` (8-byte
/// value, the `struct bpf_cpumask __kptr *cpumask` at 0), looked up, and
/// `mask` swapped into it, `mask` released where the update or the lookup
/// fails and the old kptr released where it stands nonnull.
#[inline(always)]
fn cpumask_map_insert(map: *const BpfMap, mask: *mut u8) -> i64 {
    let local = [0_u8; 8];
    let key: u32 = 0;
    let status =
        bpf_map_update_elem(map, (&raw const key).cast(), local.as_ptr(), 0)
            .cast_signed();
    if status != 0 {
        bpf_cpumask_release(mask);
        return status;
    }
    let v = bpf_map_lookup_elem(map, (&raw const key).cast());
    if v.is_null() {
        bpf_cpumask_release(mask);
        return -2;
    }
    let old = bpf_kptr_xchg(v, mask);
    if !old.is_null() {
        bpf_cpumask_release(old);
        return -17;
    }
    0
}

/// `progs/cpumask_failure.c:34` to `:285`, the cpumask kfuncs of a
/// `tp_btf/task_newtask` program, `err` the `.bss` global and `global_mask`
/// the 8 bytes of the `.bss.MASK` kptr `struct bpf_cpumask __kptr *`: a
/// created mask kept to the exit; a created mask released twice before any
/// null check; `bpf_cpumask_acquire` and `bpf_cpumask_set_cpu` on
/// `task->cpus_ptr`; a mask inserted into `__cpumask_map` and swapped out
/// again into a kept reference; `bpf_cpumask_empty(NULL)`; in a sleepable
/// `fentry.s` program, `bpf_cpumask_test_cpu` on the kptr of `global_mask`
/// loaded under `bpf_rcu_read_lock` and read past `bpf_rcu_read_unlock`;
/// the same read inside the region without a null check; the RCU kptr of
/// `global_mask` swapped back into it through `bpf_kptr_xchg`; a swap into
/// the kptr at `d_1.d_2[CPUMASK_KPTR_FIELDS_MAX]` (11) of
/// `global_mask_nested_arr`, an array of 12 kptrs whose BTF the map leaves
/// unparsed; and `bpf_cpumask_populate` into the scalar `0x123456`, from
/// the scalar `0x123456` and into `task->cpus_ptr`. `__failure` with
/// `__msg("Unreleased reference")`, `__msg("NULL pointer passed to trusted
/// R1")`, `__msg("must be referenced")`, `__msg("bpf_cpumask_set_cpu R2
/// expected pointer to STRUCT bpf_cpumask")`, `__msg("Unreleased
/// reference")`, `__msg("NULL pointer passed to trusted R1")`, `__msg("R2
/// must be a rcu pointer")`, `__msg("NULL pointer passed to trusted R2")`,
/// `__msg("Possibly NULL pointer passed to helper R2")`, `__msg("has no
/// valid kptr")`, `__msg("type=scalar expected=fp")`, `__msg("leads to
/// invalid memory access")` and `__msg("expected pointer to STRUCT
/// bpf_cpumask but R1 has a pointer to STRUCT cpumask")`: the kernel ends
/// the thirteen programs.
const _: () = {
    #[inline(never)]
    fn test_alloc_no_release(err: &mut i32) -> u64 {
        let _cpumask = create_cpumask(err);
        0
    }

    #[inline(never)]
    fn test_alloc_double_release(err: &mut i32) -> u64 {
        let cpumask = create_cpumask(err);
        bpf_cpumask_release(cpumask);
        bpf_cpumask_release(cpumask);
        0
    }

    #[inline(never)]
    fn test_acquire_wrong_cpumask(_task: &TaskStruct) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_mutate_cpumask(_task: &TaskStruct) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_insert_remove_no_release(map: *const BpfMap, err: &mut i32) -> u64 {
        let cpumask = create_cpumask(err);
        if cpumask.is_null() {
            return 0;
        }
        if cpumask_map_insert(map, cpumask) != 0 {
            return 0;
        }
        let key: u32 = 0;
        let v = bpf_map_lookup_elem(map, (&raw const key).cast());
        if v.is_null() {
            return 0;
        }
        let _cpumask = bpf_kptr_xchg(v, ptr::null_mut());
        0
    }

    #[inline(never)]
    fn test_cpumask_null() -> u64 {
        bpf_cpumask_empty(ptr::null());
        0
    }

    #[inline(never)]
    fn test_global_mask_out_of_rcu(
        err: &mut i32,
        global_mask: &mut [u8; 8],
    ) -> u64 {
        let mut local = create_cpumask(err);
        if local.is_null() {
            return 0;
        }
        let prev = bpf_kptr_xchg(global_mask.as_mut_ptr(), local);
        if !prev.is_null() {
            bpf_cpumask_release(prev);
            *err = 3;
            return 0;
        }
        bpf_rcu_read_lock();
        local = load_kptr(global_mask.as_ptr(), 0);
        if local.is_null() {
            *err = 4;
            bpf_rcu_read_unlock();
            return 0;
        }
        bpf_rcu_read_unlock();
        ended();
        0
    }

    #[inline(never)]
    fn test_global_mask_no_null_check(
        err: &mut i32,
        global_mask: &mut [u8; 8],
    ) -> u64 {
        let mut local = create_cpumask(err);
        if local.is_null() {
            return 0;
        }
        let prev = bpf_kptr_xchg(global_mask.as_mut_ptr(), local);
        if !prev.is_null() {
            bpf_cpumask_release(prev);
            *err = 3;
            return 0;
        }
        bpf_rcu_read_lock();
        local = load_kptr(global_mask.as_ptr(), 0);
        bpf_cpumask_test_cpu(0, local);
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn test_global_mask_rcu_no_null_check(global_mask: &mut [u8; 8]) -> u64 {
        let mut curr = bpf_cpumask_create();
        if curr.is_null() {
            return 0;
        }
        let prev = bpf_kptr_xchg(global_mask.as_mut_ptr(), curr);
        if !prev.is_null() {
            bpf_cpumask_release(prev);
        }
        bpf_rcu_read_lock();
        curr = load_kptr(global_mask.as_ptr(), 0);
        let _curr = curr;
        ended();
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn test_invalid_nested_array(err: &mut i32) -> u64 {
        let local = create_cpumask(err);
        if local.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn test_populate_invalid_destination() -> u64 {
        let _invalid: u64 = 0x123456;
        let _bits = MaybeUninit::<u64>::uninit();
        ended();
        0
    }

    #[inline(never)]
    fn test_populate_invalid_source(err: &mut i32) -> u64 {
        let _garbage: u64 = 0x123456;
        let local = create_cpumask(err);
        if local.is_null() {
            *err = 1;
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn test_populate_borrowed_destination(_task: &TaskStruct) -> u64 {
        let _bits = MaybeUninit::<u64>::uninit();
        ended();
        0
    }

    breaks!(
        test_alloc_no_release,
        test_alloc_double_release,
        test_acquire_wrong_cpumask,
        test_mutate_cpumask,
        test_insert_remove_no_release,
        test_cpumask_null,
        test_global_mask_out_of_rcu,
        test_global_mask_no_null_check,
        test_global_mask_rcu_no_null_check,
        test_invalid_nested_array,
        test_populate_invalid_destination,
        test_populate_invalid_source,
        test_populate_borrowed_destination,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_bpf_nf_fail.c:33` to `:204`, the conntrack kfuncs of `?tc`
/// and `?xdp` programs over a zeroed `struct bpf_sock_tuple` (36 bytes, its
/// `ipv4` 12) and a zeroed `struct bpf_ct_opts___local` (12 bytes):
/// `bpf_ct_release` of an allocated entry; `bpf_ct_insert_entry` of an
/// inserted entry and of a looked-up entry; a write of `0xF00` into
/// `status` of a looked-up entry; `bpf_ct_set_timeout` and
/// `bpf_ct_set_status` of an inserted entry; `bpf_ct_change_timeout` and
/// `bpf_ct_change_status` of an allocated entry; and the lookups of a tc and
/// an XDP program with a `NULL` tuple or `NULL` options. The messages
/// `prog_tests/bpf_nf.c` lists: `kernel function bpf_ct_release R1 expected
/// pointer to STRUCT nf_conn but`, `kernel function bpf_ct_insert_entry R1
/// expected pointer to STRUCT nf_conn___init but` (twice), `no write
/// support to nf_conn at off`, `kernel function bpf_ct_set_timeout R1
/// expected pointer to STRUCT nf_conn___init but`, `kernel function
/// bpf_ct_set_status ...`, `kernel function bpf_ct_change_timeout R1
/// expected pointer to STRUCT nf_conn but`, `kernel function
/// bpf_ct_change_status ...`, and `__failure` with `__msg("Possibly NULL
/// pointer passed to trusted R2")` and `__msg("Possibly NULL pointer passed
/// to trusted R4")` (twice each): the kernel ends the twelve programs.
const _: () = {
    #[inline(never)]
    fn alloc_release(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut opts = [0_u8; 12];
        let mut tup = [0_u8; 36];
        let ct = bpf_skb_ct_alloc(
            context,
            tup.as_mut_ptr(),
            12,
            opts.as_mut_ptr(),
            12,
        );
        if ct.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn insert_insert(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut opts = [0_u8; 12];
        let mut tup = [0_u8; 36];
        let mut ct = bpf_skb_ct_alloc(
            context,
            tup.as_mut_ptr(),
            12,
            opts.as_mut_ptr(),
            12,
        );
        if ct.is_null() {
            return 0;
        }
        ct = bpf_ct_insert_entry(ct);
        if ct.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn lookup_insert(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut opts = [0_u8; 12];
        let mut tup = [0_u8; 36];
        let ct = bpf_skb_ct_lookup(
            context,
            tup.as_mut_ptr(),
            12,
            opts.as_mut_ptr(),
            12,
        );
        if ct.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn write_not_allowlisted_field(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut opts = [0_u8; 12];
        let mut tup = [0_u8; 36];
        let ct = bpf_skb_ct_lookup(
            context,
            tup.as_mut_ptr(),
            12,
            opts.as_mut_ptr(),
            12,
        );
        if ct.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn set_timeout_after_insert(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut opts = [0_u8; 12];
        let mut tup = [0_u8; 36];
        let mut ct = bpf_skb_ct_alloc(
            context,
            tup.as_mut_ptr(),
            12,
            opts.as_mut_ptr(),
            12,
        );
        if ct.is_null() {
            return 0;
        }
        ct = bpf_ct_insert_entry(ct);
        if ct.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn set_status_after_insert(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut opts = [0_u8; 12];
        let mut tup = [0_u8; 36];
        let mut ct = bpf_skb_ct_alloc(
            context,
            tup.as_mut_ptr(),
            12,
            opts.as_mut_ptr(),
            12,
        );
        if ct.is_null() {
            return 0;
        }
        ct = bpf_ct_insert_entry(ct);
        if ct.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn change_timeout_after_alloc(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut opts = [0_u8; 12];
        let mut tup = [0_u8; 36];
        let ct = bpf_skb_ct_alloc(
            context,
            tup.as_mut_ptr(),
            12,
            opts.as_mut_ptr(),
            12,
        );
        if ct.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn change_status_after_alloc(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut opts = [0_u8; 12];
        let mut tup = [0_u8; 36];
        let ct = bpf_skb_ct_alloc(
            context,
            tup.as_mut_ptr(),
            12,
            opts.as_mut_ptr(),
            12,
        );
        if ct.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn lookup_null_bpf_tuple(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut opts = [0_u8; 12];
        let ct = bpf_skb_ct_lookup(
            context,
            ptr::null_mut(),
            0,
            opts.as_mut_ptr(),
            12,
        );
        if !ct.is_null() {
            bpf_ct_release(ct);
        }
        0
    }

    #[inline(never)]
    fn lookup_null_bpf_opts(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut tup = [0_u8; 36];
        let ct = bpf_skb_ct_lookup(
            context,
            tup.as_mut_ptr(),
            12,
            ptr::null_mut(),
            12,
        );
        if !ct.is_null() {
            bpf_ct_release(ct);
        }
        0
    }

    #[inline(never)]
    fn xdp_lookup_null_bpf_tuple(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut opts = [0_u8; 12];
        let ct = bpf_xdp_ct_lookup(
            context,
            ptr::null_mut(),
            0,
            opts.as_mut_ptr(),
            12,
        );
        if !ct.is_null() {
            bpf_ct_release(ct);
        }
        0
    }

    #[inline(never)]
    fn xdp_lookup_null_bpf_opts(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut tup = [0_u8; 36];
        let ct = bpf_xdp_ct_lookup(
            context,
            tup.as_mut_ptr(),
            12,
            ptr::null_mut(),
            12,
        );
        if !ct.is_null() {
            bpf_ct_release(ct);
        }
        0
    }

    breaks!(
        alloc_release,
        insert_insert,
        lookup_insert,
        write_not_allowlisted_field,
        set_timeout_after_insert,
        set_status_after_insert,
        change_timeout_after_alloc,
        change_status_after_alloc,
        lookup_null_bpf_tuple,
        lookup_null_bpf_opts,
        xdp_lookup_null_bpf_tuple,
        xdp_lookup_null_bpf_opts,
        => [LinuxSafe, XDP]
    );
};

/// `read_xattr(cgroup)` of `progs/cgroup_read_xattr.c` and `read_xattr(sock)`
/// of `progs/sock_read_xattr.c`: a dynptr over the 16 bytes of the global
/// `value` and the extended attribute `"user.bpf_test"` read into it.
#[inline(always)]
fn read_cgroup_xattr(cgroup: *mut u8, value: &mut [u8; 16]) {
    let mut value_ptr = MaybeUninit::<[u8; 16]>::uninit();
    bpf_dynptr_from_mem(
        value.as_mut_ptr(),
        16,
        0,
        value_ptr.as_mut_ptr().cast(),
    );
    bpf_cgroup_read_xattr(
        cgroup,
        b"user.bpf_test\0".as_ptr(),
        value_ptr.as_mut_ptr().cast(),
    );
}

/// `bpf_for_each(css, css, &cgrp->self, BPF_CGROUP_ITER_ANCESTORS_UP)
/// read_xattr(css->cgroup)`: a `bpf_iter_css` iterator (24 bytes) over the
/// ancestors of `cgrp` (`BPF_CGROUP_ITER_ANCESTORS_UP` 4, `self` at 0 of
/// `struct cgroup`), each step reading the attribute of the `cgroup` at 0
/// of the `struct cgroup_subsys_state` it answers.
#[inline(always)]
fn read_ancestors_xattr(cgrp: *mut u8, value: &mut [u8; 16]) {
    let mut it = MaybeUninit::<[u64; 3]>::uninit();
    let it = it.as_mut_ptr().cast::<u8>();
    bpf_iter_css_new(it, cgrp, 4);
    loop {
        let css = bpf_iter_css_next(it);
        if css.is_null() {
            break;
        }
        read_cgroup_xattr(
            ptr::with_exposed_provenance_mut(offset(load64(css, 0))),
            value,
        );
    }
    bpf_iter_css_destroy(it);
}

/// `progs/cgroup_read_xattr.c:24` to `:158`, the extended attributes of
/// cgroups read through `bpf_cgroup_read_xattr`, `cgrp_id` the number
/// `bpf_get_current_cgroup_id()` answers: the cgroup of `cgrp_id` past its
/// null check in a sleepable and a plain `lsm/socket_connect` program;
/// each of its ancestors through a css iterator in a plain program, in a
/// sleepable program outside an RCU region and in a sleepable program
/// inside one; the cgroup read past the null check of its ancestor of level
/// 1, in an `lsm` and in a `cgroup/sendmsg4` program. `__success`, and
/// `__failure __msg("kernel func bpf_iter_css_new requires RCU critical
/// section protection")` for the sleepable iterator outside the region: the
/// kernel loads six programs and ends the seventh.
const _: () = {
    #[inline(never)]
    fn trusted_cgroup_ptr_sleepable(cgrp_id: u64, value: &mut [u8; 16]) -> u64 {
        let cgrp = bpf_cgroup_from_id(cgrp_id);
        if cgrp.is_null() {
            return 0;
        }
        read_cgroup_xattr(cgrp, value);
        bpf_cgroup_release(cgrp);
        0
    }

    #[inline(never)]
    fn trusted_cgroup_ptr_non_sleepable(
        cgrp_id: u64,
        value: &mut [u8; 16],
    ) -> u64 {
        let cgrp = bpf_cgroup_from_id(cgrp_id);
        if cgrp.is_null() {
            return 0;
        }
        read_cgroup_xattr(cgrp, value);
        bpf_cgroup_release(cgrp);
        0
    }

    #[inline(never)]
    fn use_css_iter_non_sleepable(cgrp_id: u64, value: &mut [u8; 16]) -> u64 {
        let cgrp = bpf_cgroup_from_id(cgrp_id);
        if cgrp.is_null() {
            return 0;
        }
        read_ancestors_xattr(cgrp, value);
        bpf_cgroup_release(cgrp);
        0
    }

    #[inline(never)]
    fn use_css_iter_sleepable_missing_rcu_lock(cgrp_id: u64) -> u64 {
        let cgrp = bpf_cgroup_from_id(cgrp_id);
        if cgrp.is_null() {
            return 0;
        }
        let _it = MaybeUninit::<[u64; 3]>::uninit();
        ended();
        0
    }

    #[inline(never)]
    fn use_css_iter_sleepable_with_rcu_lock(
        cgrp_id: u64,
        value: &mut [u8; 16],
    ) -> u64 {
        bpf_rcu_read_lock();
        let cgrp = bpf_cgroup_from_id(cgrp_id);
        if !cgrp.is_null() {
            read_ancestors_xattr(cgrp, value);
            bpf_cgroup_release(cgrp);
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn use_bpf_cgroup_ancestor(cgrp_id: u64, value: &mut [u8; 16]) -> u64 {
        let cgrp = bpf_cgroup_from_id(cgrp_id);
        if cgrp.is_null() {
            return 0;
        }
        let ancestor = bpf_cgroup_ancestor(cgrp, 1);
        if !ancestor.is_null() {
            read_cgroup_xattr(cgrp, value);
            bpf_cgroup_release(ancestor);
        }
        bpf_cgroup_release(cgrp);
        0
    }

    #[inline(never)]
    fn cgroup_skb(cgrp_id: u64, value: &mut [u8; 16]) -> u64 {
        let cgrp = bpf_cgroup_from_id(cgrp_id);
        if cgrp.is_null() {
            return 0;
        }
        let ancestor = bpf_cgroup_ancestor(cgrp, 1);
        if !ancestor.is_null() {
            read_cgroup_xattr(cgrp, value);
            bpf_cgroup_release(ancestor);
        }
        bpf_cgroup_release(cgrp);
        0
    }

    holds!(
        trusted_cgroup_ptr_sleepable,
        trusted_cgroup_ptr_non_sleepable,
        use_css_iter_non_sleepable,
        use_css_iter_sleepable_with_rcu_lock,
        use_bpf_cgroup_ancestor,
        cgroup_skb,
        => [LinuxSafe, XDP]
    );
    breaks!(use_css_iter_sleepable_missing_rcu_lock => [LinuxSafe, XDP]);
};

/// `progs/sock_read_xattr.c:25` to `:54`, the extended attribute of the
/// socket inode read through `bpf_sock_read_xattr` into a dynptr over the
/// global `value`: from a sleepable and a plain `lsm/socket_connect`
/// program, and from a sleepable one past the check of the upper half of
/// `bpf_get_current_pid_tgid()` against the global `monitored_pid`, the
/// answer written into the global `read_ret`. `__success`: the kernel loads
/// the three programs.
const _: () = {
    #[inline(always)]
    fn read_xattr(sock: *mut u8, value: &mut [u8; 16]) {
        let mut value_ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_mem(
            value.as_mut_ptr(),
            16,
            0,
            value_ptr.as_mut_ptr().cast(),
        );
        bpf_sock_read_xattr(
            sock,
            b"user.bpf_test\0".as_ptr(),
            value_ptr.as_mut_ptr().cast(),
        );
    }

    #[inline(never)]
    fn trusted_sock_ptr_sleepable(sock: *mut u8, value: &mut [u8; 16]) -> u64 {
        read_xattr(sock, value);
        0
    }

    #[inline(never)]
    fn trusted_sock_ptr_non_sleepable(
        sock: *mut u8,
        value: &mut [u8; 16],
    ) -> u64 {
        read_xattr(sock, value);
        0
    }

    #[inline(never)]
    fn read_sock_xattr(
        sock: *mut u8,
        pid_tgid: u64,
        monitored_pid: &u32,
        value: &mut [u8; 16],
        read_ret: &mut i32,
    ) -> u64 {
        let pid = low32(pid_tgid >> 32);
        if pid != *monitored_pid {
            return 0;
        }
        let mut value_ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_mem(
            value.as_mut_ptr(),
            16,
            0,
            value_ptr.as_mut_ptr().cast(),
        );
        *read_ret = low32(bpf_sock_read_xattr(
            sock,
            b"user.bpf_test\0".as_ptr(),
            value_ptr.as_mut_ptr().cast(),
        ))
        .cast_signed();
        0
    }

    holds!(
        trusted_sock_ptr_sleepable,
        trusted_sock_ptr_non_sleepable,
        read_sock_xattr,
        => [LinuxSafe, XDP]
    );
};

/// `progs/string_kfuncs_success.c:13` to `:61`, the string kfuncs on the
/// global `char str[] = "hello world"` (12 bytes) and on string literals,
/// one program per row: the row names the program, the parameter that
/// carries `str`, and the call whose answer the program returns.
/// `SEC("syscall") __success` with `__retval` 0, 1, 0, 0, 0, 1, 1, 0, 0, 0,
/// 0, 0, -1, 1, 1, 11, `-ENOENT`, 1, 11, 1, 11, `-ENOENT`, 9, 11,
/// `-ENOENT`, 11, 11, 5, 2, 6, 6, `-ENOENT`, `-ENOENT`, 0, 0, 0, 0, 0,
/// `-ENOENT`, `-ENOENT`, `-ENOENT`, 0, 0, 0, 0, `-ENOENT`, `-ENOENT`,
/// `-ENOENT` and 0 in the order of the rows: the kernel loads the 48
/// programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro strings($($name:ident($s:ident) $call:expr;)+) {
        $(
            #[inline(never)]
            fn $name($s: &[u8; 12]) -> u64 {
                i64::from($call).cast_unsigned()
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    strings!(
        test_strcmp_eq(s) low32(bpf_strcmp(s.as_ptr(), b"hello world\0".as_ptr())).cast_signed();
        test_strcmp_neq(s) low32(bpf_strcmp(s.as_ptr(), b"hello\0".as_ptr())).cast_signed();
        test_strcasecmp_eq1(s) low32(bpf_strcasecmp(s.as_ptr(), b"hello world\0".as_ptr())).cast_signed();
        test_strcasecmp_eq2(s) low32(bpf_strcasecmp(s.as_ptr(), b"HELLO WORLD\0".as_ptr())).cast_signed();
        test_strcasecmp_eq3(s) low32(bpf_strcasecmp(s.as_ptr(), b"HELLO world\0".as_ptr())).cast_signed();
        test_strcasecmp_neq1(s) low32(bpf_strcasecmp(s.as_ptr(), b"hello\0".as_ptr())).cast_signed();
        test_strcasecmp_neq2(s) low32(bpf_strcasecmp(s.as_ptr(), b"HELLO\0".as_ptr())).cast_signed();
        test_strncasecmp_eq1(s) low32(bpf_strncasecmp(s.as_ptr(), b"hello world\0".as_ptr(), 11)).cast_signed();
        test_strncasecmp_eq2(s) low32(bpf_strncasecmp(s.as_ptr(), b"HELLO WORLD\0".as_ptr(), 11)).cast_signed();
        test_strncasecmp_eq3(s) low32(bpf_strncasecmp(s.as_ptr(), b"HELLO world\0".as_ptr(), 11)).cast_signed();
        test_strncasecmp_eq4(s) low32(bpf_strncasecmp(s.as_ptr(), b"hello\0".as_ptr(), 5)).cast_signed();
        test_strncasecmp_eq5(s) low32(bpf_strncasecmp(s.as_ptr(), b"hello world!\0".as_ptr(), 11)).cast_signed();
        test_strncasecmp_neq1(s) low32(bpf_strncasecmp(s.as_ptr(), b"hello!\0".as_ptr(), 6)).cast_signed();
        test_strncasecmp_neq2(s) low32(bpf_strncasecmp(s.as_ptr(), b"abc\0".as_ptr(), 3)).cast_signed();
        test_strchr_found(s) low32(bpf_strchr(s.as_ptr(), u64::from(b'e'))).cast_signed();
        test_strchr_null(s) low32(bpf_strchr(s.as_ptr(), u64::from(b'\0'))).cast_signed();
        test_strchr_notfound(s) low32(bpf_strchr(s.as_ptr(), u64::from(b'x'))).cast_signed();
        test_strchrnul_found(s) low32(bpf_strchrnul(s.as_ptr(), u64::from(b'e'))).cast_signed();
        test_strchrnul_notfound(s) low32(bpf_strchrnul(s.as_ptr(), u64::from(b'x'))).cast_signed();
        test_strnchr_found(s) low32(bpf_strnchr(s.as_ptr(), 5, u64::from(b'e'))).cast_signed();
        test_strnchr_null(s) low32(bpf_strnchr(s.as_ptr(), 12, u64::from(b'\0'))).cast_signed();
        test_strnchr_notfound(s) low32(bpf_strnchr(s.as_ptr(), 5, u64::from(b'w'))).cast_signed();
        test_strrchr_found(s) low32(bpf_strrchr(s.as_ptr(), i64::from(i32::from(b'l')).cast_unsigned())).cast_signed();
        test_strrchr_null(s) low32(bpf_strrchr(s.as_ptr(), i64::from(i32::from(b'\0')).cast_unsigned())).cast_signed();
        test_strrchr_notfound(s) low32(bpf_strrchr(s.as_ptr(), i64::from(i32::from(b'x')).cast_unsigned())).cast_signed();
        test_strlen(s) low32(bpf_strlen(s.as_ptr())).cast_signed();
        test_strnlen(s) low32(bpf_strnlen(s.as_ptr(), 12)).cast_signed();
        test_strspn(s) low32(bpf_strspn(s.as_ptr(), b"ehlo\0".as_ptr())).cast_signed();
        test_strcspn(s) low32(bpf_strcspn(s.as_ptr(), b"lo\0".as_ptr())).cast_signed();
        test_strstr_found(s) low32(bpf_strstr(s.as_ptr(), b"world\0".as_ptr())).cast_signed();
        test_strcasestr_found(s) low32(bpf_strcasestr(s.as_ptr(), b"woRLD\0".as_ptr())).cast_signed();
        test_strstr_notfound(s) low32(bpf_strstr(s.as_ptr(), b"hi\0".as_ptr())).cast_signed();
        test_strcasestr_notfound(s) low32(bpf_strcasestr(s.as_ptr(), b"hi\0".as_ptr())).cast_signed();
        test_strstr_empty(s) low32(bpf_strstr(s.as_ptr(), b"\0".as_ptr())).cast_signed();
        test_strcasestr_empty(s) low32(bpf_strcasestr(s.as_ptr(), b"\0".as_ptr())).cast_signed();
        test_strnstr_found1(_s) low32(bpf_strnstr(b"\0".as_ptr(), b"\0".as_ptr(), 0)).cast_signed();
        test_strnstr_found2(s) low32(bpf_strnstr(s.as_ptr(), b"hello\0".as_ptr(), 5)).cast_signed();
        test_strnstr_found3(s) low32(bpf_strnstr(s.as_ptr(), b"hello\0".as_ptr(), 6)).cast_signed();
        test_strnstr_notfound1(s) low32(bpf_strnstr(s.as_ptr(), b"hi\0".as_ptr(), 10)).cast_signed();
        test_strnstr_notfound2(s) low32(bpf_strnstr(s.as_ptr(), b"hello\0".as_ptr(), 4)).cast_signed();
        test_strnstr_notfound3(_s) low32(bpf_strnstr(b"\0".as_ptr(), b"a\0".as_ptr(), 0)).cast_signed();
        test_strnstr_empty(s) low32(bpf_strnstr(s.as_ptr(), b"\0".as_ptr(), 1)).cast_signed();
        test_strncasestr_found1(_s) low32(bpf_strncasestr(b"\0".as_ptr(), b"\0".as_ptr(), 0)).cast_signed();
        test_strncasestr_found2(s) low32(bpf_strncasestr(s.as_ptr(), b"heLLO\0".as_ptr(), 5)).cast_signed();
        test_strncasestr_found3(s) low32(bpf_strncasestr(s.as_ptr(), b"heLLO\0".as_ptr(), 6)).cast_signed();
        test_strncasestr_notfound1(s) low32(bpf_strncasestr(s.as_ptr(), b"hi\0".as_ptr(), 10)).cast_signed();
        test_strncasestr_notfound2(s) low32(bpf_strncasestr(s.as_ptr(), b"hello\0".as_ptr(), 4)).cast_signed();
        test_strncasestr_notfound3(_s) low32(bpf_strncasestr(b"\0".as_ptr(), b"a\0".as_ptr(), 0)).cast_signed();
        test_strncasestr_empty(s) low32(bpf_strncasestr(s.as_ptr(), b"\0".as_ptr(), 1)).cast_signed();
    );
};

/// `bpf_stream_printk(stream_id, fmt)` with no argument: the format with its
/// terminating zero handed to `bpf_stream_vprintk` with the empty argument
/// array of the macro.
#[inline(always)]
fn stream_printk(stream_id: i32, fmt: &[u8]) -> i32 {
    let param: [u64; 0] = [];
    low32(bpf_stream_vprintk(
        i64::from(stream_id).cast_unsigned(),
        fmt.as_ptr(),
        param.as_ptr().cast(),
        0,
    ))
    .cast_signed()
}

/// `bpf_repeat(n) body`: a `bpf_iter_num` iterator over `0` to `n`, the body
/// run while each step answers non-null, and the iterator destroyed past
/// the loop.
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

/// `progs/stream.c:49` to `:332`, the streams of a `syscall` program,
/// `BPF_STDOUT` 1 and `BPF_STDERR` 2, and `_STR` the 54 bytes of `x`:
/// `_STR` printed under `bpf_repeat(BPF_MAX_LOOPS)` (`8 * 1024 * 1024`)
/// until the stream answers `-ENOSPC` (`-28`) with the global `size` at
/// 99954, `size` growing by `sizeof(_STR) - 1` per step; `while (can_loop)`
/// to the timeout of the counter; a resilient lock taken twice through two
/// lookups of the same `arrmap` entry, the second lock answering the
/// deadlock; `"foo"` printed; and 4 bytes stored at, loaded from,
/// load-acquired from, exchanged at and compare-exchanged at `0x7fff` past
/// the arena pointer of `user_vm_start` (the field of the arena map),
/// unmapped, with `user_vm_start + 0x7fff` written into the global
/// `fault_addr`. `__success __retval(0)` with the `__stderr` lines of each
/// fault: the kernel loads the nine programs.
const _: () = {
    static ARRMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn stream_exhaust(size: &mut i32) -> u64 {
        *size = 0;
        repeat!(8 * 1024 * 1024 => {
            if stream_printk(1, b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\0") == -28
                && *size == 99954
            {
                return 0;
            }
            *size = size.wrapping_add(55 - 1);
        });
        1
    }

    #[inline(never)]
    fn stream_cond_break(mut count: u64) -> u64 {
        while !may_goto(&mut count) {}
        0
    }

    #[inline(never)]
    fn stream_deadlock() -> u64 {
        let arrmap = &raw const ARRMAP;
        let key0: i32 = 0;
        let lock = bpf_map_lookup_elem(arrmap, (&raw const key0).cast());
        if lock.is_null() {
            return 1;
        }
        let key1: i32 = 0;
        let nlock = bpf_map_lookup_elem(arrmap, (&raw const key1).cast());
        if nlock.is_null() {
            return 1;
        }
        if low32(bpf_res_spin_lock(lock)).cast_signed() != 0 {
            return 1;
        }
        if low32(bpf_res_spin_lock(nlock)).cast_signed() != 0 {
            bpf_res_spin_unlock(lock);
            return 0;
        }
        bpf_res_spin_unlock(nlock);
        bpf_res_spin_unlock(lock);
        1
    }

    #[inline(never)]
    fn stream_syscall() -> u64 {
        stream_printk(1, b"foo\0");
        0
    }

    #[inline(never)]
    fn stream_arena_write_fault(
        user_vm_start: u64,
        fault_addr: &mut u64,
    ) -> u64 {
        *fault_addr = user_vm_start.wrapping_add(0x7fff);
        let r1 = u64::from(low32(user_vm_start));
        let r2: u64 = 1;
        arena_store(r1.wrapping_add(0x7fff), 4, r2);
        0
    }

    #[inline(never)]
    fn stream_arena_read_fault(
        user_vm_start: u64,
        fault_addr: &mut u64,
    ) -> u64 {
        *fault_addr = user_vm_start.wrapping_add(0x7fff);
        let r1 = u64::from(low32(user_vm_start));
        let _r1 = arena_load(r1.wrapping_add(0x7fff), 4);
        0
    }

    #[inline(never)]
    fn stream_arena_load_acquire_fault(
        user_vm_start: u64,
        fault_addr: &mut u64,
    ) -> u64 {
        *fault_addr = user_vm_start.wrapping_add(0x7fff);
        let r1 = u64::from(low32(user_vm_start));
        let _r0: u64 = 1;
        arena_load(r1.wrapping_add(0x7fff), 4)
    }

    #[inline(never)]
    fn stream_arena_xchg_fault(
        user_vm_start: u64,
        fault_addr: &mut u64,
    ) -> u64 {
        *fault_addr = user_vm_start.wrapping_add(0x7fff);
        let r1 = u64::from(low32(user_vm_start));
        let r2: u64 = 1;
        polyasm_assert_ebpf_arena_xchg(r1.wrapping_add(0x7fff), 4, r2)
    }

    #[inline(never)]
    fn stream_arena_cmpxchg_fault(
        user_vm_start: u64,
        fault_addr: &mut u64,
    ) -> u64 {
        *fault_addr = user_vm_start.wrapping_add(0x7fff);
        let r1 = u64::from(low32(user_vm_start));
        let r0: u64 = 1;
        let r2: u64 = 2;
        polyasm_assert_ebpf_arena_cmpxchg(r1.wrapping_add(0x7fff), 4, r0, r2)
    }

    holds!(
        stream_exhaust,
        stream_cond_break,
        stream_deadlock,
        stream_syscall,
        stream_arena_write_fault,
        stream_arena_read_fault,
        stream_arena_load_acquire_fault,
        stream_arena_xchg_fault,
        stream_arena_cmpxchg_fault,
        => [LinuxSafe, XDP]
    );
};

/// `progs/stream.c:334` to `:434`: the static `subprog` and the timer
/// callback `timer_cb` each writing the address of `arena` into the global
/// `arena_ptr` and 1 into the unmapped arena pointer `0xdeadbeef`, the
/// callback armed on the `struct bpf_timer` of the 16-byte value of
/// `array`; the stack of the program printed to `BPF_STDERR` and to the
/// stream `0xbadcafe`, which answers `-ENOENT`; and `_STR` and the stack
/// printed under `bpf_spin_lock` of the global `block`. `SEC("syscall")
/// __success` with `__retval(0)`, `__retval(0)`, `__retval(0)`,
/// `__retval(-2)` and `__retval(0)`: the kernel loads the five programs.
const _: () = {
    static ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0);

    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 1, BPF_F_MMAPABLE);
    static mut ARENA_PTR: *const BpfMap = ptr::null();

    #[inline(never)]
    fn subprog() {
        let addr = i64::from(0xdeadbeef_u32.cast_signed()).cast_unsigned();
        // SAFETY: `ARENA_PTR` names the global `arena_ptr` of the program,
        // which its functions reach alone.
        unsafe { *(&raw mut ARENA_PTR) = &raw const ARENA };
        arena_store(addr, 4, 1);
    }

    #[inline(never)]
    fn stream_arena_subprog_fault() -> u64 {
        subprog();
        0
    }

    #[inline(never)]
    extern "C" fn timer_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let addr = i64::from(0xdeadbeef_u32.cast_signed()).cast_unsigned();
        // SAFETY: `ARENA_PTR` names the global `arena_ptr` of the program,
        // which its functions reach alone.
        unsafe { *(&raw mut ARENA_PTR) = &raw const ARENA };
        arena_store(addr, 4, 1);
        0
    }

    #[inline(never)]
    fn stream_arena_callback_fault() -> u64 {
        let array = &raw const ARRAY;
        let key: i32 = 0;
        let arr_timer = bpf_map_lookup_elem(array, (&raw const key).cast());
        if arr_timer.is_null() {
            return 0;
        }
        bpf_timer_init(arr_timer, array, 1);
        bpf_timer_set_callback(arr_timer, timer_cb);
        bpf_timer_start(arr_timer, 0, 0);
        0
    }

    #[inline(never)]
    fn stream_print_stack_kfunc() -> u64 {
        i64::from(low32(bpf_stream_print_stack(2)).cast_signed())
            .cast_unsigned()
    }

    #[inline(never)]
    fn stream_print_stack_invalid_id() -> u64 {
        i64::from(low32(bpf_stream_print_stack(0xbadcafe)).cast_signed())
            .cast_unsigned()
    }

    #[inline(never)]
    fn stream_print_kfuncs_locked(block: &mut [u8; 4]) -> u64 {
        bpf_spin_lock(block.as_mut_ptr());
        let mut ret = stream_printk(
            1,
            b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\0",
        );
        if ret == 0 {
            ret = low32(bpf_stream_print_stack(2)).cast_signed();
        }
        bpf_spin_unlock(block.as_mut_ptr());
        i64::from(ret).cast_unsigned()
    }

    holds!(
        stream_arena_subprog_fault,
        stream_arena_callback_fault,
        stream_print_stack_kfunc,
        stream_print_stack_invalid_id,
        stream_print_kfuncs_locked,
        => [LinuxSafe, XDP]
    );
};

/// `progs/stream_fail.c:9` to `:31`: `bpf_stream_vprintk(BPF_STDOUT, "",
/// args, 0)` with `args` `NULL`, the scalar `(void *)46`, and the format the
/// context pointer. `SEC("syscall")` with `__failure` and
/// `__msg("Possibly NULL pointer passed")`, `__msg("R3 type=scalar
/// expected=")` and `__msg("R2 doesn't point to a const string")`: the
/// kernel ends the three calls.
const _: () = {
    #[inline(never)]
    fn stream_vprintk_null_arg() -> u64 {
        bpf_stream_vprintk(1, b"\0".as_ptr(), ptr::null(), 0);
        0
    }

    #[inline(never)]
    fn stream_vprintk_scalar_arg() -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn stream_vprintk_string_arg(_context: *const u8) -> u64 {
        ended();
        0
    }

    breaks!(
        stream_vprintk_null_arg,
        stream_vprintk_scalar_arg,
        stream_vprintk_string_arg,
        => [LinuxSafe, XDP]
    );
};

/// `*(u8 *)(pointer + off)` through an untrusted pointer: the probe load of
/// 1 byte the kernel translates it to, zero where the address faults.
#[inline(always)]
fn probe8(pointer: *const u8, off: isize) -> u64 {
    let mut byte = 0_u8;
    bpf_probe_read_kernel(&raw mut byte, 1, pointer.wrapping_offset(off));
    u64::from(byte)
}

/// `*(u16 *)(pointer + off)` through an untrusted pointer: the probe load
/// of 2 bytes the kernel translates it to, zero where the address faults.
#[inline(always)]
fn probe16(pointer: *const u8, off: isize) -> u64 {
    let mut half = 0_u16;
    bpf_probe_read_kernel(
        (&raw mut half).cast(),
        2,
        pointer.wrapping_offset(off),
    );
    u64::from(half)
}

/// `*(u32 *)(pointer + off)` through an untrusted pointer: the probe load
/// of 4 bytes the kernel translates it to, zero where the address faults.
#[inline(always)]
fn probe32(pointer: *const u8, off: isize) -> u64 {
    let mut word = 0_u32;
    bpf_probe_read_kernel(
        (&raw mut word).cast(),
        4,
        pointer.wrapping_offset(off),
    );
    u64::from(word)
}

/// `*(u64 *)(pointer + off)` through an untrusted pointer: the probe load
/// of 8 bytes the kernel translates it to, zero where the address faults.
#[inline(always)]
fn probe64(pointer: *const u8, off: isize) -> u64 {
    let mut word = 0_u64;
    bpf_probe_read_kernel(
        (&raw mut word).cast(),
        8,
        pointer.wrapping_offset(off),
    );
    word
}

/// `progs/mem_rdonly_untrusted.c:9` to `:166`, loads through the read-only
/// untrusted memory `bpf_rdonly_cast(obj, 0)` answers, each a probe load:
/// the first byte of the `pathname` of `task->nameidata` (`idata`, an
/// untrusted pointer, and `off` the field offset the loader writes); byte
/// `0x7fff` of the cast of 0; the `int` of a cast of a frame local; a
/// billion `int` loads walking up from the cast of 0 under `bpf_for`; a
/// store, an atomic add and a compare-and-exchange through the cast of a
/// frame local; the cast of 0 handed to `bpf_kfunc_trusted_num_test` and to
/// `bpf_copy_from_user`; and the 8 bytes at a pointer the static
/// `get_some_addr` answers, a cast of 0 to `struct sock` (`sock_id`, the
/// kernel BTF id the loader writes) or to read-only memory by
/// `bpf_get_prandom_u32()`. `__success` with `__log_level(2)` and its
/// `__msg` lines, `__retval(0)`, `__retval(1)`, `__success`, `__failure
/// __msg("cannot write into rdonly_untrusted_mem")` (three times),
/// `__failure __msg("invalid access to memory, mem_size=0 off=0 size=4")
/// __msg("R1 min value is outside of the allowed memory range")`,
/// `SEC("?fentry.s/" SYS_PREFIX "sys_getpgid") __failure __msg("R1
/// type=rdonly_untrusted_mem expected=")` and `__success __retval(0)`: the
/// kernel loads five programs and ends the other five.
const _: () = {
    #[inline(never)]
    fn btf_id_to_ptr_mem(idata: *const u8, off: u64) -> u64 {
        let _task = bpf_get_current_task_btf();
        let r7 = idata.wrapping_add(offset(off));
        let r8: *const u8 =
            ptr::with_exposed_provenance(offset(probe64(r7, 0)));
        probe8(r8, 0)
    }

    #[inline(never)]
    fn ldx_is_ok_bad_addr() -> u64 {
        let p = bpf_rdonly_cast(ptr::null(), 0);
        i64::from(low8(probe8(p, 0x7fff)).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn ldx_is_ok_good_addr() -> u64 {
        let v: i32 = 1;
        let p = bpf_rdonly_cast((&raw const v).cast(), 0);
        i64::from(low32(probe32(p, 0)).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn offset_not_tracked() -> u64 {
        let mut p = bpf_rdonly_cast(ptr::null(), 0);
        let mut s: i32 = 0;
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, i64::from(1000 * 1000 * 1000).cast_unsigned());
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if !(0..1000 * 1000 * 1000).contains(&i) {
                break;
            }
            p = p.wrapping_add(4);
            s = s.wrapping_add(low32(probe32(p, 0)).cast_signed());
        }
        bpf_iter_num_destroy(it);
        i64::from(s).cast_unsigned()
    }

    #[inline(never)]
    fn stx_not_ok() -> u64 {
        let v: i32 = 1;
        let _p = bpf_rdonly_cast((&raw const v).cast(), 0);
        ended();
        0
    }

    #[inline(never)]
    fn atomic_not_ok() -> u64 {
        let v: i32 = 1;
        let _p = bpf_rdonly_cast((&raw const v).cast(), 0);
        ended();
        0
    }

    #[inline(never)]
    fn atomic_rmw_not_ok() -> u64 {
        let v: i64 = 1;
        let _p = bpf_rdonly_cast((&raw const v).cast(), 0);
        ended()
    }

    #[inline(never)]
    fn kfunc_param_not_ok() -> u64 {
        let _p = bpf_rdonly_cast(ptr::null(), 0);
        ended();
        0
    }

    #[inline(never)]
    fn helper_param_not_ok() -> u64 {
        let _p = bpf_rdonly_cast(ptr::null(), 0);
        ended();
        0
    }

    #[inline(never)]
    fn get_some_addr(sock_id: u32) -> *const u8 {
        if low32(bpf_get_prandom_u32()) != 0 {
            bpf_rdonly_cast(ptr::null(), u64::from(sock_id))
        } else {
            bpf_rdonly_cast(ptr::null(), 0)
        }
    }

    #[inline(never)]
    fn mixed_mem_type(sock_id: u32) -> u64 {
        let p = get_some_addr(sock_id);
        probe64(p, 0)
    }

    holds!(
        btf_id_to_ptr_mem,
        ldx_is_ok_bad_addr,
        ldx_is_ok_good_addr,
        offset_not_tracked,
        mixed_mem_type,
        => [LinuxSafe, XDP]
    );
    breaks!(
        stx_not_ok,
        atomic_not_ok,
        atomic_rmw_not_ok,
        kfunc_param_not_ok,
        helper_param_not_ok,
        => [LinuxSafe, XDP]
    );
};

/// `progs/mem_rdonly_untrusted.c:167` to `:399`, one load reached through
/// two pointers chosen by the global `zero`: an 8-byte reservation of
/// `ringbuf` holding 42 or the cast of 0 to `struct sock`; the 4-byte
/// reservation or `&task->nameidata->flags` (`nameidata_flags`, a plain
/// BTF pointer the kernel walks to); a slice of a dynptr over the global
/// `dynptr_data` (8 bytes) or `&task->nameidata->flags`; the reservation or
/// the read-only cast of 0; the value of the array map `array` or the cast
/// of 0; and a frame local or the cast of 0. `SEC("socket")` with
/// `__success __log_level(2)` and its `__msg` lines with `__retval(0)` four
/// times, and `__failure __msg("same insn cannot be used with different
/// pointers")` twice: the kernel loads the first four programs, probing the
/// untrusted side of the load, and ends the load of the last two.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn mixed_mem_untrusted_btf_id_type(zero: &i32, sock_id: u32) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let p = bpf_ringbuf_reserve(ringbuf, 8, 0);
        if p.is_null() {
            return 1;
        }
        store64(p, 0, 42);
        let q = bpf_rdonly_cast(ptr::null(), u64::from(sock_id));
        let v = if *zero != 0 {
            load64(p, 0)
        } else {
            probe64(q, 0)
        };
        bpf_ringbuf_discard(p, 0);
        v
    }

    #[inline(never)]
    fn mixed_mem_btf_id_type(zero: &i32, nameidata_flags: *const u8) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let p = bpf_ringbuf_reserve(ringbuf, 4, 0);
        if p.is_null() {
            return 1;
        }
        store32(p, 0, 42);
        let _task = bpf_get_current_task_btf();
        let q = nameidata_flags;
        let v = if *zero != 0 {
            load32(p, 0)
        } else {
            probe32(q, 0)
        };
        bpf_ringbuf_discard(p, 0);
        v
    }

    #[inline(never)]
    fn mixed_rdonly_mem_btf_id_type(
        dynptr_data: &mut [u8; 8],
        zero: &i32,
        nameidata_flags: *const u8,
    ) -> u64 {
        let mut dptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buf = [0_u8; 4];
        if bpf_dynptr_from_mem(
            dynptr_data.as_mut_ptr(),
            8,
            0,
            dptr.as_mut_ptr().cast(),
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        let p = bpf_dynptr_slice(dptr.as_ptr().cast(), 0, buf.as_mut_ptr(), 4);
        if p.is_null() {
            return 1;
        }
        let _task = bpf_get_current_task_btf();
        let q = nameidata_flags;
        if *zero != 0 {
            load32(p, 0)
        } else {
            probe32(q, 0)
        }
    }

    #[inline(never)]
    fn mixed_mem_mem_type(zero: &i32) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let p = bpf_ringbuf_reserve(ringbuf, 8, 0);
        if p.is_null() {
            return 1;
        }
        store64(p, 0, 42);
        let q = bpf_rdonly_cast(ptr::null(), 0);
        let v = if *zero == 0 {
            probe64(q, 0)
        } else {
            load64(p, 0)
        };
        bpf_ringbuf_discard(p, 0);
        v
    }

    #[inline(never)]
    fn mixed_map_value_mem_type(p: Option<&[u8; 8]>, zero: &i32) -> u64 {
        let _key: u32 = 0;
        let Some(p) = p else {
            return 1;
        };
        let q = bpf_rdonly_cast(ptr::null(), 0);
        if *zero == 0 {
            let _q = q;
            return ended();
        }
        load64(p.as_ptr(), 0)
    }

    #[inline(never)]
    fn mixed_stack_mem_type(zero: &i32) -> u64 {
        let p = bpf_rdonly_cast(ptr::null(), 0);
        let s: u64 = 42;
        if *zero == 0 {
            let _p = p;
            return ended();
        }
        s
    }

    holds!(
        mixed_mem_untrusted_btf_id_type,
        mixed_mem_btf_id_type,
        mixed_rdonly_mem_btf_id_type,
        mixed_mem_mem_type,
        => [LinuxSafe, XDP]
    );
    breaks!(mixed_map_value_mem_type, mixed_stack_mem_type, => [LinuxSafe, XDP]);
};

/// `progs/mem_rdonly_untrusted.c:401` to `:478`: `combine` of the global
/// `u8 global[] = {0x11, ..., 0x99}` cast read-only, the upper byte of its
/// 8 bytes shifted to bits 24, the upper byte of its 4 bytes to bits 16,
/// the upper byte of its 2 bytes to bits 8 and its first byte, at the cast
/// and one byte past it; a null check of the cast of 0 returning the global
/// `__weak` `return_one`; and the cast of a frame local added to the scalar
/// 0 and loaded. `SEC("socket")` with `__retval(0x88442211)`,
/// `__retval(0x99553322)`, `__success __retval(1)` and `__success
/// __retval(1)`: the kernel loads the four programs.
const _: () = {
    #[inline(always)]
    fn combine(p: *const u8) -> u64 {
        let mut acc: u64 = 0;
        acc |= (probe64(p, 0) >> 56) << 24;
        acc |= (probe32(p, 0) >> 24) << 16;
        acc |= (probe16(p, 0) >> 8) << 8;
        acc |= probe8(p, 0);
        acc
    }

    #[inline(never)]
    fn diff_size_access(global: &[u8; 9]) -> u64 {
        u64::from(low32(combine(bpf_rdonly_cast(global.as_ptr(), 0))))
    }

    #[inline(never)]
    fn misaligned_access(global: &[u8; 9]) -> u64 {
        u64::from(low32(combine(
            bpf_rdonly_cast(global.as_ptr(), 0).wrapping_add(1),
        )))
    }

    #[inline(never)]
    fn return_one() -> i32 {
        global();
        1
    }

    #[inline(never)]
    fn null_check() -> u64 {
        let p = bpf_rdonly_cast(ptr::null(), 0);
        if p.is_null() {
            return i64::from(return_one()).cast_unsigned();
        }
        0
    }

    #[inline(never)]
    fn ldx_is_ok_commuted_addr() -> u64 {
        let v: i32 = 1;
        let p = bpf_rdonly_cast((&raw const v).cast(), 0);
        let mut derived: u64 = 0;
        derived = derived.wrapping_add(address(p));
        let derived: *const u8 = ptr::with_exposed_provenance(offset(derived));
        i64::from(low32(probe32(derived, 0)).cast_signed()).cast_unsigned()
    }

    holds!(
        diff_size_access,
        misaligned_access,
        null_check,
        ldx_is_ok_commuted_addr,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_wakeup_source.c:24` to `:90`: under the read lock of the
/// wakeup sources, at most `MAX_LOOP_ITER` (1000) steps of `bpf_for` walk
/// the list from `bpf_wakeup_sources_get_head()`, each probing `pos->next`,
/// stopping at null or the head, reserving a 200-byte `struct
/// wakeup_event_t` of `rb`, casting `pos - offsetof(struct wakeup_source,
/// entry)` to `struct wakeup_source` (`entry` 16, `total_time` 96,
/// `max_time` 104, `last_time` 112, `start_prevent_time` 120,
/// `prevent_sleep_time` 128, `event_count` 136, `active_count` 144,
/// `expire_count` 160, `wakeup_count` 168, the bits `active` and
/// `autosleep_enabled` of byte 184 on x86-64), probing its fields, filling
/// the event and its 128-byte `name` and submitting it; the lock released
/// past the loop. `SEC("syscall") __success __retval(0)`: the kernel loads
/// the program.
const _: () = {
    static RB: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 65536, 0);

    #[inline(never)]
    fn iterate_wakeupsources() -> u64 {
        let rb = &raw const RB;
        let head = bpf_wakeup_sources_get_head();
        let mut pos = head;
        let lock = bpf_wakeup_sources_read_lock();
        if lock.is_null() {
            return 0;
        }
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, 1000);
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if !(0..1000).contains(&i) {
                break;
            }
            let next: *const u8 = ptr::with_exposed_provenance(offset(pos));
            if bpf_probe_read_kernel((&raw mut pos).cast(), 8, next)
                .cast_signed()
                != 0
                || pos == 0
                || pos == head
            {
                break;
            }
            let e = bpf_ringbuf_reserve(rb, 200, 0);
            if e.is_null() {
                break;
            }
            let ws = bpf_rdonly_cast(
                ptr::with_exposed_provenance(offset(pos.wrapping_sub(16))),
                0,
            );
            let mut active_time: i64 = 0;
            let bits = probe8(ws, 184);
            let active = bits & 1 != 0;
            let autosleep_enable = bits & 2 != 0;
            let last_time = probe64(ws, 112).cast_signed();
            let mut max_time = probe64(ws, 104).cast_signed();
            let mut prevent_sleep_time = probe64(ws, 128).cast_signed();
            let mut total_time = probe64(ws, 96).cast_signed();
            if active {
                let curr_time = bpf_ktime_get_ns().cast_signed();
                let prevent_time = probe64(ws, 120).cast_signed();
                if curr_time > last_time {
                    active_time = curr_time.wrapping_sub(last_time);
                }
                total_time = total_time.wrapping_add(active_time);
                if active_time > max_time {
                    max_time = active_time;
                }
                if autosleep_enable && curr_time > prevent_time {
                    prevent_sleep_time = prevent_sleep_time
                        .wrapping_add(curr_time.wrapping_sub(prevent_time));
                }
            }
            store64(e, 0, probe64(ws, 144));
            store64(e, 8, active_time.cast_unsigned());
            store64(e, 16, probe64(ws, 136));
            store64(e, 24, probe64(ws, 160));
            store64(e, 32, last_time.cast_unsigned());
            store64(e, 40, max_time.cast_unsigned());
            store64(e, 48, prevent_sleep_time.cast_unsigned());
            store64(e, 56, total_time.cast_unsigned());
            store64(e, 64, probe64(ws, 168));
            let name: *const u8 =
                ptr::with_exposed_provenance(offset(probe64(ws, 0)));
            if bpf_probe_read_kernel_str(e.wrapping_add(72), 128, name)
                .cast_signed()
                < 0
            {
                store8(e, 72, 0);
            }
            bpf_ringbuf_submit(e, 0);
        }
        bpf_iter_num_destroy(it);
        bpf_wakeup_sources_read_unlock(lock);
        0
    }

    holds!(iterate_wakeupsources => [LinuxSafe, XDP]);
};

/// `progs/wakeup_source_fail.c:14` to `:74`: the read lock of the wakeup
/// sources taken past its null check and kept to the exit; its first 4
/// bytes loaded; the scalar `0x1` and `NULL` handed to
/// `bpf_wakeup_sources_read_unlock`; and `head->next` loaded through the
/// scalar `bpf_wakeup_sources_get_head()` answers. `SEC("syscall")
/// __failure` with `__msg("BPF_EXIT instruction in main prog would lead to
/// reference leak")`, `__msg("access beyond struct")`, `__msg("release
/// kfunc bpf_wakeup_sources_read_unlock expects referenced PTR_TO_BTF_ID
/// passed to R1")`, `__msg("Possibly NULL pointer passed to trusted")` and
/// `__msg("R0 invalid mem access 'scalar'")`: the kernel ends the five
/// programs.
const _: () = {
    #[inline(never)]
    fn wakeup_source_lock_no_unlock() -> u64 {
        let lock = bpf_wakeup_sources_read_lock();
        if lock.is_null() {
            return 0;
        }
        0
    }

    #[inline(never)]
    fn wakeup_source_access_lock_fields() -> u64 {
        let lock = bpf_wakeup_sources_read_lock();
        if lock.is_null() {
            return 0;
        }
        ended()
    }

    #[inline(never)]
    fn wakeup_source_unlock_no_lock() -> u64 {
        let _lock: u64 = 0x1;
        ended();
        0
    }

    #[inline(never)]
    fn wakeup_source_unlock_null() -> u64 {
        bpf_wakeup_sources_read_unlock(ptr::null_mut());
        0
    }

    #[inline(never)]
    fn wakeup_source_unsafe_dereference() -> u64 {
        let _head = bpf_wakeup_sources_get_head();
        ended()
    }

    breaks!(
        wakeup_source_lock_no_unlock,
        wakeup_source_access_lock_fields,
        wakeup_source_unlock_no_lock,
        wakeup_source_unlock_null,
        wakeup_source_unsafe_dereference,
        => [LinuxSafe, XDP]
    );
};

/// `progs/kfunc_call_fail.c:9` to `:230`, the programs
/// `prog_tests/kfunc_call.c` loads alone through `bpf_program__set_autoload`
/// (`kfunc_tests[]`, `verify_fail`): the lock `kfunc_call_lock` of `.data.A`
/// held across `bpf_kfunc_trigger_ctx_check`; the 24 bytes of `struct
/// syscall_test_args` (`data[16]` 0, `size` 16) of a `syscall` context
/// handed to `bpf_kfunc_call_test_mem_len_pass1` with 25 bytes and with 24
/// bytes at a context the run passes as null; the memory of
/// `bpf_kfunc_call_test_get_rdonly_mem` (8 bytes) written; the memory of
/// `bpf_kfunc_call_test_get_rdwr_mem` (8 bytes) read past the release of its
/// object; the `int` at 32 of the 8 read-only bytes; the `int` at 0 of a
/// buffer of 0 bytes; a size of `0xffffffffffffff40` loaded with `ld_imm64`;
/// a size read from the global `not_const_size`;
/// `bpf_kfunc_call_test_acq_rdonly_mem` and its release; and the scalar 10
/// handed to `bpf_kfunc_call_test_pass_ctx`. `SYSCALL_NULL_CTX_FAIL` with
/// `-EINVAL` and "processed 4 insns" (twice), the load stated by
/// `ASSERT_OK(err, "unexpected load error")`, and `TC_FAIL` with 0 and "R0
/// cannot write into rdonly_mem", "invalid mem access 'scalar'", "min value
/// is outside of the allowed memory range" (twice), "allocation size exceeds
/// u32 max", "is not a const", "acquire kernel function does not return
/// PTR_TO_BTF_ID", "R1 expected pointer to ctx, but got scalar" and
/// "function calls are not allowed while holding a lock", the load stated by
/// `ASSERT_ERR(err, "unexpected load success")`: the kernel loads the two
/// `syscall` programs, whose runs end at the size of the context, and ends
/// the other nine.
const _: () = {
    #[inline(never)]
    fn kfunc_call_test_spin_lock_unsafe(kfunc_call_lock: &mut [u8; 4]) -> u64 {
        bpf_spin_lock(kfunc_call_lock.as_mut_ptr());
        bpf_kfunc_trigger_ctx_check();
        bpf_spin_unlock(kfunc_call_lock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn kfunc_syscall_test_fail(context: &mut [u8; 65535]) -> u64 {
        bpf_kfunc_call_test_mem_len_pass1(
            context.as_mut_ptr(),
            i64::from(24 + 1).cast_unsigned(),
        );
        0
    }

    #[inline(never)]
    fn kfunc_syscall_test_null_fail(context: &mut [u8; 65535]) -> u64 {
        bpf_kfunc_call_test_mem_len_pass1(context.as_mut_ptr(), 24);
        0
    }

    #[inline(never)]
    fn kfunc_call_test_get_mem_fail_rdonly() -> u64 {
        let mut s: u64 = 0;
        let mut ret: i32 = 0;
        let pt = bpf_kfunc_call_test_acquire(&raw mut s);
        if !pt.is_null() {
            let p = bpf_kfunc_call_test_get_rdonly_mem(
                pt,
                i64::from(2 * 4).cast_unsigned(),
            );
            if p.is_null() {
                ret = -1;
            } else {
                ended();
            }
            bpf_kfunc_call_test_release(pt);
        }
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn kfunc_call_test_get_mem_fail_use_after_free() -> u64 {
        let mut s: u64 = 0;
        let mut p: *mut i32 = ptr::null_mut();
        let mut ret: u64 = 0;
        let pt = bpf_kfunc_call_test_acquire(&raw mut s);
        if !pt.is_null() {
            p = bpf_kfunc_call_test_get_rdwr_mem(
                pt,
                i64::from(2 * 4).cast_unsigned(),
            );
            if p.is_null() {
                ret = i64::from(-1_i32).cast_unsigned();
            } else {
                store32(p.cast(), 0, 42);
                ret = load32(p.cast(), 4);
            }
            bpf_kfunc_call_test_release(pt);
        }
        if !p.is_null() {
            ret = load32(p.cast(), 0);
        }
        ret
    }

    #[inline(never)]
    fn kfunc_call_test_get_mem_fail_oob() -> u64 {
        let mut s: u64 = 0;
        let mut ret: u64 = 0;
        let pt = bpf_kfunc_call_test_acquire(&raw mut s);
        if !pt.is_null() {
            let p = bpf_kfunc_call_test_get_rdonly_mem(
                pt,
                i64::from(2 * 4).cast_unsigned(),
            );
            if p.is_null() {
                ret = i64::from(-1_i32).cast_unsigned();
            } else {
                ret = load32(p.cast(), 4 * (2 * 4));
            }
            bpf_kfunc_call_test_release(pt);
        }
        ret
    }

    #[inline(never)]
    fn kfunc_call_test_get_mem_fail_zero_size() -> u64 {
        let mut s: u64 = 0;
        let mut ret: u64 = 0;
        let pt = bpf_kfunc_call_test_acquire(&raw mut s);
        if !pt.is_null() {
            let p = bpf_kfunc_call_test_get_rdwr_mem(pt, 0);
            if p.is_null() {
                ret = i64::from(-1_i32).cast_unsigned();
            } else {
                ret = load32(p.cast(), 0);
            }
            bpf_kfunc_call_test_release(pt);
        }
        ret
    }

    #[inline(never)]
    fn kfunc_call_test_get_mem_fail_oversized() -> u64 {
        let mut s: u64 = 0;
        let pt = bpf_kfunc_call_test_acquire(&raw mut s);
        if !pt.is_null() {
            let _r2: u64 = 0xffffffffffffff40;
            ended();
            bpf_kfunc_call_test_release(pt);
        }
        0
    }

    #[inline(never)]
    fn kfunc_call_test_get_mem_fail_not_const(not_const_size: &i32) -> u64 {
        let mut s: u64 = 0;
        let pt = bpf_kfunc_call_test_acquire(&raw mut s);
        if !pt.is_null() {
            let _size = *not_const_size;
            ended();
            bpf_kfunc_call_test_release(pt);
        }
        0
    }

    #[inline(never)]
    fn kfunc_call_test_mem_acquire_fail() -> u64 {
        let mut s: u64 = 0;
        let pt = bpf_kfunc_call_test_acquire(&raw mut s);
        if !pt.is_null() {
            bpf_kfunc_call_test_acq_rdonly_mem(
                pt,
                i64::from(2 * 4).cast_unsigned(),
            );
            ended();
            bpf_kfunc_call_test_release(pt);
        }
        0
    }

    #[inline(never)]
    fn kfunc_call_test_pointer_arg_type_mismatch() -> u64 {
        bpf_kfunc_call_test_pass_ctx(ptr::with_exposed_provenance(10));
        0
    }

    holds!(
        kfunc_syscall_test_fail,
        kfunc_syscall_test_null_fail,
        => [LinuxSafe, XDP]
    );
    breaks!(
        kfunc_call_test_spin_lock_unsafe,
        kfunc_call_test_get_mem_fail_rdonly,
        kfunc_call_test_get_mem_fail_use_after_free,
        kfunc_call_test_get_mem_fail_oob,
        kfunc_call_test_get_mem_fail_zero_size,
        kfunc_call_test_get_mem_fail_oversized,
        kfunc_call_test_get_mem_fail_not_const,
        kfunc_call_test_mem_acquire_fail,
        kfunc_call_test_pointer_arg_type_mismatch,
        => [LinuxSafe, XDP]
    );
};

/// `progs/kfunc_call_test.c:10` to `:325`, the programs
/// `kfunc_call_test__open_and_load` loads together: the lock
/// `kfunc_call_lock` of `.data.A` held across the `KF_SPINLOCK_SAFE`
/// `bpf_testmod_test_mod_kfunc(42)`; `bpf_kfunc_call_test5` on the constants
/// `0xFF`, `0xFFFF` and `0xFFFFffff`, on the low 8, 16 and 32 bits of
/// `bpf_get_prandom_u32()` and on their products with those constants,
/// after `skb->sk` passes its null check and `bpf_sk_fullsock`; the same
/// products in `asm`, multiplied on 64 bits, with `r7 = 0xFFFFffff`
/// sign-extended; `bpf_kfunc_call_test4(-3, -30, -200, -1000)`, returning
/// `(tmp >> 32) + tmp`; `bpf_kfunc_call_test2(sk, 1, 2)`;
/// `bpf_kfunc_call_test1(sk, 1, a | 2, 3, a | 4)` for `a = 1ULL << 32`,
/// returning the sum of its two halves; the fields `a` (0) and `b` (4) of
/// the reference `bpf_kfunc_call_test_acquire` answers; the context, the
/// zeroed `struct prog_test_pass1` (16 bytes) and `struct prog_test_pass2`
/// (88 bytes) and the locals `a` (2 bytes), `b` (8), `c` (8), `d` (1) and
/// `e` (4) handed to the pass kfuncs, and `&b` with `-1` to
/// `bpf_kfunc_call_test_mem_len_fail2`; the `syscall` context of `struct
/// syscall_test_args` handed with 16 bytes, 24 bytes and `size` past the
/// check `size > sizeof(args->data)`, and with 0 bytes; the writable and the
/// read-only memory of the reference, 8 bytes each; the unused argument
/// `0xdeadbeef`; and the context `bpf_testmod_ctx_create` answers, moved
/// into the kptr field `ctx` (0) of the one value of `ctx_map`.
/// `TC_TEST(kfunc_call_test_spin_lock_safe, 0)`, `TC_TEST(kfunc_call_test1,
/// 12)`, `TC_TEST(kfunc_call_test2, 3)`, `TC_TEST(kfunc_call_test4, -1234)`,
/// `TC_TEST(kfunc_call_test5, 0)`, `TC_TEST(kfunc_call_test5_asm, 0)`,
/// `TC_TEST(kfunc_call_test_ref_btf_id, 0)`,
/// `TC_TEST(kfunc_call_test_get_mem, 42)`, `SYSCALL_TEST(kfunc_syscall_test,
/// 0)`, `SYSCALL_NULL_CTX_TEST(kfunc_syscall_test_null, 0)`,
/// `TC_TEST(kfunc_call_test_static_unused_arg, 0)` and
/// `TC_TEST(kfunc_call_ctx, 0)` of `prog_tests/kfunc_call.c`, each stated
/// by `ASSERT_OK_PTR(kfunc_call_test__open_and_load())`, which loads
/// `kfunc_call_test_pass` with them: the kernel loads the thirteen
/// programs.
const _: () = {
    #[inline(never)]
    fn kfunc_call_test_spin_lock_safe(kfunc_call_lock: &mut [u8; 4]) -> u64 {
        bpf_spin_lock(kfunc_call_lock.as_mut_ptr());
        bpf_testmod_test_mod_kfunc(42);
        bpf_spin_unlock(kfunc_call_lock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn kfunc_call_test5(sk: *const u8, prandom: u32) -> u64 {
        if sk.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let sk = bpf_sk_fullsock(sk.cast());
        if sk.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let ret =
            low32(bpf_kfunc_call_test5(0xFF, 0xFFFF, 0xFFFFffff)).cast_signed();
        if ret != 0 {
            return i64::from(ret).cast_unsigned();
        }
        let val32 = prandom;
        let val16 = low16(u64::from(val32 & 0xFFFF));
        let val8 = low8(u64::from(val32 & 0xFF));
        let ret = low32(bpf_kfunc_call_test5(
            u64::from(val8),
            u64::from(val16),
            u64::from(val32),
        ))
        .cast_signed();
        if ret != 0 {
            return i64::from(ret).cast_unsigned();
        }
        let ret = low32(bpf_kfunc_call_test5(
            u64::from(val8.wrapping_mul(0xFF)),
            u64::from(val16.wrapping_mul(0xFFFF)),
            u64::from(val32.wrapping_mul(0xFFFFffff)),
        ))
        .cast_signed();
        if ret != 0 {
            return i64::from(ret).cast_unsigned();
        }
        0
    }

    #[inline(never)]
    fn kfunc_call_test5_asm(prandom: u64) -> u64 {
        let r6 = prandom;
        let mut r1 = r6;
        r1 &= 0xFF;
        let r7 = i64::from(0xFF_i32).cast_unsigned();
        r1 = r1.wrapping_mul(r7);
        let mut r2 = r6;
        r2 &= 0xFFFF;
        let r7 = i64::from(0xFFFF_i32).cast_unsigned();
        r2 = r2.wrapping_mul(r7);
        let mut r3 = r6;
        let r7 = i64::from(0xFFFFffff_u32.cast_signed()).cast_unsigned();
        r3 = r3.wrapping_mul(r7);
        let r0 = low32(bpf_kfunc_call_test5(
            u64::from(low8(r1)),
            u64::from(low16(r2)),
            u64::from(low32(r3)),
        ))
        .cast_signed();
        let r0 = u64::from(r0.cast_unsigned());
        if r0 != 0 {
            return r0;
        }
        0
    }

    #[inline(never)]
    fn kfunc_call_test4(sk: *const u8) -> u64 {
        if sk.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let sk = bpf_sk_fullsock(sk.cast());
        if sk.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let tmp = bpf_kfunc_call_test4(
            (-3_i64).cast_unsigned(),
            (-30_i64).cast_unsigned(),
            (-200_i64).cast_unsigned(),
            (-1000_i64).cast_unsigned(),
        )
        .cast_signed();
        (tmp >> 32).wrapping_add(tmp).cast_unsigned()
    }

    #[inline(never)]
    fn kfunc_call_test2(sk: *const u8) -> u64 {
        if sk.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let sk = bpf_sk_fullsock(sk.cast());
        if sk.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        i64::from(low32(bpf_kfunc_call_test2(sk.cast(), 1, 2)).cast_signed())
            .cast_unsigned()
    }

    #[inline(never)]
    fn kfunc_call_test1(sk: *const u8) -> u64 {
        let a: u64 = 1 << 32;
        if sk.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let sk = bpf_sk_fullsock(sk.cast());
        if sk.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let a = bpf_kfunc_call_test1(sk.cast(), 1, a | 2, 3, a | 4);
        let mut ret = low32(a >> 32);
        ret = ret.wrapping_add(low32(a));
        u64::from(ret)
    }

    #[inline(never)]
    fn kfunc_call_test_ref_btf_id() -> u64 {
        let mut s: u64 = 0;
        let mut ret: i32 = 0;
        let pt = bpf_kfunc_call_test_acquire(&raw mut s);
        if !pt.is_null() {
            if load32(pt, 0) != 42 || load32(pt, 4) != 108 {
                ret = -1;
            }
            bpf_kfunc_call_test_release(pt);
        }
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn kfunc_call_test_pass(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut p1 = [0_u8; 16];
        let mut p2 = [0_u8; 88];
        let mut a: i16 = 0;
        let mut b: u64 = 0;
        let mut c: i64 = 0;
        let mut d: i8 = 0;
        let mut e: i32 = 0;
        bpf_kfunc_call_test_pass_ctx(context);
        bpf_kfunc_call_test_pass1(p1.as_mut_ptr());
        bpf_kfunc_call_test_pass2(p2.as_mut_ptr());
        bpf_kfunc_call_test_mem_len_pass1((&raw mut a).cast(), 2);
        bpf_kfunc_call_test_mem_len_pass1((&raw mut b).cast(), 8);
        bpf_kfunc_call_test_mem_len_pass1((&raw mut c).cast(), 8);
        bpf_kfunc_call_test_mem_len_pass1((&raw mut d).cast(), 1);
        bpf_kfunc_call_test_mem_len_pass1((&raw mut e).cast(), 4);
        bpf_kfunc_call_test_mem_len_fail2(&raw mut b, (-1_i64).cast_unsigned());
        0
    }

    #[inline(never)]
    fn kfunc_syscall_test(context: &mut [u8; 65535]) -> u64 {
        let size = load64(context.as_ptr(), 16);
        if size > 16 {
            return i64::from(-7_i32).cast_unsigned();
        }
        let data = context.as_mut_ptr();
        bpf_kfunc_call_test_mem_len_pass1(data, 16);
        bpf_kfunc_call_test_mem_len_pass1(data, 24);
        bpf_kfunc_call_test_mem_len_pass1(
            data,
            i64::from(low32(size).cast_signed()).cast_unsigned(),
        );
        0
    }

    #[inline(never)]
    fn kfunc_syscall_test_null(context: &mut [u8; 65535]) -> u64 {
        bpf_kfunc_call_test_mem_len_pass1(context.as_mut_ptr(), 0);
        0
    }

    #[inline(never)]
    fn kfunc_call_test_get_mem() -> u64 {
        let mut s: u64 = 0;
        let mut ret: i32 = 0;
        let pt = bpf_kfunc_call_test_acquire(&raw mut s);
        if !pt.is_null() {
            let p = bpf_kfunc_call_test_get_rdwr_mem(
                pt,
                i64::from(2 * 4).cast_unsigned(),
            );
            if p.is_null() {
                ret = -1;
            } else {
                store32(p.cast(), 0, 42);
                ret = low32(load32(p.cast(), 4)).cast_signed();
            }
            if ret >= 0 {
                let p = bpf_kfunc_call_test_get_rdonly_mem(
                    pt,
                    i64::from(2 * 4).cast_unsigned(),
                );
                if p.is_null() {
                    ret = -1;
                } else {
                    ret = low32(load32(p.cast(), 0)).cast_signed();
                }
            }
            bpf_kfunc_call_test_release(pt);
        }
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn kfunc_call_test_static_unused_arg() -> u64 {
        let expected: u32 = 5;
        let actual = low32(bpf_kfunc_call_test_static_unused_arg(
            u64::from(expected),
            0xdeadbeef,
        ));
        if actual != expected {
            return i64::from(-1_i32).cast_unsigned();
        }
        0
    }

    #[inline(never)]
    fn kfunc_call_ctx(ctx_val: Option<&mut [u8; 8]>) -> u64 {
        let mut err: i32 = 0;
        let mut ctx = bpf_testmod_ctx_create(&raw mut err);
        if ctx.is_null() && err == 0 {
            err = -1;
        }
        if !ctx.is_null() {
            if let Some(ctx_val) = ctx_val {
                ctx = bpf_kptr_xchg(ctx_val.as_mut_ptr(), ctx);
            }
            if !ctx.is_null() {
                bpf_testmod_ctx_release(ctx);
                err = -1;
            }
        }
        i64::from(err).cast_unsigned()
    }

    holds!(
        kfunc_call_test_spin_lock_safe,
        kfunc_call_test5,
        kfunc_call_test5_asm,
        kfunc_call_test4,
        kfunc_call_test2,
        kfunc_call_test1,
        kfunc_call_test_ref_btf_id,
        kfunc_call_test_pass,
        kfunc_syscall_test,
        kfunc_syscall_test_null,
        kfunc_call_test_get_mem,
        kfunc_call_test_static_unused_arg,
        kfunc_call_ctx,
        => [LinuxSafe, XDP]
    );
};

/// `progs/kfunc_call_test_subprog.c:9` to `:35`, `kfunc_call_test1`: a `tc`
/// program returns the global `f1(skb)`, which takes `skb->sk` past its null
/// check and `bpf_sk_fullsock`, writes the `int` of the `__ksym`
/// `bpf_prog_active` that `bpf_per_cpu_ptr` answers for the current CPU into
/// the global `active_res` past its null check, writes the `skc_state` (18)
/// of the `struct sock` `bpf_kfunc_call_test3` answers into the global
/// `sk_state_res` and returns the low 32 bits of `bpf_kfunc_call_test1(sk,
/// 1, 2, 3, 4)`. "subprog" and "subprog_lskel" of `prog_tests/kfunc_call.c`
/// state `ASSERT_OK_PTR(kfunc_call_test_subprog__open_and_load())` with the
/// return value 10: the kernel loads the program.
const _: () = {
    static mut ACTIVE_RES: i32 = -1;
    static mut SK_STATE_RES: i32 = -1;

    #[inline(never)]
    fn f1(sk: *const u8, bpf_prog_active: &i32) -> i32 {
        global();
        if sk.is_null() {
            return -1;
        }
        let sk = bpf_sk_fullsock(sk.cast());
        if sk.is_null() {
            return -1;
        }
        let active = bpf_per_cpu_ptr(
            ptr::from_ref(bpf_prog_active).cast(),
            bpf_get_smp_processor_id(),
        );
        if !active.is_null() {
            let active_res = &raw mut ACTIVE_RES;
            // SAFETY: `active_res` names the global `active_res` of the
            // program, which `f1` writes alone.
            unsafe { *active_res = low32(load32(active, 0)).cast_signed() };
        }
        let mut skc_state = 0_u8;
        bpf_probe_read_kernel(
            &raw mut skc_state,
            1,
            bpf_kfunc_call_test3(sk.cast()).wrapping_add(18),
        );
        let sk_state_res = &raw mut SK_STATE_RES;
        // SAFETY: `sk_state_res` names the global `sk_state_res` of the
        // program, which `f1` writes alone.
        unsafe { *sk_state_res = i32::from(skc_state) };
        low32(bpf_kfunc_call_test1(sk.cast(), 1, 2, 3, 4)).cast_signed()
    }

    #[inline(never)]
    fn kfunc_call_test1(sk: *const u8, bpf_prog_active: &i32) -> u64 {
        i64::from(f1(sk, bpf_prog_active)).cast_unsigned()
    }

    holds!(kfunc_call_test1 => [LinuxSafe, XDP]);
};

/// `progs/kfunc_call_destructive.c:6`, `kfunc_destructive_test`: a `tc`
/// program calls the `KF_DESTRUCTIVE` `bpf_kfunc_call_test_destructive` and
/// returns 0. "destructive" of `prog_tests/kfunc_call.c` loads it with the
/// capabilities of `test_progs` (`ASSERT_OK(..., "successful_load")`) and
/// again with `CAP_SYS_BOOT` dropped (`ASSERT_EQ(..., -13,
/// "no_caps_failure")`, `destructive kfunc calls require CAP_SYS_BOOT
/// capability`): the kernel loads the first and ends the second.
const _: () = {
    #[inline(never)]
    fn kfunc_destructive_test_successful_load() -> u64 {
        bpf_kfunc_call_test_destructive();
        0
    }

    #[inline(never)]
    fn kfunc_destructive_test_no_caps_failure() -> u64 {
        ended()
    }

    holds!(kfunc_destructive_test_successful_load => [LinuxSafe, XDP]);
    breaks!(kfunc_destructive_test_no_caps_failure => [LinuxSafe, XDP]);
};

/// `progs/string_kfuncs_failure1.c:32` to `:109`, the string kfuncs on a
/// pointer the kernel faults on, one program per row: the row names the
/// program, the parameter that carries the global it loads (`char *user_ptr
/// = (char *)1` or `char *invalid_kern_ptr = (char *)-1`, read as the 8
/// bytes of the pointer), and the call whose answer the program returns;
/// `NULL`, `user_ptr` and `invalid_kern_ptr` stand for one string, a string
/// literal for the other. The kfuncs take each string as `__ign`, any value
/// of the register, and answer the fault at run time. `SEC("syscall")` with
/// `__retval(USER_PTR_ERR)` (`-ERANGE` on x86-64) for the `_null` and
/// `_user_ptr` rows and `__retval(-EFAULT)` for the `_pagefault` rows;
/// `RUN_TESTS(string_kfuncs_failure1)` of `prog_tests/string_kfuncs.c` loads
/// each program with the success its annotations leave by default: the
/// kernel loads the 72 programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro strings($($name:ident($p:ident) $call:expr;)+) {
        $(
            #[inline(never)]
            fn $name($p: &u64) -> u64 {
                i64::from($call).cast_unsigned()
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    strings!(
        test_strcmp_null1(_p) low32(bpf_strcmp(ptr::null(), b"hello\0".as_ptr())).cast_signed();
        test_strcmp_null2(_p) low32(bpf_strcmp(b"hello\0".as_ptr(), ptr::null())).cast_signed();
        test_strcasecmp_null1(_p) low32(bpf_strcasecmp(ptr::null(), b"HELLO\0".as_ptr())).cast_signed();
        test_strcasecmp_null2(_p) low32(bpf_strcasecmp(b"HELLO\0".as_ptr(), ptr::null())).cast_signed();
        test_strncasecmp_null1(_p) low32(bpf_strncasecmp(ptr::null(), b"HELLO\0".as_ptr(), 5)).cast_signed();
        test_strncasecmp_null2(_p) low32(bpf_strncasecmp(b"HELLO\0".as_ptr(), ptr::null(), 5)).cast_signed();
        test_strchr_null(_p) low32(bpf_strchr(ptr::null(), u64::from(b'a'))).cast_signed();
        test_strchrnul_null(_p) low32(bpf_strchrnul(ptr::null(), u64::from(b'a'))).cast_signed();
        test_strnchr_null(_p) low32(bpf_strnchr(ptr::null(), 1, u64::from(b'a'))).cast_signed();
        test_strrchr_null(_p) low32(bpf_strrchr(ptr::null(), i64::from(i32::from(b'a')).cast_unsigned())).cast_signed();
        test_strlen_null(_p) low32(bpf_strlen(ptr::null())).cast_signed();
        test_strnlen_null(_p) low32(bpf_strnlen(ptr::null(), 1)).cast_signed();
        test_strspn_null1(_p) low32(bpf_strspn(ptr::null(), b"hello\0".as_ptr())).cast_signed();
        test_strspn_null2(_p) low32(bpf_strspn(b"hello\0".as_ptr(), ptr::null())).cast_signed();
        test_strcspn_null1(_p) low32(bpf_strcspn(ptr::null(), b"hello\0".as_ptr())).cast_signed();
        test_strcspn_null2(_p) low32(bpf_strcspn(b"hello\0".as_ptr(), ptr::null())).cast_signed();
        test_strstr_null1(_p) low32(bpf_strstr(ptr::null(), b"hello\0".as_ptr())).cast_signed();
        test_strstr_null2(_p) low32(bpf_strstr(b"hello\0".as_ptr(), ptr::null())).cast_signed();
        test_strcasestr_null1(_p) low32(bpf_strcasestr(ptr::null(), b"hello\0".as_ptr())).cast_signed();
        test_strcasestr_null2(_p) low32(bpf_strcasestr(b"hello\0".as_ptr(), ptr::null())).cast_signed();
        test_strnstr_null1(_p) low32(bpf_strnstr(ptr::null(), b"hello\0".as_ptr(), 1)).cast_signed();
        test_strnstr_null2(_p) low32(bpf_strnstr(b"hello\0".as_ptr(), ptr::null(), 1)).cast_signed();
        test_strncasestr_null1(_p) low32(bpf_strncasestr(ptr::null(), b"hello\0".as_ptr(), 1)).cast_signed();
        test_strncasestr_null2(_p) low32(bpf_strncasestr(b"hello\0".as_ptr(), ptr::null(), 1)).cast_signed();
        test_strcmp_user_ptr1(p) low32(bpf_strcmp(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr())).cast_signed();
        test_strcmp_user_ptr2(p) low32(bpf_strcmp(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strcasecmp_user_ptr1(p) low32(bpf_strcasecmp(ptr::with_exposed_provenance(offset(*p)), b"HELLO\0".as_ptr())).cast_signed();
        test_strcasecmp_user_ptr2(p) low32(bpf_strcasecmp(b"HELLO\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strncasecmp_user_ptr1(p) low32(bpf_strncasecmp(ptr::with_exposed_provenance(offset(*p)), b"HELLO\0".as_ptr(), 5)).cast_signed();
        test_strncasecmp_user_ptr2(p) low32(bpf_strncasecmp(b"HELLO\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)), 5)).cast_signed();
        test_strchr_user_ptr(p) low32(bpf_strchr(ptr::with_exposed_provenance(offset(*p)), u64::from(b'a'))).cast_signed();
        test_strchrnul_user_ptr(p) low32(bpf_strchrnul(ptr::with_exposed_provenance(offset(*p)), u64::from(b'a'))).cast_signed();
        test_strnchr_user_ptr(p) low32(bpf_strnchr(ptr::with_exposed_provenance(offset(*p)), 1, u64::from(b'a'))).cast_signed();
        test_strrchr_user_ptr(p) low32(bpf_strrchr(ptr::with_exposed_provenance(offset(*p)), i64::from(i32::from(b'a')).cast_unsigned())).cast_signed();
        test_strlen_user_ptr(p) low32(bpf_strlen(ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strnlen_user_ptr(p) low32(bpf_strnlen(ptr::with_exposed_provenance(offset(*p)), 1)).cast_signed();
        test_strspn_user_ptr1(p) low32(bpf_strspn(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr())).cast_signed();
        test_strspn_user_ptr2(p) low32(bpf_strspn(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strcspn_user_ptr1(p) low32(bpf_strcspn(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr())).cast_signed();
        test_strcspn_user_ptr2(p) low32(bpf_strcspn(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strstr_user_ptr1(p) low32(bpf_strstr(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr())).cast_signed();
        test_strstr_user_ptr2(p) low32(bpf_strstr(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strcasestr_user_ptr1(p) low32(bpf_strcasestr(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr())).cast_signed();
        test_strcasestr_user_ptr2(p) low32(bpf_strcasestr(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strnstr_user_ptr1(p) low32(bpf_strnstr(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr(), 1)).cast_signed();
        test_strnstr_user_ptr2(p) low32(bpf_strnstr(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)), 1)).cast_signed();
        test_strncasestr_user_ptr1(p) low32(bpf_strncasestr(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr(), 1)).cast_signed();
        test_strncasestr_user_ptr2(p) low32(bpf_strncasestr(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)), 1)).cast_signed();
        test_strcmp_pagefault1(p) low32(bpf_strcmp(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr())).cast_signed();
        test_strcmp_pagefault2(p) low32(bpf_strcmp(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strcasecmp_pagefault1(p) low32(bpf_strcasecmp(ptr::with_exposed_provenance(offset(*p)), b"HELLO\0".as_ptr())).cast_signed();
        test_strcasecmp_pagefault2(p) low32(bpf_strcasecmp(b"HELLO\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strncasecmp_pagefault1(p) low32(bpf_strncasecmp(ptr::with_exposed_provenance(offset(*p)), b"HELLO\0".as_ptr(), 5)).cast_signed();
        test_strncasecmp_pagefault2(p) low32(bpf_strncasecmp(b"HELLO\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)), 5)).cast_signed();
        test_strchr_pagefault(p) low32(bpf_strchr(ptr::with_exposed_provenance(offset(*p)), u64::from(b'a'))).cast_signed();
        test_strchrnul_pagefault(p) low32(bpf_strchrnul(ptr::with_exposed_provenance(offset(*p)), u64::from(b'a'))).cast_signed();
        test_strnchr_pagefault(p) low32(bpf_strnchr(ptr::with_exposed_provenance(offset(*p)), 1, u64::from(b'a'))).cast_signed();
        test_strrchr_pagefault(p) low32(bpf_strrchr(ptr::with_exposed_provenance(offset(*p)), i64::from(i32::from(b'a')).cast_unsigned())).cast_signed();
        test_strlen_pagefault(p) low32(bpf_strlen(ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strnlen_pagefault(p) low32(bpf_strnlen(ptr::with_exposed_provenance(offset(*p)), 1)).cast_signed();
        test_strspn_pagefault1(p) low32(bpf_strspn(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr())).cast_signed();
        test_strspn_pagefault2(p) low32(bpf_strspn(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strcspn_pagefault1(p) low32(bpf_strcspn(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr())).cast_signed();
        test_strcspn_pagefault2(p) low32(bpf_strcspn(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strstr_pagefault1(p) low32(bpf_strstr(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr())).cast_signed();
        test_strstr_pagefault2(p) low32(bpf_strstr(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strcasestr_pagefault1(p) low32(bpf_strcasestr(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr())).cast_signed();
        test_strcasestr_pagefault2(p) low32(bpf_strcasestr(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)))).cast_signed();
        test_strnstr_pagefault1(p) low32(bpf_strnstr(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr(), 1)).cast_signed();
        test_strnstr_pagefault2(p) low32(bpf_strnstr(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)), 1)).cast_signed();
        test_strncasestr_pagefault1(p) low32(bpf_strncasestr(ptr::with_exposed_provenance(offset(*p)), b"hello\0".as_ptr(), 1)).cast_signed();
        test_strncasestr_pagefault2(p) low32(bpf_strncasestr(b"hello\0".as_ptr(), ptr::with_exposed_provenance(offset(*p)), 1)).cast_signed();
    );
};

/// `progs/string_kfuncs_failure2.c:7` to `:25`, the string kfuncs on the
/// global `char long_str[XATTR_SIZE_MAX + 1]` (65537 bytes of `.bss`, which
/// the loader fills with `'a'`), one program per row as above.
/// `prog_tests/string_kfuncs.c` states
/// `ASSERT_OK_PTR(string_kfuncs_failure2__open_and_load())` and runs each
/// program with the return value `-E2BIG`: the kernel loads the 17
/// programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro strings($($name:ident($s:ident) $call:expr;)+) {
        $(
            #[inline(never)]
            fn $name($s: &[u8; 65537]) -> u64 {
                i64::from($call).cast_unsigned()
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    strings!(
        test_strcmp_too_long(long_str) low32(bpf_strcmp(long_str.as_ptr(), long_str.as_ptr())).cast_signed();
        test_strcasecmp_too_long(long_str) low32(bpf_strcasecmp(long_str.as_ptr(), long_str.as_ptr())).cast_signed();
        test_strncasecmp_too_long(long_str) low32(bpf_strncasecmp(long_str.as_ptr(), long_str.as_ptr(), 65537)).cast_signed();
        test_strchr_too_long(long_str) low32(bpf_strchr(long_str.as_ptr(), u64::from(b'b'))).cast_signed();
        test_strchrnul_too_long(long_str) low32(bpf_strchrnul(long_str.as_ptr(), u64::from(b'b'))).cast_signed();
        test_strnchr_too_long(long_str) low32(bpf_strnchr(long_str.as_ptr(), 65537, u64::from(b'b'))).cast_signed();
        test_strrchr_too_long(long_str) low32(bpf_strrchr(long_str.as_ptr(), i64::from(i32::from(b'b')).cast_unsigned())).cast_signed();
        test_strlen_too_long(long_str) low32(bpf_strlen(long_str.as_ptr())).cast_signed();
        test_strnlen_too_long(long_str) low32(bpf_strnlen(long_str.as_ptr(), 65537)).cast_signed();
        test_strspn_str_too_long(long_str) low32(bpf_strspn(long_str.as_ptr(), b"a\0".as_ptr())).cast_signed();
        test_strspn_accept_too_long(long_str) low32(bpf_strspn(b"b\0".as_ptr(), long_str.as_ptr())).cast_signed();
        test_strcspn_str_too_long(long_str) low32(bpf_strcspn(long_str.as_ptr(), b"b\0".as_ptr())).cast_signed();
        test_strcspn_reject_too_long(long_str) low32(bpf_strcspn(b"b\0".as_ptr(), long_str.as_ptr())).cast_signed();
        test_strstr_too_long(long_str) low32(bpf_strstr(long_str.as_ptr(), b"hello\0".as_ptr())).cast_signed();
        test_strcasestr_too_long(long_str) low32(bpf_strcasestr(long_str.as_ptr(), b"hello\0".as_ptr())).cast_signed();
        test_strnstr_too_long(long_str) low32(bpf_strnstr(long_str.as_ptr(), b"hello\0".as_ptr(), 65537)).cast_signed();
        test_strncasestr_too_long(long_str) low32(bpf_strncasestr(long_str.as_ptr(), b"hello\0".as_ptr(), 65537)).cast_signed();
    );
};

/// `cgrp->kn->id` of `progs/cgrp_ls_sleepable.c`: the probe loads of `kn`
/// (256 of `struct cgroup`) and of `id` (96 of `struct kernfs_node`) at the
/// offsets the loader relocates them to on x86-64.
#[inline(always)]
fn cgroup_kn_id(cgrp: *const u8) -> u64 {
    let mut kn = 0_u64;
    bpf_probe_read_kernel((&raw mut kn).cast(), 8, cgrp.wrapping_add(256));
    let kn: *const u8 = ptr::with_exposed_provenance(offset(kn));
    let mut id = 0_u64;
    bpf_probe_read_kernel((&raw mut id).cast(), 8, kn.wrapping_add(96));
    id
}

/// `progs/cgrp_ls_negative.c:14` to `:25`, `on_enter`: a `tp_btf/sys_enter`
/// program hands the current task, cast to `struct cgroup *`, to
/// `bpf_cgrp_storage_get(&map_a, ..., 0, BPF_LOCAL_STORAGE_GET_F_CREATE)`.
/// "negative" of `prog_tests/cgrp_local_storage.c` states
/// `ASSERT_ERR_PTR(cgrp_ls_negative__open_and_load())`: the kernel ends the
/// load, the task standing where the helper takes a cgroup, which reads as
/// [`ended`] at the call.
const _: () = {
    #[inline(never)]
    fn on_enter(_regs: *const u8, _id: i64) -> u64 {
        let _task = bpf_get_current_task_btf();
        ended();
        0
    }

    breaks!(on_enter => [LinuxSafe, XDP]);
};

/// `progs/cgrp_ls_sleepable.c:22` to `:121`: the sleepable `iter.s/cgroup`
/// program `cgroup_iter` takes the storage of `map_a` for `ctx->cgroup` past
/// its null check and stores `cgrp->kn->id` into the global `cgroup_id`
/// where the storage stands non-null; the sleepable `fentry.s` programs
/// return 0 where the `pid` of the current task differs from `target_pid`,
/// then `cgrp1_no_rcu_lock` does the same for the referenced cgroup
/// `bpf_task_get_cgroup1(task, target_hid)` answers past its null check and
/// releases it, `no_rcu_lock` for `task->cgroups->dfl_cgrp` outside an RCU
/// region, and `yes_rcu_lock` for the cgroup v1 reference inside an RCU
/// region where the global `is_cgroup1` stands true and for
/// `task->cgroups->dfl_cgrp` inside an RCU region otherwise; and
/// `fexit_update`, an `fexit` program on `bpf_local_storage_update`, stores
/// `PTR_ERR(ret)` into `update_err` where `IS_ERR_VALUE(ret)` holds for the
/// task of `target_pid`. `prog_tests/cgrp_local_storage.c` loads each
/// `?` program alone beside `fexit_update` and states `ASSERT_OK(err,
/// "skel_load")` for `cgroup_iter`, `yes_rcu_lock` and `cgrp1_no_rcu_lock`
/// and `ASSERT_ERR(err, "skel_load")` for `no_rcu_lock`: the kernel loads
/// `cgroup_iter`, `cgrp1_no_rcu_lock`, `yes_rcu_lock` and `fexit_update` and
/// ends `no_rcu_lock`. `task->cgroups->dfl_cgrp` (`cgroups` 3984 of the
/// task, `dfl_cgrp` 136 of `struct css_set`) reads as the raw pointer
/// argument `dfl_cgrp`, RCU-trusted inside the region and untrusted outside
/// it, where its pass to `bpf_cgrp_storage_get` reads as [`ended`].
const _: () = {
    static MAP_A: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGRP_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn cgroup_iter(cgroup_id: &mut u64, cgrp: *mut u8) -> u64 {
        let map_a = &raw const MAP_A;
        if cgrp.is_null() {
            return 0;
        }
        let ptr = bpf_cgrp_storage_get(map_a, cgrp, ptr::null_mut(), 1);
        if !ptr.is_null() {
            *cgroup_id = cgroup_kn_id(cgrp);
        }
        0
    }

    #[inline(never)]
    fn cgrp1_no_rcu_lock(
        cgroup_id: &mut u64,
        target_pid: &i32,
        target_hid: &i32,
    ) -> u64 {
        let map_a = &raw const MAP_A;
        let task = bpf_get_current_task_btf();
        if task.pid != *target_pid {
            return 0;
        }
        let cgrp =
            bpf_task_get_cgroup1(task, i64::from(*target_hid).cast_unsigned());
        if cgrp.is_null() {
            return 0;
        }
        let ptr = bpf_cgrp_storage_get(map_a, cgrp, ptr::null_mut(), 1);
        if !ptr.is_null() {
            *cgroup_id = cgroup_kn_id(cgrp);
        }
        bpf_cgroup_release(cgrp);
        0
    }

    #[inline(never)]
    fn no_rcu_lock(target_pid: &i32, _dfl_cgrp: *mut u8) -> u64 {
        let task = bpf_get_current_task_btf();
        if task.pid != *target_pid {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn yes_rcu_lock(
        cgroup_id: &mut u64,
        target_pid: &i32,
        target_hid: &i32,
        is_cgroup1: &bool,
        dfl_cgrp: *mut u8,
    ) -> u64 {
        let map_a = &raw const MAP_A;
        let task = bpf_get_current_task_btf();
        if task.pid != *target_pid {
            return 0;
        }
        if *is_cgroup1 {
            bpf_rcu_read_lock();
            let cgrp = bpf_task_get_cgroup1(
                task,
                i64::from(*target_hid).cast_unsigned(),
            );
            if cgrp.is_null() {
                bpf_rcu_read_unlock();
                return 0;
            }
            let ptr = bpf_cgrp_storage_get(map_a, cgrp, ptr::null_mut(), 1);
            if !ptr.is_null() {
                *cgroup_id = cgroup_kn_id(cgrp);
            }
            bpf_cgroup_release(cgrp);
            bpf_rcu_read_unlock();
            return 0;
        }
        bpf_rcu_read_lock();
        let cgrp = dfl_cgrp;
        let ptr = bpf_cgrp_storage_get(map_a, cgrp, ptr::null_mut(), 1);
        if !ptr.is_null() {
            *cgroup_id = cgroup_kn_id(cgrp);
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn fexit_update(target_pid: &i32, update_err: &mut i64, ret: u64) -> u64 {
        let task = bpf_get_current_task_btf();
        if task.pid != *target_pid {
            return 0;
        }
        if ret >= (-4095_i64).cast_unsigned() {
            *update_err = ret.cast_signed();
        }
        0
    }

    holds!(
        cgroup_iter,
        cgrp1_no_rcu_lock,
        yes_rcu_lock,
        fexit_update,
        => [LinuxSafe, XDP]
    );
    breaks!(no_rcu_lock => [LinuxSafe, XDP]);
};

/// `progs/cpumask_success.c:1` to `:890` with `progs/cpumask_common.h`, the
/// `tp_btf/task_newtask` programs `cpumask_success__load` loads together
/// for each row of `cpumask_success_testcases`, over the `.bss` globals
/// `err`, `pid` and `nr_cpus` (`libbpf_num_possible_cpus()`, written before
/// the load), `__cpumask_map` and the `.bss.MASK*` kptrs: `global_mask`
/// (8 bytes), `global_mask_array` (16), `global_mask_array_l2` (16),
/// `global_mask_array_one` (8), `global_mask_nested` (16),
/// `global_mask_nested_deep` (80: `ptrs[k].m.mask` at `16 * k + 8`,
/// `ptr_pairs[i].mask_1` and `mask_2` at `32 + 16 * i` and `40 + 16 * i`),
/// and `global_mask_nested_deep_array_1` to `_3` (112, 280 and 360 bytes,
/// the eleven masks at `24 + 8 * i`, `32 + 24 * i` and `32 + 32 * i`). The
/// static `is_test_task` compares `pid` with the upper half of
/// `bpf_get_current_pid_tgid()`, `create_cpumask_set` creates four masks
/// through `create_cpumask`, and `_global_mask_array_rcu(mask0, mask1)`
/// exchanges fresh masks into the two kptr slots inside an RCU read region.
/// The programs create, set, clear, test, combine, copy, weigh, insert and
/// exchange cpumasks; `test_populate` and `test_populate_reject_small_mask`
/// hand the 1032-byte `.bss` array `bits` (`sizeof(cpumask_t)` 1024 plus a
/// word) and a 1-byte frame local to `bpf_cpumask_populate`, and
/// `test_populate_reject_unaligned` returns at once on x86-64, where the
/// `__kconfig` `CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS` holds.
/// `prog_tests/cpumask.c` states `ASSERT_OK(err, "cpumask_success__load")`:
/// the kernel loads the twenty-three programs.
const _: () = {
    #[inline(never)]
    fn is_test_task(pid_tgid: u64, pid: &i32) -> bool {
        let cur_pid = low32(pid_tgid >> 32).cast_signed();
        *pid == cur_pid
    }

    #[inline(never)]
    fn create_cpumask_set(err: &mut i32) -> Option<[*mut u8; 4]> {
        let mask1 = create_cpumask(err);
        if mask1.is_null() {
            return None;
        }
        let mask2 = create_cpumask(err);
        if mask2.is_null() {
            bpf_cpumask_release(mask1);
            *err = 3;
            return None;
        }
        let mask3 = create_cpumask(err);
        if mask3.is_null() {
            bpf_cpumask_release(mask1);
            bpf_cpumask_release(mask2);
            *err = 4;
            return None;
        }
        let mask4 = create_cpumask(err);
        if mask4.is_null() {
            bpf_cpumask_release(mask1);
            bpf_cpumask_release(mask2);
            bpf_cpumask_release(mask3);
            *err = 5;
            return None;
        }
        Some([mask1, mask2, mask3, mask4])
    }

    #[inline(never)]
    fn test_alloc_free_cpumask(pid_tgid: u64, pid: &i32, err: &mut i32) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let cpumask = create_cpumask(err);
        if cpumask.is_null() {
            return 0;
        }
        bpf_cpumask_release(cpumask);
        0
    }

    #[inline(never)]
    fn test_set_clear_cpu(pid_tgid: u64, pid: &i32, err: &mut i32) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let cpumask = create_cpumask(err);
        if cpumask.is_null() {
            return 0;
        }
        'release_exit: {
            bpf_cpumask_set_cpu(0, cpumask);
            if !(bpf_cpumask_test_cpu(0, cpumask) != 0) {
                *err = 3;
                break 'release_exit;
            }
            bpf_cpumask_clear_cpu(0, cpumask);
            if bpf_cpumask_test_cpu(0, cpumask) != 0 {
                *err = 4;
                break 'release_exit;
            }
        }
        bpf_cpumask_release(cpumask);
        0
    }

    #[inline(never)]
    fn test_setall_clear_cpu(pid_tgid: u64, pid: &i32, err: &mut i32) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let cpumask = create_cpumask(err);
        if cpumask.is_null() {
            return 0;
        }
        'release_exit: {
            bpf_cpumask_setall(cpumask);
            if !(bpf_cpumask_full(cpumask) != 0) {
                *err = 3;
                break 'release_exit;
            }
            bpf_cpumask_clear(cpumask);
            if !(bpf_cpumask_empty(cpumask) != 0) {
                *err = 4;
                break 'release_exit;
            }
        }
        bpf_cpumask_release(cpumask);
        0
    }

    #[inline(never)]
    fn test_first_firstzero_cpu(
        pid_tgid: u64,
        pid: &i32,
        nr_cpus: &i32,
        err: &mut i32,
    ) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let cpumask = create_cpumask(err);
        if cpumask.is_null() {
            return 0;
        }
        'release_exit: {
            if low32(bpf_cpumask_first(cpumask)) < nr_cpus.cast_unsigned() {
                *err = 3;
                break 'release_exit;
            }
            if low32(bpf_cpumask_first_zero(cpumask)) != 0 {
                let _first_zero = low32(bpf_cpumask_first_zero(cpumask));
                bpf_trace_printk(b"first zero: %d\0".as_ptr(), 15);
                *err = 4;
                break 'release_exit;
            }
            bpf_cpumask_set_cpu(0, cpumask);
            if low32(bpf_cpumask_first(cpumask)) != 0 {
                *err = 5;
                break 'release_exit;
            }
            if low32(bpf_cpumask_first_zero(cpumask)) != 1 {
                *err = 6;
                break 'release_exit;
            }
        }
        bpf_cpumask_release(cpumask);
        0
    }

    #[inline(never)]
    fn test_firstand_nocpu(pid_tgid: u64, pid: &i32, err: &mut i32) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let mask1 = create_cpumask(err);
        if mask1.is_null() {
            return 0;
        }
        let mask2 = create_cpumask(err);
        'release_exit: {
            if mask2.is_null() {
                break 'release_exit;
            }
            bpf_cpumask_set_cpu(0, mask1);
            bpf_cpumask_set_cpu(1, mask2);
            let first = low32(bpf_cpumask_first_and(mask1, mask2));
            if first <= 1 {
                *err = 3;
            }
        }
        if !mask1.is_null() {
            bpf_cpumask_release(mask1);
        }
        if !mask2.is_null() {
            bpf_cpumask_release(mask2);
        }
        0
    }

    #[inline(never)]
    fn test_test_and_set_clear(pid_tgid: u64, pid: &i32, err: &mut i32) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let cpumask = create_cpumask(err);
        if cpumask.is_null() {
            return 0;
        }
        'release_exit: {
            if bpf_cpumask_test_and_set_cpu(0, cpumask) != 0 {
                *err = 3;
                break 'release_exit;
            }
            if !(bpf_cpumask_test_and_set_cpu(0, cpumask) != 0) {
                *err = 4;
                break 'release_exit;
            }
            if !(bpf_cpumask_test_and_clear_cpu(0, cpumask) != 0) {
                *err = 5;
                break 'release_exit;
            }
        }
        bpf_cpumask_release(cpumask);
        0
    }

    #[inline(always)]
    fn release_set(masks: [*mut u8; 4]) {
        bpf_cpumask_release(masks[0]);
        bpf_cpumask_release(masks[1]);
        bpf_cpumask_release(masks[2]);
        bpf_cpumask_release(masks[3]);
    }

    #[inline(never)]
    fn test_and_or_xor(pid_tgid: u64, pid: &i32, err: &mut i32) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let Some(masks) = create_cpumask_set(err) else {
            return 0;
        };
        let [mask1, mask2, dst1, dst2] = masks;
        'release_exit: {
            bpf_cpumask_set_cpu(0, mask1);
            bpf_cpumask_set_cpu(1, mask2);
            if bpf_cpumask_and(dst1, mask1, mask2) != 0 {
                *err = 6;
                break 'release_exit;
            }
            if !(bpf_cpumask_empty(dst1) != 0) {
                *err = 7;
                break 'release_exit;
            }
            bpf_cpumask_or(dst1, mask1, mask2);
            if !(bpf_cpumask_test_cpu(0, dst1) != 0) {
                *err = 8;
                break 'release_exit;
            }
            if !(bpf_cpumask_test_cpu(1, dst1) != 0) {
                *err = 9;
                break 'release_exit;
            }
            bpf_cpumask_xor(dst2, mask1, mask2);
            if !(bpf_cpumask_equal(dst1, dst2) != 0) {
                *err = 10;
                break 'release_exit;
            }
        }
        release_set(masks);
        0
    }

    #[inline(never)]
    fn test_intersects_subset(pid_tgid: u64, pid: &i32, err: &mut i32) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let Some(masks) = create_cpumask_set(err) else {
            return 0;
        };
        let [mask1, mask2, dst1, _dst2] = masks;
        'release_exit: {
            bpf_cpumask_set_cpu(0, mask1);
            bpf_cpumask_set_cpu(1, mask2);
            if bpf_cpumask_intersects(mask1, mask2) != 0 {
                *err = 6;
                break 'release_exit;
            }
            bpf_cpumask_or(dst1, mask1, mask2);
            if !(bpf_cpumask_subset(mask1, dst1) != 0) {
                *err = 7;
                break 'release_exit;
            }
            if !(bpf_cpumask_subset(mask2, dst1) != 0) {
                *err = 8;
                break 'release_exit;
            }
            if bpf_cpumask_subset(dst1, mask1) != 0 {
                *err = 9;
                break 'release_exit;
            }
        }
        release_set(masks);
        0
    }

    #[inline(never)]
    fn test_copy_any_anyand(
        pid_tgid: u64,
        pid: &i32,
        nr_cpus: &i32,
        err: &mut i32,
    ) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let Some(masks) = create_cpumask_set(err) else {
            return 0;
        };
        let [mask1, mask2, dst1, dst2] = masks;
        'release_exit: {
            bpf_cpumask_set_cpu(0, mask1);
            bpf_cpumask_set_cpu(1, mask2);
            bpf_cpumask_or(dst1, mask1, mask2);
            let cpu = low32(bpf_cpumask_any_distribute(mask1)).cast_signed();
            if cpu != 0 {
                *err = 6;
                break 'release_exit;
            }
            let cpu = low32(bpf_cpumask_any_distribute(dst2)).cast_signed();
            if cpu < *nr_cpus {
                *err = 7;
                break 'release_exit;
            }
            bpf_cpumask_copy(dst2, dst1);
            if !(bpf_cpumask_equal(dst1, dst2) != 0) {
                *err = 8;
                break 'release_exit;
            }
            let cpu = low32(bpf_cpumask_any_distribute(dst2)).cast_signed();
            if cpu > 1 {
                *err = 9;
                break 'release_exit;
            }
            let cpu = low32(bpf_cpumask_any_and_distribute(mask1, mask2))
                .cast_signed();
            if cpu < *nr_cpus {
                *err = 10;
                break 'release_exit;
            }
        }
        release_set(masks);
        0
    }

    #[inline(never)]
    fn test_insert_leave(cpumask_map: *const u8, err: &mut i32) -> u64 {
        let cpumask = create_cpumask(err);
        if cpumask.is_null() {
            return 0;
        }
        if cpumask_map_insert(cpumask_map.cast(), cpumask) != 0 {
            *err = 3;
        }
        0
    }

    #[inline(never)]
    fn test_insert_remove_release(
        cpumask_map: *const BpfMap,
        err: &mut i32,
    ) -> u64 {
        let cpumask = create_cpumask(err);
        if cpumask.is_null() {
            return 0;
        }
        if cpumask_map_insert(cpumask_map, cpumask) != 0 {
            *err = 3;
            return 0;
        }
        let key: u32 = 0;
        let v = bpf_map_lookup_elem(cpumask_map, (&raw const key).cast());
        if v.is_null() {
            *err = 4;
            return 0;
        }
        let cpumask = bpf_kptr_xchg(v, ptr::null_mut());
        if !cpumask.is_null() {
            bpf_cpumask_release(cpumask);
        } else {
            *err = 5;
        }
        0
    }

    #[inline(never)]
    fn test_global_mask_rcu(
        pid_tgid: u64,
        pid: &i32,
        global_mask: &mut [u8; 8],
        err: &mut i32,
    ) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let local = create_cpumask(err);
        if local.is_null() {
            return 0;
        }
        let prev = bpf_kptr_xchg(global_mask.as_mut_ptr(), local);
        if !prev.is_null() {
            bpf_cpumask_release(prev);
            *err = 3;
            return 0;
        }
        bpf_rcu_read_lock();
        let local = load_kptr(global_mask.as_ptr(), 0);
        if local.is_null() {
            *err = 4;
            bpf_rcu_read_unlock();
            return 0;
        }
        bpf_cpumask_test_cpu(0, local);
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn test_global_mask_array_one_rcu(
        pid_tgid: u64,
        pid: &i32,
        global_mask_array_one: &mut [u8; 8],
        err: &mut i32,
    ) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let local = create_cpumask(err);
        if local.is_null() {
            return 0;
        }
        let prev = bpf_kptr_xchg(global_mask_array_one.as_mut_ptr(), local);
        if !prev.is_null() {
            bpf_cpumask_release(prev);
            *err = 3;
            return 0;
        }
        bpf_rcu_read_lock();
        let local = load_kptr(global_mask_array_one.as_ptr(), 0);
        if local.is_null() {
            *err = 4;
            bpf_rcu_read_unlock();
            return 0;
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn _global_mask_array_rcu(
        pid_tgid: u64,
        pid: &i32,
        mask0: *mut u8,
        mask1: *mut u8,
        err: &mut i32,
    ) -> i32 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let mut local = create_cpumask(err);
        if local.is_null() {
            return 0;
        }
        bpf_rcu_read_lock();
        'err_exit: {
            local = bpf_kptr_xchg(mask0, local);
            if !local.is_null() {
                *err = 1;
                break 'err_exit;
            }
            if load_kptr(mask0, 0).is_null() {
                *err = 2;
                break 'err_exit;
            }
            if mask1.is_null() {
                break 'err_exit;
            }
            if !load_kptr(mask1, 0).is_null() {
                *err = 3;
                break 'err_exit;
            }
            local = create_cpumask(err);
            if local.is_null() {
                *err = 9;
                break 'err_exit;
            }
            local = bpf_kptr_xchg(mask1, local);
            if !local.is_null() {
                *err = 10;
                break 'err_exit;
            }
            if load_kptr(mask0, 0).is_null()
                || load_kptr(mask1, 0).is_null()
                || load_kptr(mask0, 0) == load_kptr(mask1, 0)
            {
                *err = 11;
                break 'err_exit;
            }
        }
        if !local.is_null() {
            bpf_cpumask_release(local);
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn test_global_mask_array_rcu(
        pid_tgid: u64,
        pid: &i32,
        global_mask_array: &mut [u8; 16],
        err: &mut i32,
    ) -> u64 {
        let base = global_mask_array.as_mut_ptr();
        i64::from(_global_mask_array_rcu(
            pid_tgid,
            pid,
            base,
            base.wrapping_add(8),
            err,
        ))
        .cast_unsigned()
    }

    #[inline(never)]
    fn test_global_mask_array_l2_rcu(
        pid_tgid: u64,
        pid: &i32,
        global_mask_array_l2: &mut [u8; 16],
        err: &mut i32,
    ) -> u64 {
        let base = global_mask_array_l2.as_mut_ptr();
        i64::from(_global_mask_array_rcu(
            pid_tgid,
            pid,
            base,
            base.wrapping_add(8),
            err,
        ))
        .cast_unsigned()
    }

    #[inline(never)]
    fn test_global_mask_nested_rcu(
        pid_tgid: u64,
        pid: &i32,
        global_mask_nested: &mut [u8; 16],
        err: &mut i32,
    ) -> u64 {
        let base = global_mask_nested.as_mut_ptr();
        i64::from(_global_mask_array_rcu(
            pid_tgid,
            pid,
            base,
            base.wrapping_add(8),
            err,
        ))
        .cast_unsigned()
    }

    #[inline(never)]
    fn test_global_mask_nested_deep_rcu(
        pid_tgid: u64,
        pid: &i32,
        global_mask_nested_deep: &mut [u8; 80],
        err: &mut i32,
    ) -> u64 {
        let base = global_mask_nested_deep.as_mut_ptr();
        let r = _global_mask_array_rcu(
            pid_tgid,
            pid,
            base.wrapping_add(8),
            base.wrapping_add(24),
            err,
        );
        if r != 0 {
            return i64::from(r).cast_unsigned();
        }
        let mut i = 0;
        while i < 3 {
            let r = _global_mask_array_rcu(
                pid_tgid,
                pid,
                base.wrapping_add(32 + 16 * i),
                base.wrapping_add(40 + 16 * i),
                err,
            );
            if r != 0 {
                return i64::from(r).cast_unsigned();
            }
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn test_global_mask_nested_deep_array_rcu(
        pid_tgid: u64,
        pid: &i32,
        global_mask_nested_deep_array_1: &mut [u8; 112],
        global_mask_nested_deep_array_2: &mut [u8; 280],
        global_mask_nested_deep_array_3: &mut [u8; 360],
        err: &mut i32,
    ) -> u64 {
        let mut i = 0;
        while i < 11 {
            _global_mask_array_rcu(
                pid_tgid,
                pid,
                global_mask_nested_deep_array_1
                    .as_mut_ptr()
                    .wrapping_add(24 + 8 * i),
                ptr::null_mut(),
                err,
            );
            i += 1;
        }
        let mut i = 0;
        while i < 11 {
            _global_mask_array_rcu(
                pid_tgid,
                pid,
                global_mask_nested_deep_array_2
                    .as_mut_ptr()
                    .wrapping_add(32 + 24 * i),
                ptr::null_mut(),
                err,
            );
            i += 1;
        }
        let mut i = 0;
        while i < 11 {
            _global_mask_array_rcu(
                pid_tgid,
                pid,
                global_mask_nested_deep_array_3
                    .as_mut_ptr()
                    .wrapping_add(32 + 32 * i),
                ptr::null_mut(),
                err,
            );
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn test_cpumask_weight(pid_tgid: u64, pid: &i32, err: &mut i32) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let local = create_cpumask(err);
        if local.is_null() {
            return 0;
        }
        'out: {
            if low32(bpf_cpumask_weight(local)) != 0 {
                *err = 3;
                break 'out;
            }
            bpf_cpumask_set_cpu(0, local);
            if low32(bpf_cpumask_weight(local)) != 1 {
                *err = 4;
                break 'out;
            }
            bpf_cpumask_set_cpu(1, local);
            if (bpf_cpumask_test_cpu(1, local) != 0)
                && low32(bpf_cpumask_weight(local)) != 2
            {
                *err = 5;
                break 'out;
            }
            bpf_cpumask_clear(local);
            if low32(bpf_cpumask_weight(local)) != 0 {
                *err = 6;
                break 'out;
            }
        }
        bpf_cpumask_release(local);
        0
    }

    #[inline(never)]
    fn test_refcount_null_tracking() -> u64 {
        let mask1 = bpf_cpumask_create();
        let mask2 = bpf_cpumask_create();
        if !mask1.is_null() && !mask2.is_null() {
            bpf_cpumask_test_cpu(0, mask1);
            bpf_cpumask_test_cpu(0, mask2);
        }
        if !mask1.is_null() {
            bpf_cpumask_release(mask1);
        }
        if !mask2.is_null() {
            bpf_cpumask_release(mask2);
        }
        0
    }

    #[inline(never)]
    fn test_populate_reject_small_mask(
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        let mut toofewbits = MaybeUninit::<u8>::uninit();
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let local = create_cpumask(err);
        if local.is_null() {
            return 0;
        }
        let ret =
            low32(bpf_cpumask_populate(local, toofewbits.as_mut_ptr(), 1))
                .cast_signed();
        if ret != -13 {
            *err = 2;
        }
        bpf_cpumask_release(local);
        0
    }

    #[inline(never)]
    fn test_populate_reject_unaligned(
        pid_tgid: u64,
        pid: &i32,
        config_have_efficient_unaligned_access: bool,
        bits: &mut [u64; 129],
        err: &mut i32,
    ) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        if config_have_efficient_unaligned_access {
            return 0;
        }
        let mask = bpf_cpumask_create();
        if mask.is_null() {
            *err = 1;
            return 0;
        }
        let src = bits.as_mut_ptr().cast::<u8>().wrapping_add(1);
        let ret = low32(bpf_cpumask_populate(mask, src, 1024)).cast_signed();
        if ret != -22 {
            *err = 2;
        }
        bpf_cpumask_release(mask);
        0
    }

    #[inline(never)]
    fn test_populate(
        pid_tgid: u64,
        pid: &i32,
        nr_cpus: &i32,
        bits: &mut [u64; 129],
        err: &mut i32,
    ) -> u64 {
        if !is_test_task(pid_tgid, pid) {
            return 0;
        }
        let mut i = 0;
        while i < 128 {
            bits[i] = 0xaaaa_aaaa_aaaa_aaaa;
            i += 1;
        }
        let mask = bpf_cpumask_create();
        if mask.is_null() {
            *err = 1;
            return 0;
        }
        'out: {
            let ret = low32(bpf_cpumask_populate(
                mask,
                bits.as_mut_ptr().cast(),
                1024,
            ))
            .cast_signed();
            if ret != 0 {
                *err = 2;
                break 'out;
            }
            if *nr_cpus < 0 || *nr_cpus > 1024 * 8 {
                *err = 3;
                break 'out;
            }
            let mut it = MaybeUninit::<u64>::uninit();
            let it = it.as_mut_ptr().cast::<u8>();
            bpf_iter_num_new(it, 0, i64::from(*nr_cpus).cast_unsigned());
            loop {
                let t = bpf_iter_num_next(it);
                if t.is_null() {
                    break;
                }
                let i = low32(load32(t, 0)).cast_signed();
                if !(0..*nr_cpus).contains(&i) {
                    break;
                }
                let bit =
                    bpf_cpumask_test_cpu(u64::from(i.cast_unsigned()), mask)
                        != 0;
                if bit == (i % 2 != 0) {
                    continue;
                }
                *err = 4;
                break;
            }
            bpf_iter_num_destroy(it);
        }
        bpf_cpumask_release(mask);
        0
    }

    holds!(
        test_alloc_free_cpumask,
        test_set_clear_cpu,
        test_setall_clear_cpu,
        test_first_firstzero_cpu,
        test_firstand_nocpu,
        test_test_and_set_clear,
        test_and_or_xor,
        test_intersects_subset,
        test_copy_any_anyand,
        test_insert_leave,
        test_insert_remove_release,
        test_global_mask_rcu,
        test_global_mask_array_one_rcu,
        test_global_mask_array_rcu,
        test_global_mask_array_l2_rcu,
        test_global_mask_nested_rcu,
        test_global_mask_nested_deep_rcu,
        test_global_mask_nested_deep_array_rcu,
        test_cpumask_weight,
        test_refcount_null_tracking,
        test_populate_reject_small_mask,
        test_populate_reject_unaligned,
        test_populate,
        => [LinuxSafe, XDP]
    );
};

/// `progs/task_kfunc_success.c:1` to `:613` with
/// `progs/task_kfunc_common.h`, the programs `task_kfunc_success__load`
/// loads together for each row of `success_tests`,
/// `syscall_success_tests` and `vpid_success_tests` of
/// `prog_tests/task_kfunc.c`, over the `.bss` globals `err` and `pid`,
/// `__tasks_kfunc_map` (the `__kptr` `task` at 0 of an 8-byte value) and
/// `task_kptr_lock_map` (`lock` 0, the `__kptr` `task` 8): the static
/// `test_acquire_release` acquires and releases its task where the loader
/// resolves `bpf_task_acquire` and `bpf_testmod_test_mod_kfunc`, its
/// `goto -1` standing on the path `bpf_ksym_exists(invalid_kfunc)` rules out
/// (the loader resolves the weak `invalid_kfunc`, `bpf_task_acquire___two`
/// and `bpf_task_acquire___three` to 0 and `bpf_task_acquire___one` to
/// `bpf_task_acquire`); the `tp_btf/task_newtask` programs acquire the
/// argument, the current task and `task->group_leader` (trusted), stash a
/// task into `__tasks_kfunc_map`, look tasks up by pid (`lookup_compare_pid`,
/// `is_pid_lookup_valid`) and compare 12 and 16 bytes of `comm` (3344 of
/// `struct task_struct`) and 4 bytes at `comm + 8` with `"foo"`; the
/// `fentry` and `fentry.s` programs acquire the task they load from
/// `task_kptr_lock_map` past a lock, an RCU region, a preemption or an IRQ
/// region; `test_task_xchg_release`, a `syscall` program, moves the task out
/// of the map into an allocated `struct __tasks_kfunc_map_value` and back,
/// comparing `rcu_users` (9440) before and past the drop; and
/// `test_task_from_vpid_current` and `test_task_from_vpid_invalid`
/// look tasks up by vpid. `prog_tests/task_kfunc.c` states `ASSERT_OK(err,
/// "skel_load")` on `task_kfunc_success__load`: the kernel loads the
/// twenty-two programs.
const _: () = {
    const BPF_TASK_ACQUIRE_ONE_EXISTS: bool = true;
    const BPF_TASK_ACQUIRE_TWO_EXISTS: bool = false;
    const BPF_TASK_ACQUIRE_THREE_EXISTS: bool = false;
    const INVALID_KFUNC_EXISTS: bool = false;
    const BPF_TASK_ACQUIRE_EXISTS: bool = true;
    const BPF_TESTMOD_TEST_MOD_KFUNC_EXISTS: bool = true;

    #[inline(never)]
    fn is_test_kfunc_task(pid_tgid: u64, pid: &i32) -> bool {
        let cur_pid = low32(pid_tgid >> 32).cast_signed();
        *pid == cur_pid
    }

    #[inline(never)]
    fn test_acquire_release(task: &TaskStruct, err: &mut i32) -> i32 {
        if !BPF_TASK_ACQUIRE_EXISTS {
            *err = 3;
            return 0;
        }
        if !BPF_TESTMOD_TEST_MOD_KFUNC_EXISTS {
            *err = 4;
            return 0;
        }
        if INVALID_KFUNC_EXISTS {
            *err = 5;
            ended();
        }
        let acquired = bpf_task_acquire(task);
        if !acquired.is_null() {
            bpf_task_release(acquired);
        } else {
            *err = 6;
        }
        0
    }

    #[inline(never)]
    fn test_task_kfunc_flavor_relo(task: &TaskStruct, err: &mut i32) -> u64 {
        let mut acquired: *mut TaskStruct = ptr::null_mut();
        let _fake_ctx: i32 = 42;
        if BPF_TASK_ACQUIRE_ONE_EXISTS {
            acquired = bpf_task_acquire(task);
        } else if BPF_TASK_ACQUIRE_TWO_EXISTS {
            ended();
            *err = 3;
            return 0;
        } else if BPF_TASK_ACQUIRE_THREE_EXISTS {
            ended();
            *err = 4;
            return 0;
        }
        if !acquired.is_null() {
            bpf_task_release(acquired);
        } else {
            *err = 5;
        }
        0
    }

    #[inline(never)]
    fn test_task_kfunc_flavor_relo_not_found(err: &mut i32) -> u64 {
        if BPF_TASK_ACQUIRE_TWO_EXISTS {
            *err = 1;
        } else if BPF_TASK_ACQUIRE_THREE_EXISTS {
            *err = 2;
        }
        0
    }

    #[inline(never)]
    fn test_task_acquire_release_argument(
        task: &TaskStruct,
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        if !is_test_kfunc_task(pid_tgid, pid) {
            return 0;
        }
        i64::from(test_acquire_release(task, err)).cast_unsigned()
    }

    #[inline(never)]
    fn test_task_acquire_release_current(
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        if !is_test_kfunc_task(pid_tgid, pid) {
            return 0;
        }
        i64::from(test_acquire_release(bpf_get_current_task_btf(), err))
            .cast_unsigned()
    }

    #[inline(never)]
    fn test_task_acquire_leave_in_map(
        map: *const u8,
        task: &TaskStruct,
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        if !is_test_kfunc_task(pid_tgid, pid) {
            return 0;
        }
        let status = tasks_kfunc_map_insert(map.cast(), task);
        if status != 0 {
            *err = 1;
        }
        0
    }

    #[inline(never)]
    fn test_task_xchg_release(
        map: *const u8,
        local_type_id: u64,
        err: &mut i32,
    ) -> u64 {
        let mut refcnt: i32 = 0;
        let mut refcnt_after_drop: i32 = 0;
        let task = bpf_get_current_task_btf();
        let status = tasks_kfunc_map_insert(map.cast(), task);
        if status != 0 {
            *err = 1;
            return 0;
        }
        let v = tasks_kfunc_map_value_lookup(map.cast(), task);
        if v.is_null() {
            *err = 2;
            return 0;
        }
        let kptr = bpf_kptr_xchg(v, ptr::null_mut());
        if kptr.is_null() {
            *err = 3;
            return 0;
        }
        let local = bpf_obj_new(local_type_id);
        if local.is_null() {
            *err = 4;
            bpf_task_release(kptr.cast());
            return 0;
        }
        let kptr = bpf_kptr_xchg(local, kptr);
        if !kptr.is_null() {
            *err = 5;
            bpf_obj_drop(local);
            bpf_task_release(kptr.cast());
            return 0;
        }
        let kptr = bpf_kptr_xchg(local, ptr::null_mut());
        if kptr.is_null() {
            *err = 6;
            bpf_obj_drop(local);
            return 0;
        }
        // SAFETY: `kptr` names the referenced task the exchange answers,
        // past its null check.
        let acquired = bpf_task_acquire(unsafe { &*kptr.cast::<TaskStruct>() });
        if acquired.is_null() {
            *err = 7;
            bpf_obj_drop(local);
            bpf_task_release(kptr.cast());
            return 0;
        }
        bpf_probe_read_kernel(
            (&raw mut refcnt).cast(),
            4,
            acquired.cast::<u8>().wrapping_add(9440),
        );
        let acquired = bpf_kptr_xchg(local, acquired.cast());
        if !acquired.is_null() {
            *err = 8;
            bpf_obj_drop(local);
            bpf_task_release(kptr.cast());
            bpf_task_release(acquired.cast());
            return 0;
        }
        bpf_obj_drop(local);
        bpf_probe_read_kernel(
            (&raw mut refcnt_after_drop).cast(),
            4,
            kptr.wrapping_add(9440),
        );
        if refcnt != refcnt_after_drop.wrapping_add(1) {
            *err = 9;
            bpf_task_release(kptr.cast());
            return 0;
        }
        bpf_task_release(kptr.cast());
        0
    }

    #[inline(never)]
    fn test_task_map_acquire_release(
        map: *const u8,
        task: &TaskStruct,
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        if !is_test_kfunc_task(pid_tgid, pid) {
            return 0;
        }
        let status = tasks_kfunc_map_insert(map.cast(), task);
        if status != 0 {
            *err = 1;
            return 0;
        }
        let v = tasks_kfunc_map_value_lookup(map.cast(), task);
        if v.is_null() {
            *err = 2;
            return 0;
        }
        bpf_rcu_read_lock();
        let kptr = load_kptr(v, 0);
        if kptr.is_null() {
            *err = 3;
        } else {
            // SAFETY: `kptr` names the RCU task the field holds, past its
            // null check, inside the RCU read region.
            let kptr = bpf_task_acquire(unsafe { &*kptr.cast::<TaskStruct>() });
            if kptr.is_null() {
                *err = 4;
            } else {
                bpf_task_release(kptr);
            }
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn test_task_current_acquire_release(
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        if !is_test_kfunc_task(pid_tgid, pid) {
            return 0;
        }
        let current = bpf_get_current_task_btf();
        let acquired = bpf_task_acquire(current);
        if !acquired.is_null() {
            bpf_task_release(acquired);
        } else {
            *err = 1;
        }
        0
    }

    #[inline(never)]
    fn lookup_compare_pid(p: &TaskStruct, err: &mut i32) {
        let acquired = bpf_task_from_pid(i64::from(p.pid).cast_unsigned());
        if acquired.is_null() {
            *err = 1;
            return;
        }
        // SAFETY: `acquired` names the task `bpf_task_from_pid` answers,
        // past its null check.
        if unsafe { &*acquired }.pid != p.pid {
            *err = 2;
        }
        bpf_task_release(acquired);
    }

    #[inline(never)]
    fn test_task_from_pid_arg(
        task: &TaskStruct,
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        if !is_test_kfunc_task(pid_tgid, pid) {
            return 0;
        }
        lookup_compare_pid(task, err);
        0
    }

    #[inline(never)]
    fn test_task_from_pid_current(
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        if !is_test_kfunc_task(pid_tgid, pid) {
            return 0;
        }
        lookup_compare_pid(bpf_get_current_task_btf(), err);
        0
    }

    #[inline(never)]
    fn is_pid_lookup_valid(pid: i32) -> i32 {
        let acquired = bpf_task_from_pid(i64::from(pid).cast_unsigned());
        if !acquired.is_null() {
            bpf_task_release(acquired);
            return 1;
        }
        0
    }

    #[inline(never)]
    fn test_task_from_pid_invalid(
        task: &TaskStruct,
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        if !is_test_kfunc_task(pid_tgid, pid) {
            return 0;
        }
        let comm = ptr::from_ref(task).cast::<u8>().wrapping_add(3344);
        bpf_strncmp(comm, 12, b"foo\0".as_ptr());
        bpf_strncmp(comm, 16, b"foo\0".as_ptr());
        bpf_strncmp(comm.wrapping_add(8), 4, b"foo\0".as_ptr());
        if is_pid_lookup_valid(-1) != 0 {
            *err = 1;
            return 0;
        }
        if is_pid_lookup_valid(0xcafe_f00d_u32.cast_signed()) != 0 {
            *err = 2;
            return 0;
        }
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_trusted_walked(
        group_leader: &TaskStruct,
        err: &mut i32,
    ) -> u64 {
        let acquired = bpf_task_acquire(group_leader);
        if !acquired.is_null() {
            bpf_task_release(acquired);
        } else {
            *err = 1;
        }
        0
    }

    #[inline(always)]
    fn acquire_release(task: *mut u8) {
        if !task.is_null() {
            // SAFETY: `task` names the task the kptr field holds, past its
            // null check.
            let acquired =
                bpf_task_acquire(unsafe { &*task.cast::<TaskStruct>() });
            if !acquired.is_null() {
                bpf_task_release(acquired);
            }
        }
    }

    #[inline(never)]
    fn task_kfunc_acquire_after_spin_unlock_non_sleepable(
        v: Option<&mut [u8; 16]>,
    ) -> u64 {
        let _key: i32 = 0;
        let Some(v) = v else {
            return 0;
        };
        bpf_spin_lock(v.as_mut_ptr());
        let task = load_kptr(v.as_ptr(), 8);
        bpf_spin_unlock(v.as_mut_ptr());
        if task.is_null() {
            return 0;
        }
        acquire_release(task);
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_after_spin_unlock_explicit_rcu(
        v: Option<&mut [u8; 16]>,
    ) -> u64 {
        let _key: i32 = 0;
        let Some(v) = v else {
            return 0;
        };
        bpf_rcu_read_lock();
        bpf_spin_lock(v.as_mut_ptr());
        let task = load_kptr(v.as_ptr(), 8);
        bpf_spin_unlock(v.as_mut_ptr());
        acquire_release(task);
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_after_spin_unlock_preempt_disabled(
        v: Option<&mut [u8; 16]>,
    ) -> u64 {
        let _key: i32 = 0;
        let Some(v) = v else {
            return 0;
        };
        bpf_preempt_disable();
        bpf_spin_lock(v.as_mut_ptr());
        let task = load_kptr(v.as_ptr(), 8);
        bpf_spin_unlock(v.as_mut_ptr());
        acquire_release(task);
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_after_spin_unlock_irq_disabled(
        v: Option<&mut [u8; 16]>,
    ) -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        let _key: i32 = 0;
        let Some(v) = v else {
            return 0;
        };
        bpf_local_irq_save(flags.as_mut_ptr());
        bpf_spin_lock(v.as_mut_ptr());
        let task = load_kptr(v.as_ptr(), 8);
        bpf_spin_unlock(v.as_mut_ptr());
        acquire_release(task);
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_after_rcu_unlock_preempt_disabled(
        v: Option<&mut [u8; 16]>,
    ) -> u64 {
        let _key: i32 = 0;
        let Some(v) = v else {
            return 0;
        };
        bpf_preempt_disable();
        bpf_rcu_read_lock();
        let task = load_kptr(v.as_ptr(), 8);
        bpf_rcu_read_unlock();
        acquire_release(task);
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_after_rcu_unlock_irq_disabled(
        v: Option<&mut [u8; 16]>,
    ) -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        let _key: i32 = 0;
        let Some(v) = v else {
            return 0;
        };
        bpf_local_irq_save(flags.as_mut_ptr());
        bpf_rcu_read_lock();
        let task = load_kptr(v.as_ptr(), 8);
        bpf_rcu_read_unlock();
        acquire_release(task);
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_after_preempt_enable_explicit_rcu(
        v: Option<&mut [u8; 16]>,
    ) -> u64 {
        let _key: i32 = 0;
        let Some(v) = v else {
            return 0;
        };
        bpf_preempt_disable();
        let task = load_kptr(v.as_ptr(), 8);
        bpf_rcu_read_lock();
        bpf_preempt_enable();
        acquire_release(task);
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_after_irq_restore_explicit_rcu(
        v: Option<&mut [u8; 16]>,
    ) -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        let _key: i32 = 0;
        let Some(v) = v else {
            return 0;
        };
        bpf_local_irq_save(flags.as_mut_ptr());
        let task = load_kptr(v.as_ptr(), 8);
        bpf_rcu_read_lock();
        bpf_local_irq_restore(flags.as_mut_ptr());
        acquire_release(task);
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn test_task_from_vpid_current(err: &mut i32) -> u64 {
        let v_task = bpf_task_from_vpid(1);
        if v_task.is_null() {
            *err = 1;
            return 0;
        }
        let current = bpf_get_current_task_btf();
        if !core::ptr::eq(ptr::from_ref(current), v_task) {
            *err = 2;
        }
        bpf_task_release(v_task);
        0
    }

    #[inline(never)]
    fn test_task_from_vpid_invalid(err: &mut i32) -> u64 {
        let mut v_task;
        'err: {
            v_task = bpf_task_from_vpid((-1_i64).cast_unsigned());
            if !v_task.is_null() {
                *err = 1;
                break 'err;
            }
            v_task = bpf_task_from_vpid(2);
            if !v_task.is_null() {
                *err = 2;
                break 'err;
            }
            v_task = bpf_task_from_vpid(9999);
            if !v_task.is_null() {
                *err = 3;
                break 'err;
            }
            return 0;
        }
        bpf_task_release(v_task);
        0
    }

    holds!(
        test_task_kfunc_flavor_relo,
        test_task_kfunc_flavor_relo_not_found,
        test_task_acquire_release_argument,
        test_task_acquire_release_current,
        test_task_acquire_leave_in_map,
        test_task_xchg_release,
        test_task_map_acquire_release,
        test_task_current_acquire_release,
        test_task_from_pid_arg,
        test_task_from_pid_current,
        test_task_from_pid_invalid,
        task_kfunc_acquire_trusted_walked,
        task_kfunc_acquire_after_spin_unlock_non_sleepable,
        task_kfunc_acquire_after_spin_unlock_explicit_rcu,
        task_kfunc_acquire_after_spin_unlock_preempt_disabled,
        task_kfunc_acquire_after_spin_unlock_irq_disabled,
        task_kfunc_acquire_after_rcu_unlock_preempt_disabled,
        task_kfunc_acquire_after_rcu_unlock_irq_disabled,
        task_kfunc_acquire_after_preempt_enable_explicit_rcu,
        task_kfunc_acquire_after_irq_restore_explicit_rcu,
        test_task_from_vpid_current,
        test_task_from_vpid_invalid,
        => [LinuxSafe, XDP]
    );
};

/// `progs/cgrp_kfunc_success.c:1` to `:235` with `progs/cgrp_kfunc_common.h`,
/// the programs `cgrp_kfunc_success__load` loads together for each row of
/// `success_tests` of `prog_tests/cgrp_kfunc.c` and for the `syscall`
/// program `test_cgrp_from_id_ns`, over the `.bss` globals `err`, `pid` and
/// `invocations` and `__cgrps_kfunc_map` (the `__kptr` `cgrp` at 0 of an
/// 8-byte value keyed by `self.id`, 72 of `struct cgroup`): the static
/// `is_test_kfunc_task` counts `invocations` for the task of `pid`; the
/// `tp_btf/cgroup_mkdir` programs acquire the cgroup, stash it into the map
/// and exchange it out, take the ancestors at `cgrp->level` (216) and below
/// with `bpf_cgroup_ancestor` and compare `self.id`, and look up the parent
/// by `parent->kn->id` (`kn` 256, `id` 96 of `struct kernfs_node`) with
/// `bpf_cgroup_from_id`. Each `tp_btf/cgroup_mkdir` program takes the 2
/// arguments of the tracepoint (`struct cgroup *cgrp`, `const char *path`)
/// as its context and reads `cgrp` at 0. `prog_tests/cgrp_kfunc.c` states
/// `ASSERT_OK(err, "skel_load")` on `cgrp_kfunc_success__load`: the kernel
/// loads the seven programs.
const _: () =
    {
        static __CGRPS_KFUNC_MAP: BpfMap =
            BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 1, 0);

        #[inline(never)]
        fn is_test_kfunc_task(
            pid_tgid: u64,
            pid: &i32,
            invocations: &mut i32,
        ) -> bool {
            let cur_pid = low32(pid_tgid >> 32).cast_signed();
            let same = *pid == cur_pid;
            if same {
                // SAFETY: `invocations` names the 4-byte `.bss` global.
                unsafe {
                    core::sync::atomic::AtomicI32::from_ptr(ptr::from_mut(
                        invocations,
                    ))
                }
                .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
            }
            same
        }

        #[inline(never)]
        fn test_cgrp_acquire_release_argument(
            context: &BpfRawTracepointArgs<
                2,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_RAW_TP,
            >,
            pid_tgid: u64,
            pid: &i32,
            invocations: &mut i32,
            err: &mut i32,
        ) -> u64 {
            let cgrp: *mut u8 = ptr::with_exposed_provenance_mut(offset(
                load64(ptr::from_ref(context).cast::<u8>(), 0),
            ));
            if !is_test_kfunc_task(pid_tgid, pid, invocations) {
                return 0;
            }
            let acquired = bpf_cgroup_acquire(cgrp);
            if acquired.is_null() {
                *err = 1;
            } else {
                bpf_cgroup_release(acquired);
            }
            0
        }

        #[inline(never)]
        fn test_cgrp_acquire_leave_in_map(
            context: &BpfRawTracepointArgs<
                2,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_RAW_TP,
            >,
            pid_tgid: u64,
            pid: &i32,
            invocations: &mut i32,
            err: &mut i32,
        ) -> u64 {
            let map = &raw const __CGRPS_KFUNC_MAP;
            let cgrp: *mut u8 = ptr::with_exposed_provenance_mut(offset(
                load64(ptr::from_ref(context).cast::<u8>(), 0),
            ));
            if !is_test_kfunc_task(pid_tgid, pid, invocations) {
                return 0;
            }
            let status =
                cgrps_kfunc_map_insert(map, cgrp, cgrp.wrapping_add(72));
            if status != 0 {
                *err = 1;
            }
            0
        }

        #[inline(never)]
        fn test_cgrp_xchg_release(
            context: &BpfRawTracepointArgs<
                2,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_RAW_TP,
            >,
            pid_tgid: u64,
            pid: &i32,
            invocations: &mut i32,
            err: &mut i32,
        ) -> u64 {
            let map = &raw const __CGRPS_KFUNC_MAP;
            let cgrp: *mut u8 = ptr::with_exposed_provenance_mut(offset(
                load64(ptr::from_ref(context).cast::<u8>(), 0),
            ));
            if !is_test_kfunc_task(pid_tgid, pid, invocations) {
                return 0;
            }
            let status =
                cgrps_kfunc_map_insert(map, cgrp, cgrp.wrapping_add(72));
            if status != 0 {
                *err = 1;
                return 0;
            }
            let v = cgrps_kfunc_map_value_lookup(map, cgrp.wrapping_add(72));
            if v.is_null() {
                *err = 2;
                return 0;
            }
            let kptr = load_kptr(v, 0);
            if kptr.is_null() {
                *err = 4;
                return 0;
            }
            let cg = bpf_cgroup_ancestor(kptr, 1);
            if !cg.is_null() {
                bpf_cgroup_release(cg);
            }
            let kptr = bpf_kptr_xchg(v, ptr::null_mut());
            if kptr.is_null() {
                *err = 3;
                return 0;
            }
            bpf_cgroup_release(kptr);
            0
        }

        #[inline(never)]
        fn test_cgrp_get_release(
            context: &BpfRawTracepointArgs<
                2,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_RAW_TP,
            >,
            pid_tgid: u64,
            pid: &i32,
            invocations: &mut i32,
            err: &mut i32,
        ) -> u64 {
            let map = &raw const __CGRPS_KFUNC_MAP;
            let cgrp: *mut u8 = ptr::with_exposed_provenance_mut(offset(
                load64(ptr::from_ref(context).cast::<u8>(), 0),
            ));
            if !is_test_kfunc_task(pid_tgid, pid, invocations) {
                return 0;
            }
            let status =
                cgrps_kfunc_map_insert(map, cgrp, cgrp.wrapping_add(72));
            if status != 0 {
                *err = 1;
                return 0;
            }
            let v = cgrps_kfunc_map_value_lookup(map, cgrp.wrapping_add(72));
            if v.is_null() {
                *err = 2;
                return 0;
            }
            bpf_rcu_read_lock();
            let kptr = load_kptr(v, 0);
            if kptr.is_null() {
                *err = 3;
            }
            bpf_rcu_read_unlock();
            0
        }

        #[inline(never)]
        fn test_cgrp_get_ancestors(
            context: &BpfRawTracepointArgs<
                2,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_RAW_TP,
            >,
            pid_tgid: u64,
            pid: &i32,
            invocations: &mut i32,
            err: &mut i32,
        ) -> u64 {
            let cgrp: *mut u8 = ptr::with_exposed_provenance_mut(offset(
                load64(ptr::from_ref(context).cast::<u8>(), 0),
            ));
            if !is_test_kfunc_task(pid_tgid, pid, invocations) {
                return 0;
            }
            let level = low32(probe32(cgrp, 216)).cast_signed();
            let this =
                bpf_cgroup_ancestor(cgrp, i64::from(level).cast_unsigned());
            if this.is_null() {
                *err = 1;
                return 0;
            }
            if probe32(this, 72) != probe32(cgrp, 72) {
                bpf_cgroup_release(this);
                *err = 2;
                return 0;
            }
            bpf_cgroup_release(this);
            let ancestor1 = bpf_cgroup_ancestor(
                cgrp,
                i64::from(level.wrapping_sub(1)).cast_unsigned(),
            );
            if ancestor1.is_null() {
                *err = 3;
                return 0;
            }
            bpf_cgroup_release(ancestor1);
            let invalid = bpf_cgroup_ancestor(cgrp, 10000);
            if !invalid.is_null() {
                bpf_cgroup_release(invalid);
                *err = 4;
                return 0;
            }
            let invalid = bpf_cgroup_ancestor(cgrp, (-1_i64).cast_unsigned());
            if !invalid.is_null() {
                bpf_cgroup_release(invalid);
                *err = 5;
                return 0;
            }
            0
        }

        #[inline(never)]
        fn test_cgrp_from_id(
            context: &BpfRawTracepointArgs<
                2,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_RAW_TP,
            >,
            pid_tgid: u64,
            pid: &i32,
            invocations: &mut i32,
            err: &mut i32,
        ) -> u64 {
            let cgrp: *mut u8 = ptr::with_exposed_provenance_mut(offset(
                load64(ptr::from_ref(context).cast::<u8>(), 0),
            ));
            if !is_test_kfunc_task(pid_tgid, pid, invocations) {
                return 0;
            }
            let level = low32(probe32(cgrp, 216)).cast_signed();
            let parent = bpf_cgroup_ancestor(
                cgrp,
                i64::from(level.wrapping_sub(1)).cast_unsigned(),
            );
            if parent.is_null() {
                *err = 1;
                return 0;
            }
            let kn: *const u8 =
                ptr::with_exposed_provenance(offset(probe64(parent, 256)));
            let parent_cgid = probe64(kn, 96);
            bpf_cgroup_release(parent);
            let res = bpf_cgroup_from_id(parent_cgid);
            if res.is_null() {
                *err = 2;
                return 0;
            }
            bpf_cgroup_release(res);
            if res != parent {
                *err = 3;
                return 0;
            }
            let res = bpf_cgroup_from_id(u64::MAX);
            if !res.is_null() {
                bpf_cgroup_release(res);
                *err = 4;
                return 0;
            }
            0
        }

        #[inline(never)]
        fn test_cgrp_from_id_ns() -> u64 {
            let cg = bpf_cgroup_from_id(1);
            if cg.is_null() {
                return 42;
            }
            bpf_cgroup_release(cg);
            0
        }

        holds!(
            test_cgrp_acquire_release_argument,
            test_cgrp_acquire_leave_in_map,
            test_cgrp_xchg_release,
            test_cgrp_get_release,
            test_cgrp_get_ancestors,
            test_cgrp_from_id,
            test_cgrp_from_id_ns,
            => [LinuxSafe, XDP]
        );
    };

/// `progs/kfunc_module_order.c:7` to `:30`: `call_kfunc_xy` and
/// `call_kfunc_yx`, `classifier` programs that call the kfuncs of two
/// modules, `bpf_test_modorder_retx` and `bpf_test_modorder_rety`, in both
/// orders and return 0 where they answer `'x'` and `'y'`, -1 otherwise.
/// `prog_tests/kfunc_module_order.c` states `ASSERT_OK_PTR(skel,
/// "kfunc_module_order__open_and_load()")`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn call_kfunc_xy() -> u64 {
        let ret1 = low32(bpf_test_modorder_retx()).cast_signed();
        let ret2 = low32(bpf_test_modorder_rety()).cast_signed();
        if ret1 == i32::from(b'x') && ret2 == i32::from(b'y') {
            0
        } else {
            u64::MAX
        }
    }

    #[inline(never)]
    fn call_kfunc_yx() -> u64 {
        let ret1 = low32(bpf_test_modorder_rety()).cast_signed();
        let ret2 = low32(bpf_test_modorder_retx()).cast_signed();
        if ret1 == i32::from(b'y') && ret2 == i32::from(b'x') {
            0
        } else {
            u64::MAX
        }
    }

    holds!(call_kfunc_xy, call_kfunc_yx => [LinuxSafe, XDP]);
};

/// `crypto_ctx_insert` of `progs/crypto_common.h:37` to `:61`: the zeroed
/// value written into `__crypto_ctx_map` (array, one 8-byte value holding
/// the kptr `ctx`) at 0, looked up again, and the context `ctx` exchanged
/// into its kptr; every path past a failure releases `ctx` or the context
/// the exchange answers (`-ENOENT` -2, `-EEXIST` -17).
#[inline(always)]
fn crypto_ctx_insert(map: *const BpfMap, ctx: *mut u8) -> i32 {
    let key: u32 = 0;
    let local: u64 = 0;
    let err = bpf_map_update_elem(
        map,
        (&raw const key).cast(),
        (&raw const local).cast(),
        0,
    )
    .cast_signed();
    if err != 0 {
        bpf_crypto_ctx_release(ctx);
        return low32(err.cast_unsigned()).cast_signed();
    }
    let v = bpf_map_lookup_elem(map, (&raw const key).cast());
    if v.is_null() {
        bpf_crypto_ctx_release(ctx);
        return -2;
    }
    let old = bpf_kptr_xchg(v, ctx);
    if !old.is_null() {
        bpf_crypto_ctx_release(old);
        return -17;
    }
    0
}

/// The 408 bytes of `struct bpf_crypto_params` the `syscall` programs of
/// `progs/crypto_sanity.c` and `progs/crypto_bench.c` build in a global:
/// `type` `"skcipher"` at 0, `algo` (128 bytes) at 16 from the global the
/// loader writes, `key` (256 bytes) at 144, `key_len` at 400 and `authsize`
/// at 404.
#[inline(always)]
fn crypto_params(
    algo: &[u8; 128],
    key: &[u8; 256],
    key_len: u32,
    authsize: u32,
) -> [u8; 408] {
    let mut params = [0_u8; 408];
    let kind = *b"skcipher\0";
    let mut i = 0;
    while i < 9 {
        params[i] = kind[i];
        i += 1;
    }
    let mut i = 0;
    while i < 128 {
        params[16 + i] = algo[i];
        i += 1;
    }
    let mut i = 0;
    while i < 256 {
        params[144 + i] = key[i];
        i += 1;
    }
    store32(params.as_mut_ptr(), 400, u64::from(key_len));
    store32(params.as_mut_ptr(), 404, u64::from(authsize));
    params
}

/// `progs/crypto_sanity.c:29` to `:184` with `progs/crypto_common.h`:
/// `skb_crypto_setup`, a `syscall` program that ends with `status =
/// -EINVAL` (-22) for a `key_len` past 256, creates a crypto context over
/// `"skcipher"`, the global `algo` and `key`, stores the error into
/// `status` at a null answer and inserts the context into the kptr of
/// `__crypto_ctx_map`; `decrypt_sanity` and `encrypt_sanity`, `tc`
/// programs that take the payload through `skb_dynptr_validate` (the
/// `protocol` `htons(ETH_P_IPV6)` 0xdd86, the 40-byte IPv6 header at
/// `ETH_HLEN` 14 with `nexthdr` (6) `IPPROTO_UDP` 17, the 8-byte UDP header
/// at 54 with `dest` (2) `htons(udp_test_port)`, a `len` of at least `62 +
/// 16`, `bpf_skb_pull_data(skb, 78)` and a skb dynptr adjusted to `62..78`),
/// return `TC_ACT_SHOT` (2) past each failure with `status` set, load the
/// kptr of the map value past its null checks (`-ENOENT` -2), decrypt or
/// encrypt into a dynptr over the 8-byte global `dst_bad`, go to the exit
/// where the answer stands apart from `-EINVAL`, and decrypt or encrypt
/// again into a dynptr over the 16-byte global `dst`.
/// `prog_tests/crypto_sanity.c` states `ASSERT_OK_PTR(skel, "skel open")` on
/// `crypto_sanity__open_and_load()`: the kernel loads the three programs.
const _: () = {
    #[inline(always)]
    fn skb_dynptr_validate(
        skb: *const u8,
        protocol: u32,
        len: u32,
        udp_test_port: &u16,
        psrc: *mut u8,
    ) -> i32 {
        if protocol != 0xdd86 {
            return -1;
        }
        let mut ip6h = [0_u8; 40];
        if bpf_skb_load_bytes(skb, 14, ip6h.as_mut_ptr(), 40).cast_signed() != 0
        {
            return -1;
        }
        if ip6h[6] != 17 {
            return -1;
        }
        let mut udph = [0_u8; 8];
        if bpf_skb_load_bytes(skb, u64::from(14_u32 + 40), udph.as_mut_ptr(), 8)
            .cast_signed()
            != 0
        {
            return -1;
        }
        if load16(udph.as_ptr(), 2) != u64::from(udp_test_port.swap_bytes()) {
            return -1;
        }
        let offset: u32 = 14 + 40 + 8;
        if len < offset + 16 {
            return -1;
        }
        bpf_skb_pull_data(skb, u64::from(offset + 16));
        bpf_dynptr_from_skb(skb, 0, psrc);
        bpf_dynptr_adjust(psrc, u64::from(offset), u64::from(offset + 16));
        0
    }

    #[inline(never)]
    fn skb_crypto_setup(
        map: *const u8,
        key_len: &u32,
        authsize: &u32,
        algo: &[u8; 128],
        key: &[u8; 256],
        status: &mut i32,
    ) -> u64 {
        *status = 0;
        if *key_len > 256 {
            *status = -22;
            return 0;
        }
        let params = crypto_params(algo, key, *key_len, *authsize);
        let mut err: i32 = 0;
        let cctx = bpf_crypto_ctx_create(params.as_ptr(), 408, &raw mut err);
        if cctx.is_null() {
            *status = err;
            return 0;
        }
        let err = crypto_ctx_insert(map.cast(), cctx);
        if err != 0 && err != -17 {
            *status = err;
        }
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro sanity($($name:ident: $kfunc:ident;)+) {
        $(
            #[inline(never)]
            fn $name(
                skb: *const u8,
                protocol: u32,
                len: u32,
                udp_test_port: &u16,
                map: *const u8,
                status: &mut i32,
                dst: &mut [u8; 16],
                dst_bad: &mut [u8; 8],
            ) -> u64 {
                let mut psrc = MaybeUninit::<[u64; 2]>::uninit();
                let mut pdst = MaybeUninit::<[u64; 2]>::uninit();
                let psrc = psrc.as_mut_ptr().cast::<u8>();
                let pdst = pdst.as_mut_ptr().cast::<u8>();
                *status = 0;
                let err =
                    skb_dynptr_validate(skb, protocol, len, udp_test_port, psrc);
                if err < 0 {
                    *status = err;
                    return 2;
                }
                let key: u32 = 0;
                let v = bpf_map_lookup_elem(map.cast(), (&raw const key).cast());
                if v.is_null() {
                    *status = -2;
                    return 2;
                }
                let ctx = load_kptr(v, 0);
                if ctx.is_null() {
                    *status = -2;
                    return 2;
                }
                bpf_dynptr_from_mem(dst_bad.as_mut_ptr(), 8, 0, pdst);
                *status = low32($kfunc(ctx, psrc, pdst, ptr::null())).cast_signed();
                if *status == 0 {
                    *status = -5;
                }
                if *status != -22 {
                    return 2;
                }
                bpf_dynptr_from_mem(dst.as_mut_ptr(), 16, 0, pdst);
                *status = low32($kfunc(ctx, psrc, pdst, ptr::null())).cast_signed();
                2
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    sanity!(
        decrypt_sanity: bpf_crypto_decrypt;
        encrypt_sanity: bpf_crypto_encrypt;
    );

    holds!(skb_crypto_setup => [LinuxSafe, XDP]);
};

/// `progs/crypto_bench.c:23` to `:105` with `progs/crypto_common.h`:
/// `crypto_setup`, a `syscall` program that ends with `status = -EINVAL`
/// (-22) where `cipher[0]` stands zero, `key_len` stands zero or past 256,
/// creates a crypto context over `"skcipher"`, the global `cipher` and `key`,
/// and inserts it into the kptr of `__crypto_ctx_map`; `crypto_encrypt` and
/// `crypto_decrypt`, `tc` programs that load the kptr of the map value past
/// its null checks (`status = -ENOENT` and return 0, or return `-ENOENT`),
/// take a skb dynptr over the packet and a dynptr over the first `len`
/// (the `const volatile` 16 the loader keeps) bytes of the 256-byte global
/// `dst`, encrypt or decrypt into it and add 1 to the global `hits`
/// atomically. `benchs/bench_bpf_crypto.c` ends the benchmark with "failed
/// to load skeleton" where `crypto_bench__load` answers an error: the
/// kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn crypto_setup(
        map: *const u8,
        cipher: &[u8; 128],
        key_len: &u32,
        authsize: &u32,
        key: &[u8; 256],
        status: &mut i32,
    ) -> u64 {
        let mut err: i32 = 0;
        *status = 0;
        if cipher[0] == 0 || *key_len == 0 || *key_len > 256 {
            *status = -22;
            return 0;
        }
        let params = crypto_params(cipher, key, *key_len, *authsize);
        let cctx = bpf_crypto_ctx_create(params.as_ptr(), 408, &raw mut err);
        if cctx.is_null() {
            *status = err;
            return 0;
        }
        err = crypto_ctx_insert(map.cast(), cctx);
        if err != 0 && err != -17 {
            *status = err;
        }
        0
    }

    #[inline(never)]
    fn crypto_encrypt(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        map: *const BpfMap,
        dst: &mut [u8; 256],
        status: &mut i32,
        hits: &AtomicU64,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let len: u32 = 16;
        let mut psrc = MaybeUninit::<[u64; 2]>::uninit();
        let mut pdst = MaybeUninit::<[u64; 2]>::uninit();
        let psrc = psrc.as_mut_ptr().cast::<u8>();
        let pdst = pdst.as_mut_ptr().cast::<u8>();
        let key: u32 = 0;
        let v = bpf_map_lookup_elem(map, (&raw const key).cast());
        if v.is_null() {
            *status = -2;
            return 0;
        }
        let ctx = load_kptr(v, 0);
        if ctx.is_null() {
            *status = -2;
            return 0;
        }
        bpf_dynptr_from_skb(skb, 0, psrc);
        bpf_dynptr_from_mem(dst.as_mut_ptr(), u64::from(len), 0, pdst);
        *status = low32(bpf_crypto_encrypt(ctx, psrc, pdst, ptr::null()))
            .cast_signed();
        hits.fetch_add(1, SeqCst);
        0
    }

    #[inline(never)]
    fn crypto_decrypt(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        map: *const BpfMap,
        dst: &mut [u8; 256],
        status: &mut i32,
        hits: &AtomicU64,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let len: u32 = 16;
        let mut psrc = MaybeUninit::<[u64; 2]>::uninit();
        let mut pdst = MaybeUninit::<[u64; 2]>::uninit();
        let psrc = psrc.as_mut_ptr().cast::<u8>();
        let pdst = pdst.as_mut_ptr().cast::<u8>();
        let key: u32 = 0;
        let v = bpf_map_lookup_elem(map, (&raw const key).cast());
        if v.is_null() {
            return (-2_i64).cast_unsigned();
        }
        let ctx = load_kptr(v, 0);
        if ctx.is_null() {
            return (-2_i64).cast_unsigned();
        }
        bpf_dynptr_from_skb(skb, 0, psrc);
        bpf_dynptr_from_mem(dst.as_mut_ptr(), u64::from(len), 0, pdst);
        *status = low32(bpf_crypto_decrypt(ctx, psrc, pdst, ptr::null()))
            .cast_signed();
        hits.fetch_add(1, SeqCst);
        0
    }

    holds!(crypto_setup, crypto_encrypt, crypto_decrypt => [LinuxSafe, XDP]);
};

/// `progs/kfunc_implicit_args_tracing.c:14` to `:77`:
/// `trace_implicit_arg_fentry` and `trace_implicit_arg_fexit`, an `fentry`
/// and an `fexit` program on the kfunc `bpf_kfunc_implicit_arg`, whose
/// `check_implicit_args` stores the count of arguments `bpf_get_func_arg_cnt`
/// answers and the second argument into globals and ands the checks of a
/// count of 2, a first argument whose low 32 bits read 5, a nonzero second
/// argument and `-EINVAL` (-22) for the third, then ands the answer of
/// `bpf_get_func_ret` (`-EOPNOTSUPP` -95 at entry, 0 with a return value of
/// 5 at exit); and `trigger_implicit_arg`, a `syscall` program that returns
/// `bpf_kfunc_implicit_arg(5)`. `prog_tests/kfunc_implicit_args_tracing.c`
/// states `ASSERT_OK_PTR(skel, "open_and_load")`: the kernel loads the three
/// programs.
const _: () = {
    #[inline(always)]
    fn check_implicit_args(
        ctx: *const u8,
        arg_cnt: &mut u64,
        aux_arg: &mut u64,
    ) -> u64 {
        let mut a: u64 = 0;
        let mut aux: u64 = 0;
        let mut z: u64 = 0;
        *arg_cnt = bpf_get_func_arg_cnt(ctx);
        let mut result = u64::from(*arg_cnt == 2);
        let err = bpf_get_func_arg(ctx, 0, &raw mut a).cast_signed();
        result &= u64::from(err == 0 && low32(a).cast_signed() == 5);
        let err = bpf_get_func_arg(ctx, 1, &raw mut aux).cast_signed();
        *aux_arg = aux;
        result &= u64::from(err == 0 && aux != 0);
        let err = bpf_get_func_arg(ctx, 2, &raw mut z).cast_signed();
        result &= u64::from(err == -22);
        result
    }

    #[inline(never)]
    fn trace_implicit_arg_fentry(
        ctx: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        fentry_result: &mut u64,
        fentry_arg_cnt: &mut u64,
        fentry_aux_arg: &mut u64,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let mut ret: u64 = 0;
        *fentry_result =
            check_implicit_args(ctx, fentry_arg_cnt, fentry_aux_arg);
        let err = bpf_get_func_ret(ctx, &raw mut ret).cast_signed();
        *fentry_result &= u64::from(err == -95);
        0
    }

    #[inline(never)]
    fn trace_implicit_arg_fexit(
        ctx: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT>,
        fexit_result: &mut u64,
        fexit_arg_cnt: &mut u64,
        fexit_aux_arg: &mut u64,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let mut ret: u64 = 0;
        *fexit_result = check_implicit_args(ctx, fexit_arg_cnt, fexit_aux_arg);
        let err = bpf_get_func_ret(ctx, &raw mut ret).cast_signed();
        *fexit_result &= u64::from(err == 0 && ret == 5);
        0
    }

    #[inline(never)]
    fn trigger_implicit_arg() -> u64 {
        i64::from(low32(bpf_kfunc_implicit_arg(5)).cast_signed())
            .cast_unsigned()
    }

    holds!(
        trace_implicit_arg_fentry,
        trace_implicit_arg_fexit,
        trigger_implicit_arg,
        => [LinuxSafe, XDP]
    );
};

/// `progs/sock_destroy_prog.c:21` to `:172`: `sock_connect`, a
/// `cgroup/connect6` program that returns 1 past a `family` or
/// `user_family` apart from `AF_INET6` (10) and writes the cookie of the
/// socket into `tcp_conn_sockets` or `udp_conn_sockets` (arrays, one 8-byte
/// value) at 0 for `IPPROTO_TCP` (6) and `IPPROTO_UDP` (17); the `iter/tcp`
/// programs `iter_tcp6_client`, `iter_tcp6_server` and
/// `iter_tcp6_timewait` and the `iter/udp` programs `iter_udp6_client` and
/// `iter_udp6_server`, which take the nullable socket of the iterator
/// context, return 0 at null and past a `skc_family` (16 of `struct
/// sock_common`) apart from `AF_INET6`, and hand the socket to
/// `bpf_sock_destroy` where its cookie equals the map value, where its
/// `inet_sport` (838 of `struct inet_sock`, reached through
/// `bpf_skc_to_tcp6_sock` or the UDP socket itself) equals the global
/// `serv_port`, or past `bpf_skc_to_tcp_timewait_sock` and the cookie check,
/// adding 1 to `tw_found` and storing the answer into `tw_destroy_err`.
/// `prog_tests/sock_destroy.c` states `ASSERT_OK_PTR(skel, "skel_open")` on
/// `sock_destroy_prog__open_and_load()`: the kernel loads the six programs.
const _: () = {
    static TCP_CONN_SOCKETS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);
    static UDP_CONN_SOCKETS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);

    #[inline(never)]
    fn sock_connect(
        ctx: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_CONNECT,
        >,
        family: u32,
        user_family: u32,
        protocol: u32,
    ) -> u64 {
        let tcp_conn_sockets = &raw const TCP_CONN_SOCKETS;
        let udp_conn_sockets = &raw const UDP_CONN_SOCKETS;
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let key: i32 = 0;
        let keyc: u32 = 0;
        if family != 10 || user_family != 10 {
            return 1;
        }
        let sock_cookie = bpf_get_socket_cookie(ctx);
        if protocol == 6 {
            bpf_map_update_elem(
                tcp_conn_sockets,
                (&raw const key).cast(),
                (&raw const sock_cookie).cast(),
                0,
            );
        } else if protocol == 17 {
            bpf_map_update_elem(
                udp_conn_sockets,
                (&raw const keyc).cast(),
                (&raw const sock_cookie).cast(),
                0,
            );
        } else {
            return 1;
        }
        1
    }

    #[inline(never)]
    fn iter_tcp6_client(sk_common: *const u8) -> u64 {
        let tcp_conn_sockets = &raw const TCP_CONN_SOCKETS;
        let key: i32 = 0;
        if sk_common.is_null() {
            return 0;
        }
        if probe16(sk_common, 16) != 10 {
            return 0;
        }
        let sock_cookie = bpf_get_socket_cookie(sk_common);
        let val =
            bpf_map_lookup_elem(tcp_conn_sockets, (&raw const key).cast());
        if val.is_null() {
            return 0;
        }
        if sock_cookie == load64(val, 0) {
            bpf_sock_destroy(sk_common);
        }
        0
    }

    #[inline(never)]
    fn iter_tcp6_server(sk_common: *const u8, serv_port: &u16) -> u64 {
        if sk_common.is_null() {
            return 0;
        }
        if probe16(sk_common, 16) != 10 {
            return 0;
        }
        let tcp_sk = bpf_skc_to_tcp6_sock(sk_common.cast());
        if tcp_sk.is_null() {
            return 0;
        }
        let srcp = probe16(tcp_sk, 838);
        if srcp == u64::from(*serv_port) {
            bpf_sock_destroy(sk_common);
        }
        0
    }

    #[inline(never)]
    fn iter_tcp6_timewait(
        sk_common: *const u8,
        tw_found: &mut i32,
        tw_destroy_err: &mut i32,
    ) -> u64 {
        let tcp_conn_sockets = &raw const TCP_CONN_SOCKETS;
        let key: i32 = 0;
        if sk_common.is_null() {
            return 0;
        }
        if probe16(sk_common, 16) != 10 {
            return 0;
        }
        if bpf_skc_to_tcp_timewait_sock(sk_common.cast()).is_null() {
            return 0;
        }
        let val =
            bpf_map_lookup_elem(tcp_conn_sockets, (&raw const key).cast());
        if val.is_null() {
            return 0;
        }
        if bpf_get_socket_cookie(sk_common) != load64(val, 0) {
            return 0;
        }
        *tw_found = tw_found.wrapping_add(1);
        *tw_destroy_err = low32(bpf_sock_destroy(sk_common)).cast_signed();
        0
    }

    #[inline(never)]
    fn iter_udp6_client(udp_sk: *const u8) -> u64 {
        let udp_conn_sockets = &raw const UDP_CONN_SOCKETS;
        let key: i32 = 0;
        if udp_sk.is_null() {
            return 0;
        }
        let sock_cookie = bpf_get_socket_cookie(udp_sk);
        let val =
            bpf_map_lookup_elem(udp_conn_sockets, (&raw const key).cast());
        if val.is_null() {
            return 0;
        }
        if sock_cookie == load64(val, 0) {
            bpf_sock_destroy(udp_sk);
        }
        0
    }

    #[inline(never)]
    fn iter_udp6_server(udp_sk: *const u8, serv_port: &u16) -> u64 {
        if udp_sk.is_null() {
            return 0;
        }
        let srcp = probe16(udp_sk, 838);
        if srcp == u64::from(*serv_port) {
            bpf_sock_destroy(udp_sk);
        }
        0
    }

    holds!(
        sock_connect,
        iter_tcp6_client,
        iter_tcp6_server,
        iter_tcp6_timewait,
        iter_udp6_client,
        iter_udp6_server,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_bpf_nf.c:92` to `:363`: `nf_xdp_ct_test` (`xdp`) and
/// `nf_skb_ct_test` (`tc`), each running `nf_ct_test` and
/// `nf_ct_opts_new_test` over the XDP or skb conntrack kfuncs. `nf_ct_test`
/// takes a 36-byte `struct bpf_sock_tuple` whose 12-byte `ipv4` it zeroes
/// and a 12-byte `struct bpf_ct_opts___local` (`netns_id` -1 at 0, `error`
/// 4, `l4proto` `IPPROTO_TCP` 6 at 8, `dir` 9, `reserved` 10), and looks up
/// with `reserved[0] = 1`, with `netns_id = -2`, with an `opts__sz` of 11,
/// with `error = CT_OPTS_ERROR_GUARD` (0x12345678) and an `opts__sz` of 4,
/// allocates with an `opts__sz` of 4 (inserting and releasing at a non-null
/// answer), looks up with `IPPROTO_ICMP` (1), with `netns_id = 0xf00f`,
/// plainly and with a `tuple__sz` of 11, releasing each non-null answer and
/// storing `error` into its global otherwise; then it fills the tuple with
/// random numbers, allocates, and past the null check of the entry sets its
/// timeout to 10000, its `mark` (168 of `struct nf_conn`) to 77 and its
/// source and destination translation (`sport` and `dport` the random
/// numbers `% 65535 + 1`), inserts it, looks the tuple up, compares the
/// reply tuple (`tuplehash[IP_CT_DIR_REPLY].tuple` at 88: `dst.u3.ip` 108,
/// `dst.u.all` 124, `src.u3.ip` 88, `src.u.all` 104) with the translation,
/// changes the timeout to 10000, stores `timeout` (8) less
/// `bpf_jiffies64()` divided by `CONFIG_HZ`, the `mark` and the `status`
/// (128) past `bpf_ct_change_status(ct_lk, IPS_CONFIRMED | IPS_SEEN_REPLY)`
/// (`0x8 | 0x2`), and releases both entries; last it looks up the tuple of
/// the globals `saddr`, `daddr`, `sport` and `dport`, adding 1 to a `mark` of
/// 42. `nf_ct_opts_new_test` takes the 16-byte `struct bpf_ct_opts___new`
/// (`ct_zone_id` 10, `ct_zone_dir` 12, `reserved` 13), looks up with
/// `reserved[0] = 1`, allocates in the zone 10 of `NF_CT_ZONE_DIR_ORIG`
/// (1), sets the timeout and the translation, inserts the entry and looks it
/// up in its zone, with `NF_CT_ZONE_DIR_REPL` (2) and in the zone 0. The
/// globals read as the fields of `Bss`, and `CONFIG_HZ`, the `__kconfig`
/// extern the loader fills, as an argument. `prog_tests/bpf_nf.c` states
/// `ASSERT_OK_PTR(skel, "test_bpf_nf__open_and_load")`: the kernel loads both
/// programs.
const _: () = {
    #[repr(C)]
    struct Bss {
        test_einval_reserved: i32,
        test_einval_reserved_new: i32,
        test_einval_netns_id: i32,
        test_einval_len_opts: i32,
        test_einval_len_opts_small_lookup: i32,
        test_einval_len_opts_small_alloc: i32,
        test_eproto_l4proto: i32,
        test_enonet_netns_id: i32,
        test_enoent_lookup: i32,
        test_eafnosupport: i32,
        test_alloc_entry: i32,
        test_insert_entry: i32,
        test_succ_lookup: i32,
        test_ct_zone_id_alloc_entry: i32,
        test_ct_zone_id_insert_entry: i32,
        test_ct_zone_id_succ_lookup: i32,
        test_ct_zone_dir_enoent_lookup: i32,
        test_ct_zone_id_enoent_lookup: i32,
        test_delta_timeout: u32,
        test_status: u32,
        test_insert_lookup_mark: u32,
        test_snat_addr: i32,
        test_dnat_addr: i32,
        saddr: u32,
        sport: u16,
        daddr: u32,
        dport: u16,
        test_exist_lookup: i32,
        test_exist_lookup_mark: u32,
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro nf_ct($name:ident: $lookup_fn:ident, $alloc_fn:ident) {
        #[inline(never)]
        fn $name(ctx: *const u8, config_hz: u64, bss: &mut Bss) -> u64 {
            nf_ct_test(ctx, config_hz, bss);
            nf_ct_opts_new_test(ctx, bss);
            0
        }

        #[inline(always)]
        fn lookup(ctx: *const u8, tuple: &mut [u8; 36], tuple_sz: u32, opts: &mut [u8; 16], opts_sz: u32) -> *mut u8 {
            $lookup_fn(ctx, tuple.as_mut_ptr(), u64::from(tuple_sz), opts.as_mut_ptr(), u64::from(opts_sz))
        }

        #[inline(always)]
        fn alloc(ctx: *const u8, tuple: &mut [u8; 36], tuple_sz: u32, opts: &mut [u8; 16], opts_sz: u32) -> *mut u8 {
            $alloc_fn(ctx, tuple.as_mut_ptr(), u64::from(tuple_sz), opts.as_mut_ptr(), u64::from(opts_sz))
        }

        #[inline(always)]
        fn nf_ct_test(ctx: *const u8, config_hz: u64, bss: &mut Bss) {
            let mut opts_def = [0_u8; 16];
            let opts = opts_def.as_mut_ptr();
            store32(opts, 0, (-1_i64).cast_unsigned());
            store8(opts, 8, 6);
            let mut bpf_tuple = [0_u8; 36];
            let mut i = 0;
            while i < 12 {
                bpf_tuple[i] = 0;
                i += 1;
            }
            let error = |opts_def: &[u8; 16]| -> i32 {
                low32(load32(opts_def.as_ptr(), 4)).cast_signed()
            };

            opts_def[10] = 1;
            let ct = lookup(ctx, &mut bpf_tuple, 12, &mut opts_def, 12);
            opts_def[10] = 0;
            opts_def[8] = 6;
            if ct.is_null() {
                bss.test_einval_reserved = error(&opts_def);
            } else {
                bpf_ct_release(ct);
            }

            store32(opts_def.as_mut_ptr(), 0, (-2_i64).cast_unsigned());
            let ct = lookup(ctx, &mut bpf_tuple, 12, &mut opts_def, 12);
            store32(opts_def.as_mut_ptr(), 0, (-1_i64).cast_unsigned());
            if ct.is_null() {
                bss.test_einval_netns_id = error(&opts_def);
            } else {
                bpf_ct_release(ct);
            }

            let ct = lookup(ctx, &mut bpf_tuple, 12, &mut opts_def, 12 - 1);
            if ct.is_null() {
                bss.test_einval_len_opts = error(&opts_def);
            } else {
                bpf_ct_release(ct);
            }

            store32(opts_def.as_mut_ptr(), 4, 0x12345678);
            let ct = lookup(ctx, &mut bpf_tuple, 12, &mut opts_def, 4);
            if ct.is_null() {
                bss.test_einval_len_opts_small_lookup = error(&opts_def);
            } else {
                bpf_ct_release(ct);
                bss.test_einval_len_opts_small_lookup = -22;
            }

            store32(opts_def.as_mut_ptr(), 4, 0x12345678);
            let ct = alloc(ctx, &mut bpf_tuple, 12, &mut opts_def, 4);
            if ct.is_null() {
                bss.test_einval_len_opts_small_alloc = error(&opts_def);
            } else {
                let ct = bpf_ct_insert_entry(ct);
                if !ct.is_null() {
                    bpf_ct_release(ct);
                }
                bss.test_einval_len_opts_small_alloc = -22;
            }

            opts_def[8] = 1;
            let ct = lookup(ctx, &mut bpf_tuple, 12, &mut opts_def, 12);
            opts_def[8] = 6;
            if ct.is_null() {
                bss.test_eproto_l4proto = error(&opts_def);
            } else {
                bpf_ct_release(ct);
            }

            store32(opts_def.as_mut_ptr(), 0, 0xf00f);
            let ct = lookup(ctx, &mut bpf_tuple, 12, &mut opts_def, 12);
            store32(opts_def.as_mut_ptr(), 0, (-1_i64).cast_unsigned());
            if ct.is_null() {
                bss.test_enonet_netns_id = error(&opts_def);
            } else {
                bpf_ct_release(ct);
            }

            let ct = lookup(ctx, &mut bpf_tuple, 12, &mut opts_def, 12);
            if ct.is_null() {
                bss.test_enoent_lookup = error(&opts_def);
            } else {
                bpf_ct_release(ct);
            }

            let ct = lookup(ctx, &mut bpf_tuple, 12 - 1, &mut opts_def, 12);
            if ct.is_null() {
                bss.test_eafnosupport = error(&opts_def);
            } else {
                bpf_ct_release(ct);
            }

            let tuple = bpf_tuple.as_mut_ptr();
            store32(tuple, 0, bpf_get_prandom_u32());
            store32(tuple, 4, bpf_get_prandom_u32());
            store16(tuple, 8, bpf_get_prandom_u32());
            store16(tuple, 10, bpf_get_prandom_u32());

            let ct = alloc(ctx, &mut bpf_tuple, 12, &mut opts_def, 12);
            if !ct.is_null() {
                let sport = low16(u64::from(low32(bpf_get_prandom_u32()) % 65535 + 1));
                let dport = low16(u64::from(low32(bpf_get_prandom_u32()) % 65535 + 1));
                let mut saddr = [0_u8; 16];
                let mut daddr = [0_u8; 16];
                bpf_ct_set_timeout(ct, 10000);
                store32(ct, 168, 77);
                store32(saddr.as_mut_ptr(), 0, bpf_get_prandom_u32());
                bpf_ct_set_nat_info(ct, saddr.as_ptr(), i64::from(i32::from(sport)).cast_unsigned(), 0);
                store32(daddr.as_mut_ptr(), 0, bpf_get_prandom_u32());
                bpf_ct_set_nat_info(ct, daddr.as_ptr(), i64::from(i32::from(dport)).cast_unsigned(), 1);
                let ct_ins = bpf_ct_insert_entry(ct);
                if !ct_ins.is_null() {
                    let ct_lk = lookup(ctx, &mut bpf_tuple, 12, &mut opts_def, 12);
                    if !ct_lk.is_null() {
                        if probe32(ct_lk, 108) == load32(saddr.as_ptr(), 0)
                            && probe16(ct_lk, 124) == u64::from(sport.swap_bytes())
                        {
                            bss.test_snat_addr = 0;
                        }
                        if probe32(ct_lk, 88) == load32(daddr.as_ptr(), 0)
                            && probe16(ct_lk, 104) == u64::from(dport.swap_bytes())
                        {
                            bss.test_dnat_addr = 0;
                        }
                        bpf_ct_change_timeout(ct_lk, 10000);
                        bss.test_delta_timeout =
                            low32(probe32(ct_lk, 8).wrapping_sub(bpf_jiffies64()));
                        bss.test_delta_timeout =
                            low32(div64(u64::from(bss.test_delta_timeout), config_hz));
                        bss.test_insert_lookup_mark = low32(probe32(ct_lk, 168));
                        bpf_ct_change_status(ct_lk, u64::from(0x8_u32 | 0x2));
                        bss.test_status = low32(probe64(ct_lk, 128));
                        bpf_ct_release(ct_lk);
                        bss.test_succ_lookup = 0;
                    }
                    bpf_ct_release(ct_ins);
                    bss.test_insert_entry = 0;
                }
                bss.test_alloc_entry = 0;
            }

            store32(tuple, 0, u64::from(bss.saddr));
            store32(tuple, 4, u64::from(bss.daddr));
            store16(tuple, 8, u64::from(bss.sport));
            store16(tuple, 10, u64::from(bss.dport));
            let ct = lookup(ctx, &mut bpf_tuple, 12, &mut opts_def, 12);
            if ct.is_null() {
                bss.test_exist_lookup = error(&opts_def);
            } else {
                bss.test_exist_lookup = 0;
                if probe32(ct, 168) == 42 {
                    store32(ct, 168, probe32(ct, 168).wrapping_add(1));
                    bss.test_exist_lookup_mark = low32(probe32(ct, 168));
                }
                bpf_ct_release(ct);
            }
        }

        #[inline(always)]
        fn nf_ct_opts_new_test(ctx: *const u8, bss: &mut Bss) {
            let mut opts_def = [0_u8; 16];
            let opts = opts_def.as_mut_ptr();
            store32(opts, 0, (-1_i64).cast_unsigned());
            store8(opts, 8, 6);
            let mut bpf_tuple = [0_u8; 36];
            let mut i = 0;
            while i < 12 {
                bpf_tuple[i] = 0;
                i += 1;
            }

            opts_def[13] = 1;
            let ct = lookup(ctx, &mut bpf_tuple, 12, &mut opts_def, 16);
            opts_def[13] = 0;
            if ct.is_null() {
                bss.test_einval_reserved_new = low32(load32(opts_def.as_ptr(), 4)).cast_signed();
            } else {
                bpf_ct_release(ct);
            }

            let tuple = bpf_tuple.as_mut_ptr();
            store32(tuple, 0, bpf_get_prandom_u32());
            store32(tuple, 4, bpf_get_prandom_u32());
            store16(tuple, 8, bpf_get_prandom_u32());
            store16(tuple, 10, bpf_get_prandom_u32());

            store16(opts_def.as_mut_ptr(), 10, 10);
            opts_def[12] = 1;
            let ct = alloc(ctx, &mut bpf_tuple, 12, &mut opts_def, 16);
            if !ct.is_null() {
                let sport = low16(u64::from(low32(bpf_get_prandom_u32()) % 65535 + 1));
                let dport = low16(u64::from(low32(bpf_get_prandom_u32()) % 65535 + 1));
                let mut saddr = [0_u8; 16];
                let mut daddr = [0_u8; 16];
                bpf_ct_set_timeout(ct, 10000);
                store32(saddr.as_mut_ptr(), 0, bpf_get_prandom_u32());
                bpf_ct_set_nat_info(ct, saddr.as_ptr(), i64::from(i32::from(sport)).cast_unsigned(), 0);
                store32(daddr.as_mut_ptr(), 0, bpf_get_prandom_u32());
                bpf_ct_set_nat_info(ct, daddr.as_ptr(), i64::from(i32::from(dport)).cast_unsigned(), 1);
                let ct_ins = bpf_ct_insert_entry(ct);
                if !ct_ins.is_null() {
                    let ct_lk = lookup(ctx, &mut bpf_tuple, 12, &mut opts_def, 16);
                    if !ct_lk.is_null() {
                        bpf_ct_release(ct_lk);
                        bss.test_ct_zone_id_succ_lookup = 0;
                    }
                    opts_def[12] = 2;
                    let ct_lk = lookup(ctx, &mut bpf_tuple, 12, &mut opts_def, 16);
                    opts_def[12] = 1;
                    if ct_lk.is_null() {
                        bss.test_ct_zone_dir_enoent_lookup =
                            low32(load32(opts_def.as_ptr(), 4)).cast_signed();
                    } else {
                        bpf_ct_release(ct_lk);
                    }
                    store16(opts_def.as_mut_ptr(), 10, 0);
                    let ct_lk = lookup(ctx, &mut bpf_tuple, 12, &mut opts_def, 16);
                    if ct_lk.is_null() {
                        bss.test_ct_zone_id_enoent_lookup =
                            low32(load32(opts_def.as_ptr(), 4)).cast_signed();
                    } else {
                        bpf_ct_release(ct_lk);
                    }
                    bpf_ct_release(ct_ins);
                    bss.test_ct_zone_id_insert_entry = 0;
                }
                bss.test_ct_zone_id_alloc_entry = 0;
            }
        }

        holds!($name => [LinuxSafe, XDP]);
    }

    const _: () = {
        nf_ct!(nf_xdp_ct_test: bpf_xdp_ct_lookup, bpf_xdp_ct_alloc);
    };

    const _: () = {
        nf_ct!(nf_skb_ct_test: bpf_skb_ct_lookup, bpf_skb_ct_alloc);
    };
};

/// `set_if_not_errno_or_zero(x, -EFAULT)` of `progs/err.h:9` to `:14`: the
/// three instructions `if x s< -4095 goto +1; if x s<= 0 goto +1; x =
/// -14`, which keep `x` inside `[-4095, 0]` and turn every other value into
/// `-EFAULT`.
#[inline(always)]
fn set_if_not_errno_or_zero(x: i32) -> i32 {
    if x < -4095 {
        return -14;
    }
    if x <= 0 {
        return x;
    }
    -14
}

/// `progs/read_cgroupfs_xattr.c:12` to `:60`, `test_file_open`: an
/// `lsm.s/file_open` program that returns 0 for a pid apart from the global
/// `target_pid`, takes the cgroup of `bpf_get_current_cgroup_id()` inside an
/// RCU read region, returning 0 at null past the unlock, takes a dynptr over
/// the 64-byte global `xattr_value`, walks the ancestors of the cgroup state
/// `&cgrp->self` (0) through a `bpf_iter_css` iterator
/// (`BPF_CGROUP_ITER_ANCESTORS_UP` 4), reads `"user.bpf_test"` of each
/// `css->cgroup` (0) and sets `found_value_a` or `found_value_b` where the
/// answer equals 21, the size of `"bpf_selftest_value_a"` and
/// `"bpf_selftest_value_b"`, and `bpf_strncmp` over those 21 bytes answers
/// 0; it unlocks the region and releases the cgroup.
/// `prog_tests/cgroup_xattr.c` states `ASSERT_OK_PTR(skel,
/// "read_cgroupfs_xattr__open_and_load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn test_file_open(
        cgrp_id: u64,
        pid_tgid: u64,
        target_pid: &i32,
        xattr_value: &mut [u8; 64],
        found_value_a: &mut bool,
        found_value_b: &mut bool,
    ) -> u64 {
        let expected_value_a = *b"bpf_selftest_value_a\0";
        let expected_value_b = *b"bpf_selftest_value_b\0";
        let mut value_ptr = MaybeUninit::<[u64; 2]>::uninit();
        let value_ptr = value_ptr.as_mut_ptr().cast::<u8>();
        if pid_tgid >> 32 != u64::from(target_pid.cast_unsigned()) {
            return 0;
        }
        bpf_rcu_read_lock();
        let cgrp = bpf_cgroup_from_id(cgrp_id);
        if cgrp.is_null() {
            bpf_rcu_read_unlock();
            return 0;
        }
        let css = cgrp;
        bpf_dynptr_from_mem(xattr_value.as_mut_ptr(), 64, 0, value_ptr);
        let mut it = MaybeUninit::<[u64; 3]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_css_new(it, css, 4);
        loop {
            let tmp = bpf_iter_css_next(it);
            if tmp.is_null() {
                break;
            }
            let ret = low32(bpf_cgroup_read_xattr(
                ptr::with_exposed_provenance_mut(offset(load64(tmp, 0))),
                b"user.bpf_test\0".as_ptr(),
                value_ptr,
            ))
            .cast_signed();
            if ret < 0 {
                continue;
            }
            if ret == 21
                && bpf_strncmp(
                    xattr_value.as_ptr(),
                    21,
                    expected_value_a.as_ptr(),
                )
                .cast_signed()
                    == 0
            {
                *found_value_a = true;
            }
            if ret == 21
                && bpf_strncmp(
                    xattr_value.as_ptr(),
                    21,
                    expected_value_b.as_ptr(),
                )
                .cast_signed()
                    == 0
            {
                *found_value_b = true;
            }
        }
        bpf_iter_css_destroy(it);
        bpf_rcu_read_unlock();
        bpf_cgroup_release(cgrp);
        bounded(0, -4095, 0)
    }

    holds!(test_file_open => [LinuxSafe, XDP]);
};

/// `progs/test_get_xattr.c:11` to `:84`: `test_file_open`
/// (`lsm.s/file_open`) and `test_inode_getxattr` (`lsm.s/inode_getxattr`),
/// which return 0 for a pid apart from the global `monitored_pid`, take a
/// dynptr over the 32-byte global `value1` or `value2`, read the four names
/// of `xattr_names` (`"user.kfuncs"`, `"security.bpf.xxx"`,
/// `"security.bpf"`, `"security.selinux"`, 64 bytes each) of the file or the
/// dentry in turn until the answer equals 6, the size of `"hello"`, return 0
/// past an answer apart from 6 or a `bpf_strncmp` apart from 0 and set
/// `found_xattr_from_file` or `found_xattr_from_dentry`; the second returns
/// `-EINVAL` (-22). `prog_tests/fs_kfuncs.c` states `ASSERT_OK_PTR(skel,
/// "test_get_xattr__open_and_load")`: the kernel loads both programs.
const _: () = {
    const XATTR_NAMES: [[u8; 64]; 4] = {
        let mut names = [[0_u8; 64]; 4];
        let given: [&[u8]; 4] = [
            b"user.kfuncs",
            b"security.bpf.xxx",
            b"security.bpf",
            b"security.selinux",
        ];
        let mut n = 0;
        while n < 4 {
            let mut i = 0;
            while i < given[n].len() {
                names[n][i] = given[n][i];
                i += 1;
            }
            n += 1;
        }
        names
    };

    #[rustc_macro_transparency = "semiopaque"]
    macro get_xattr($name:ident: $kfunc:ident, $exit:expr) {
        #[inline(never)]
        fn $name(
            object: *const u8,
            pid_tgid: u64,
            monitored_pid: &u32,
            value: &mut [u8; 32],
            found: &mut u32,
        ) -> u64 {
            let expected_value = *b"hello\0";
            let mut value_ptr = MaybeUninit::<[u64; 2]>::uninit();
            let value_ptr = value_ptr.as_mut_ptr().cast::<u8>();
            let pid = low32(pid_tgid >> 32);
            if pid != *monitored_pid {
                return 0;
            }
            bpf_dynptr_from_mem(value.as_mut_ptr(), 32, 0, value_ptr);
            let mut ret = 0;
            let mut i = 0;
            while i < 4 {
                ret = $kfunc(object, XATTR_NAMES[i].as_ptr(), value_ptr);
                if ret == 6 {
                    break;
                }
                i += 1;
            }
            if ret != 6 {
                return 0;
            }
            if bpf_strncmp(value.as_ptr(), 6, expected_value.as_ptr()).cast_signed() != 0 {
                return 0;
            }
            *found = 1;
            bounded($exit, -4095, 0)
        }

        holds!($name => [LinuxSafe, XDP]);
    }

    get_xattr!(test_file_open: bpf_get_file_xattr, 0);
    get_xattr!(
        test_inode_getxattr: bpf_get_dentry_xattr,
        (-22_i64).cast_unsigned()
    );
};

/// `progs/test_set_remove_xattr.c:12` to `:133`: `test_inode_getxattr`
/// (`lsm.s/inode_getxattr`) and `test_inode_setxattr`
/// (`lsm.s/inode_setxattr`), which return 0 for a pid apart from the global
/// `monitored_pid` and for a name apart from `"security.bpf.foo"` (17 bytes,
/// compared through `bpf_strncmp` past `bpf_probe_read_kernel` of 32 bytes
/// into the global `name_buf`), read `"security.bpf.bar"` of the dentry into
/// a dynptr over the 32-byte global `read_value`, and where the answer stands
/// negative write it from a dynptr over the 6-byte global `value_bar`
/// (`"world"`) and write `"security.selinux"`, or otherwise remove both,
/// setting the four globals of the outcomes; the kernel turns the calls of
/// the second into their `_locked` forms. The first takes the 2 arguments of
/// `inode_getxattr(struct dentry *dentry, const char *name)` and the return
/// slot as its context, and the second the 6 arguments of
/// `inode_setxattr(struct mnt_idmap *idmap, struct dentry *dentry, const
/// char *name, const void *value, size_t size, int flags)` and the return
/// slot, `dentry` at 8 and `name` at 16. `prog_tests/fs_kfuncs.c` states
/// `ASSERT_OK_PTR(skel, "test_set_remove_xattr__open_and_load")`: the kernel
/// loads both programs.
const _: () = {
    #[repr(C)]
    struct Bss {
        monitored_pid: u32,
        value_bar: [u8; 6],
        read_value: [u8; 32],
        set_security_bpf_bar_success: bool,
        remove_security_bpf_bar_success: bool,
        set_security_selinux_fail: bool,
        remove_security_selinux_fail: bool,
        name_buf: [u8; 32],
    }

    #[inline(always)]
    fn name_match_foo(name: *const u8, name_buf: &mut [u8; 32]) -> bool {
        bpf_probe_read_kernel(name_buf.as_mut_ptr(), 32, name);
        bpf_strncmp(name_buf.as_ptr(), 17, b"security.bpf.foo\0".as_ptr())
            .cast_signed()
            == 0
    }

    #[inline(always)]
    fn set_remove(dentry: *const u8, bss: &mut Bss) -> [bool; 4] {
        let mut outcome = [false; 4];
        let mut value_ptr = MaybeUninit::<[u64; 2]>::uninit();
        let value_ptr = value_ptr.as_mut_ptr().cast::<u8>();
        bpf_dynptr_from_mem(bss.read_value.as_mut_ptr(), 32, 0, value_ptr);
        let ret = low32(bpf_get_dentry_xattr(
            dentry,
            b"security.bpf.bar\0".as_ptr(),
            value_ptr,
        ))
        .cast_signed();
        if ret < 0 {
            bpf_dynptr_from_mem(bss.value_bar.as_mut_ptr(), 6, 0, value_ptr);
            let ret = low32(bpf_set_dentry_xattr(
                dentry,
                b"security.bpf.bar\0".as_ptr(),
                value_ptr,
                0,
            ))
            .cast_signed();
            if ret == 0 {
                outcome[0] = true;
            }
            let ret = low32(bpf_set_dentry_xattr(
                dentry,
                b"security.selinux\0".as_ptr(),
                value_ptr,
                0,
            ))
            .cast_signed();
            if ret != 0 {
                outcome[2] = true;
            }
        } else {
            let ret = low32(bpf_remove_dentry_xattr(
                dentry,
                b"security.bpf.bar\0".as_ptr(),
            ))
            .cast_signed();
            if ret == 0 {
                outcome[1] = true;
            }
            let ret = low32(bpf_remove_dentry_xattr(
                dentry,
                b"security.selinux\0".as_ptr(),
            ))
            .cast_signed();
            if ret != 0 {
                outcome[3] = true;
            }
        }
        outcome
    }

    #[inline(never)]
    fn test_inode_getxattr(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_LSM, BPF_LSM_MAC>,
        pid_tgid: u64,
        bss: &mut Bss,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let dentry: *const u8 =
            ptr::with_exposed_provenance(offset(load64(context, 0)));
        let name: *const u8 =
            ptr::with_exposed_provenance(offset(load64(context, 8)));
        let pid = low32(pid_tgid >> 32);
        if pid != bss.monitored_pid {
            return 0;
        }
        if !name_match_foo(name, &mut bss.name_buf) {
            return 0;
        }
        let [set, remove, set_fail, remove_fail] = set_remove(dentry, bss);
        bss.set_security_bpf_bar_success |= set;
        bss.remove_security_bpf_bar_success |= remove;
        bss.set_security_selinux_fail |= set_fail;
        bss.remove_security_selinux_fail |= remove_fail;
        0
    }

    #[inline(never)]
    fn test_inode_setxattr(
        context: &BpfRawTracepointArgs<7, BPF_PROG_TYPE_LSM, BPF_LSM_MAC>,
        pid_tgid: u64,
        bss: &mut Bss,
        locked: &mut [bool; 4],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let dentry: *const u8 =
            ptr::with_exposed_provenance(offset(load64(context, 8)));
        let name: *const u8 =
            ptr::with_exposed_provenance(offset(load64(context, 16)));
        let pid = low32(pid_tgid >> 32);
        if pid != bss.monitored_pid {
            return 0;
        }
        if !name_match_foo(name, &mut bss.name_buf) {
            return 0;
        }
        let outcome = set_remove(dentry, bss);
        let mut i = 0;
        while i < 4 {
            locked[i] |= outcome[i];
            i += 1;
        }
        0
    }

    holds!(test_inode_getxattr, test_inode_setxattr => [LinuxSafe, XDP]);
};

/// `progs/test_fsverity.c:11` to `:48`, `test_file_open`: an
/// `lsm.s/file_open` program that returns 0 for a pid apart from the global
/// `monitored_pid`, takes a dynptr over the 36-byte global `digest`
/// (`SIZEOF_STRUCT_FSVERITY_DIGEST` 4 plus `SHA256_DIGEST_SIZE` 32), returns
/// 0 past a negative `bpf_get_fsverity_digest`, sets `got_fsverity`, compares
/// the 36 bytes with `expected_digest` one by one and sets
/// `digest_matches`; its context holds the file of `file_open(struct file
/// *file)` and the return slot. `prog_tests/fs_kfuncs.c` states
/// `ASSERT_OK_PTR(skel,
/// "test_fsverity__open_and_load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn test_file_open(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_LSM, BPF_LSM_MAC>,
        pid_tgid: u64,
        monitored_pid: &u32,
        expected_digest: &[u8; 36],
        digest: &mut [u8; 36],
        got_fsverity: &mut u32,
        digest_matches: &mut u32,
    ) -> u64 {
        let f: *const u8 = ptr::with_exposed_provenance(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        let mut digest_ptr = MaybeUninit::<[u64; 2]>::uninit();
        let digest_ptr = digest_ptr.as_mut_ptr().cast::<u8>();
        let pid = low32(pid_tgid >> 32);
        if pid != *monitored_pid {
            return 0;
        }
        bpf_dynptr_from_mem(digest.as_mut_ptr(), 36, 0, digest_ptr);
        let ret = low32(bpf_get_fsverity_digest(f, digest_ptr)).cast_signed();
        if ret < 0 {
            return 0;
        }
        *got_fsverity = 1;
        let mut i: i32 = 0;
        while i < 36 {
            let at = offset(u64::from(i.cast_unsigned()));
            if digest[at] != expected_digest[at] {
                return 0;
            }
            i += 1;
        }
        *digest_matches = 1;
        0
    }

    holds!(test_file_open => [LinuxSafe, XDP]);
};

/// `progs/test_sig_in_xattr.c:146` to `:220`, `test_file_open`: an
/// `lsm.s/file_open` program that returns 0 for a pid apart from the global
/// `monitored_pid`, reads the fsverity measurement into a dynptr over `digest +
/// 8` (`MAGIC_SIZE` 8, the 44-byte global `digest` less 8), returns 0 past a
/// negative answer, takes dynptrs over the 44 bytes of `digest` and the
/// 1024-byte global `sig` (`MAX_SIG_SIZE`), reads `"user.sig"` of the file
/// into the second, returns `-EPERM` (-1) past a negative answer, looks up
/// the user key of `user_keyring_serial` (`-ENOENT` -2 at null), checks
/// the PKCS#7 signature, puts the key and returns the answer through
/// `set_if_not_errno_or_zero(ret, -EFAULT)`; its context holds the file of
/// `file_open(struct file *file)` and the return slot.
/// `prog_tests/verify_pkcs7_sig.c` states `ASSERT_OK(ret,
/// "test_sig_in_xattr__load")`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn test_file_open(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_LSM, BPF_LSM_MAC>,
        pid_tgid: u64,
        monitored_pid: &u32,
        digest: &mut [u8; 44],
        sig: &mut [u8; 1024],
        user_keyring_serial: &i32,
    ) -> u64 {
        let f: *const u8 = ptr::with_exposed_provenance(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        let mut digest_ptr = MaybeUninit::<[u64; 2]>::uninit();
        let mut sig_ptr = MaybeUninit::<[u64; 2]>::uninit();
        let digest_ptr = digest_ptr.as_mut_ptr().cast::<u8>();
        let sig_ptr = sig_ptr.as_mut_ptr().cast::<u8>();
        let pid = low32(pid_tgid >> 32);
        if pid != *monitored_pid {
            return 0;
        }
        bpf_dynptr_from_mem(
            digest.as_mut_ptr().wrapping_add(8),
            44 - 8,
            0,
            digest_ptr,
        );
        let ret = low32(bpf_get_fsverity_digest(f, digest_ptr)).cast_signed();
        if ret < 0 {
            return 0;
        }
        bpf_dynptr_from_mem(digest.as_mut_ptr(), 44, 0, digest_ptr);
        bpf_dynptr_from_mem(sig.as_mut_ptr(), 1024, 0, sig_ptr);
        let ret = low32(bpf_get_file_xattr(f, b"user.sig\0".as_ptr(), sig_ptr))
            .cast_signed();
        if ret < 0 {
            return bounded((-1_i64).cast_unsigned(), -4095, 0);
        }
        let trusted_keyring = bpf_lookup_user_key(
            i64::from(*user_keyring_serial).cast_unsigned(),
            0,
        );
        if trusted_keyring.is_null() {
            return bounded((-2_i64).cast_unsigned(), -4095, 0);
        }
        let ret = low32(bpf_verify_pkcs7_signature(
            digest_ptr,
            sig_ptr,
            trusted_keyring,
        ))
        .cast_signed();
        bpf_key_put(trusted_keyring);
        let ret = set_if_not_errno_or_zero(ret);
        bounded(i64::from(ret).cast_unsigned(), -4095, 0)
    }

    holds!(test_file_open => [LinuxSafe, XDP]);
};

/// `progs/test_lookup_key.c:13` to `:46`, `bpf`: an `lsm.s/bpf` program that
/// returns 0 for a pid apart from the global `monitored_pid`, looks up the
/// user key of `key_serial` with `flags` where `key_serial` stands nonzero
/// and the system key of `key_id` otherwise, returns `-ENOENT` (-2) at null
/// and puts the key; its context holds the 4 arguments of the `bpf` hook
/// and the return slot. `prog_tests/lookup_key.c` states `ASSERT_OK(ret,
/// "test_lookup_key__load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn bpf(
        _ctx: &BpfRawTracepointArgs<5, BPF_PROG_TYPE_LSM, BPF_LSM_MAC>,
        pid_tgid: u64,
        monitored_pid: &u32,
        key_serial: &i32,
        key_id: &u32,
        flags: &u64,
    ) -> u64 {
        let pid = low32(pid_tgid >> 32);
        if pid != *monitored_pid {
            return 0;
        }
        let bkey = if *key_serial != 0 {
            bpf_lookup_user_key(i64::from(*key_serial).cast_unsigned(), *flags)
        } else {
            bpf_lookup_system_key(u64::from(*key_id))
        };
        if bkey.is_null() {
            return bounded((-2_i64).cast_unsigned(), -4095, 0);
        }
        bpf_key_put(bkey);
        0
    }

    holds!(bpf => [LinuxSafe, XDP]);
};

/// `progs/test_verify_pkcs7_sig.c:236` to `:312`, `bpf`: an `lsm.s/bpf`
/// program that returns 0 for a pid apart from the global `monitored_pid`,
/// looks up `data_input` (array, one `struct data` of `MAX_DATA_SIZE` 1048576
/// data bytes, `data_len` at 1048576, `MAX_SIG_SIZE` 1024 signature bytes at
/// 1048580 and `sig_len` at 1049604) at 0, returning 0 at null, reads
/// `attr->value` (8 bytes at 16 of `union bpf_attr`) through
/// `bpf_probe_read_kernel`, copies the whole value from that user address,
/// returns `-EINVAL` (-22) for a `data_len` past 1048576 or a `sig_len` past
/// 1024, takes dynptrs over the data and the signature of those lengths,
/// looks up the user key of `user_keyring_serial` where it stands nonzero and
/// the system key of `system_keyring_id` otherwise (`-ENOENT` -2 at null),
/// checks the signature and puts the key; every exit past the probe
/// returns its answer through `set_if_not_errno_or_zero(ret, -EFAULT)`. Its
/// context holds the 4 arguments of the `bpf` hook (`union bpf_attr *attr`
/// at 8) and the return slot. `prog_tests/verify_pkcs7_sig.c` states
/// `ASSERT_OK(ret, "test_verify_pkcs7_sig__load")`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn bpf(
        context: &BpfRawTracepointArgs<5, BPF_PROG_TYPE_LSM, BPF_LSM_MAC>,
        pid_tgid: u64,
        monitored_pid: &u32,
        user_keyring_serial: &i32,
        system_keyring_id: &u64,
        data_val: Option<&mut [u8; 1049608]>,
    ) -> u64 {
        let attr: *const u8 = ptr::with_exposed_provenance(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            8,
        )));
        let mut data_ptr = MaybeUninit::<[u64; 2]>::uninit();
        let mut sig_ptr = MaybeUninit::<[u64; 2]>::uninit();
        let data_ptr = data_ptr.as_mut_ptr().cast::<u8>();
        let sig_ptr = sig_ptr.as_mut_ptr().cast::<u8>();
        let pid = low32(pid_tgid >> 32);
        if pid != *monitored_pid {
            return 0;
        }
        let Some(data_val) = data_val else {
            return 0;
        };
        let mut value: u64 = 0;
        let mut ret = low32(
            bpf_probe_read_kernel(
                (&raw mut value).cast(),
                8,
                attr.wrapping_add(16),
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        'out: {
            if ret != 0 {
                break 'out;
            }
            ret = low32(
                bpf_copy_from_user(
                    data_val.as_mut_ptr(),
                    1049608,
                    ptr::with_exposed_provenance(offset(value)),
                )
                .cast_signed()
                .cast_unsigned(),
            )
            .cast_signed();
            if ret != 0 {
                break 'out;
            }
            let data = data_val.as_mut_ptr();
            let data_len = load32(data, 1048576);
            if data_len > 1048576 {
                return bounded((-22_i64).cast_unsigned(), -4095, 0);
            }
            bpf_dynptr_from_mem(data, data_len, 0, data_ptr);
            let sig_len = load32(data, 1049604);
            if sig_len > 1024 {
                return bounded((-22_i64).cast_unsigned(), -4095, 0);
            }
            bpf_dynptr_from_mem(
                data.wrapping_add(1048580),
                sig_len,
                0,
                sig_ptr,
            );
            let trusted_keyring = if *user_keyring_serial != 0 {
                bpf_lookup_user_key(
                    i64::from(*user_keyring_serial).cast_unsigned(),
                    0,
                )
            } else {
                bpf_lookup_system_key(*system_keyring_id)
            };
            if trusted_keyring.is_null() {
                return bounded((-2_i64).cast_unsigned(), -4095, 0);
            }
            ret = low32(bpf_verify_pkcs7_signature(
                data_ptr,
                sig_ptr,
                trusted_keyring,
            ))
            .cast_signed();
            bpf_key_put(trusted_keyring);
        }
        let ret = set_if_not_errno_or_zero(ret);
        bounded(i64::from(ret).cast_unsigned(), -4095, 0)
    }

    holds!(bpf => [LinuxSafe, XDP]);
};

/// `progs/test_task_under_cgroup.c:10` to `:75`: `tp_btf_run`
/// (`tp_btf/task_newtask`), which returns 0 for a current pid apart from the
/// `const volatile` `local_pid`, acquires the new task, goes to the exit
/// where its `tgid` equals `local_pid`, takes the cgroup of the `const
/// volatile` `cgid` and stores the `tgid` into `remote_pid` where
/// `bpf_task_under_cgroup` answers nonzero, releasing the cgroup and the
/// task; and `lsm_run` (`lsm.s/bpf`), which returns 0 for a current task
/// whose `pid` stands apart from `local_pid` or a `cmd` apart from
/// `BPF_LINK_CREATE` (28), takes the root cgroup of id 1 and returns -1
/// where the current task runs outside it. `tp_btf_run` takes the 2 arguments
/// of the tracepoint (`struct task_struct *task`, `u64 clone_flags`) as its
/// context and `lsm_run` the 4 arguments of the `bpf` hook (`int cmd` at 0)
/// and the return slot. `prog_tests/task_under_cgroup.c`
/// states `ASSERT_OK(ret, "test_task_under_cgroup__load")`: the kernel loads
/// both programs.
const _: () = {
    #[inline(never)]
    fn tp_btf_run(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        pid_tgid: u64,
        local_pid: &i32,
        cgid: &u64,
        remote_pid: &mut i32,
    ) -> u64 {
        // SAFETY: the 8 bytes at 0 of the context hold the trusted task the
        // tracepoint passes.
        let task: &TaskStruct = unsafe {
            &*ptr::with_exposed_provenance::<TaskStruct>(offset(load64(
                ptr::from_ref(context).cast::<u8>(),
                0,
            )))
        };
        let mut cgrp: *mut u8 = ptr::null_mut();
        if i64::from(*local_pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        let acquired = bpf_task_acquire(task);
        if acquired.is_null() {
            return 0;
        }
        // SAFETY: `acquired` names the task `bpf_task_acquire` answers, past
        // its null check, a trusted task the program holds a reference to.
        let tgid = unsafe { (*acquired).tgid };
        'out: {
            if *local_pid == tgid {
                break 'out;
            }
            cgrp = bpf_cgroup_from_id(*cgid);
            if cgrp.is_null() {
                break 'out;
            }
            // SAFETY: as above.
            if bpf_task_under_cgroup(unsafe { &*acquired }, cgrp).cast_signed()
                != 0
            {
                *remote_pid = tgid;
            }
        }
        if !cgrp.is_null() {
            bpf_cgroup_release(cgrp);
        }
        bpf_task_release(acquired);
        0
    }

    #[inline(never)]
    fn lsm_run(
        context: &BpfRawTracepointArgs<5, BPF_PROG_TYPE_LSM, BPF_LSM_MAC>,
        local_pid: &i32,
    ) -> u64 {
        let cmd =
            low32(load32(ptr::from_ref(context).cast::<u8>(), 0)).cast_signed();
        let mut ret: i32 = 0;
        let task = bpf_get_current_task_btf();
        if *local_pid != task.pid {
            return 0;
        }
        if cmd != 28 {
            return 0;
        }
        let cgrp = bpf_cgroup_from_id(1);
        if !cgrp.is_null() {
            if bpf_task_under_cgroup(task, cgrp).cast_signed() == 0 {
                ret = -1;
            }
            bpf_cgroup_release(cgrp);
        }
        bounded(i64::from(ret).cast_unsigned(), -4095, 0)
    }

    holds!(tp_btf_run, lsm_run => [LinuxSafe, XDP]);
};

/// `progs/test_cgroup1_hierarchy.c:9` to `:146`: `lsm_run` (`lsm/bpf`) and
/// `lsm_s_run` (`lsm.s/bpf`), whose `bpf_link_create_verify(cmd)` returns 0
/// for a `cmd` apart from `BPF_LINK_CREATE` (28) and for a current task whose
/// `pid` stands apart from the global `target_pid`, takes the cgroup1 of the
/// hierarchy `target_hid` (0 at null), sets -1 where its `kn->id` equals
/// `target_ancestor_cgid`, takes its ancestor of `target_ancestor_level` and
/// sets -1 where that `kn->id` equals it, releasing both; and `fentry_run`
/// (`fentry`, its target set by the loader), which returns 0. `lsm_run` and
/// `lsm_s_run` take the 4 arguments of the `bpf` hook (`int cmd` at 0) and
/// the return slot as their context. `prog_tests/cgroup1_hierarchy.c` states
/// `ASSERT_OK(err, "load")` on `test_cgroup1_hierarchy__load`: the kernel loads
/// the three programs.
const _: () = {
    #[inline(always)]
    fn bpf_link_create_verify(
        cmd: i32,
        target_pid: &i32,
        target_hid: &i32,
        target_ancestor_level: &u32,
        target_ancestor_cgid: &u64,
    ) -> i32 {
        let mut ret = 0;
        if cmd != 28 {
            return 0;
        }
        let task = bpf_get_current_task_btf();
        if task.pid != *target_pid {
            return 0;
        }
        let cgrp =
            bpf_task_get_cgroup1(task, i64::from(*target_hid).cast_unsigned());
        if cgrp.is_null() {
            return 0;
        }
        if cgroup_kn_id(cgrp) == *target_ancestor_cgid {
            ret = -1;
        }
        let ancestor = bpf_cgroup_ancestor(
            cgrp,
            i64::from(target_ancestor_level.cast_signed()).cast_unsigned(),
        );
        if !ancestor.is_null() {
            if cgroup_kn_id(ancestor) == *target_ancestor_cgid {
                ret = -1;
            }
            bpf_cgroup_release(ancestor);
        }
        bpf_cgroup_release(cgrp);
        ret
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro lsm($($name:ident,)+) {
        $(
            #[inline(never)]
            fn $name(
                context: &BpfRawTracepointArgs<
                    5,
                    BPF_PROG_TYPE_LSM,
                    BPF_LSM_MAC,
                >,
                target_pid: &i32,
                target_hid: &i32,
                target_ancestor_level: &u32,
                target_ancestor_cgid: &u64,
            ) -> u64 {
                let cmd = low32(load32(
                    ptr::from_ref(context).cast::<u8>(),
                    0,
                ))
                .cast_signed();
                let ret = bpf_link_create_verify(
                    cmd,
                    target_pid,
                    target_hid,
                    target_ancestor_level,
                    target_ancestor_cgid,
                );
                bounded(i64::from(ret).cast_unsigned(), -4095, 0)
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    lsm!(lsm_run, lsm_s_run,);

    #[inline(never)]
    fn fentry_run(_ctx: *const u8) -> u64 {
        0
    }

    holds!(fentry_run => [LinuxSafe, XDP]);
};

/// `progs/cgroup_hierarchical_stats.c:13` to `:156`: `counter`
/// (`tp_btf/cgroup_attach_task`), which looks up `percpu_attach_counters`
/// (`BPF_MAP_TYPE_PERCPU_HASH`, a 16-byte `prev` and `state`) at the id
/// `dst_cgrp->kn->id`, adds 1 to `state` (8) or inserts `{ .state = 1 }` with
/// `BPF_NOEXIST` (1), returning 0 where the insert answers nonzero, and marks
/// `&dst_cgrp->self` through `css_rstat_updated` on the current CPU; `flusher`
/// (`fentry/bpf_rstat_flush`), which takes the id of `cgrp` and of `parent`
/// (0 for null), adds the change of the per-CPU counter of `cpu` since
/// `prev` to `delta`, looks up `attach_counters` (`BPF_MAP_TYPE_HASH`, a
/// 16-byte `pending` and `state`), inserting `{ .state = delta }` at null and
/// going to the parent, otherwise adding and zeroing `pending` and adding
/// `delta` to `state`, and adds `delta` to `pending` of the parent or inserts
/// it there; and `dumper` (`iter.s/cgroup`), which returns 1 for the closing
/// null cgroup, flushes `&cgrp->self` and prints the id and the counter through
/// `BPF_SEQ_PRINTF` into `meta->seq` (0).
/// `prog_tests/cgroup_hierarchical_stats.c` states `ASSERT_OK_PTR(*skel,
/// "cgroup_hierarchical_stats__open_and_load")`: the kernel loads the three
/// programs.
const _: () = {
    static PERCPU_ATTACH_COUNTERS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_HASH, 8, 16, 1024, 0);
    static ATTACH_COUNTERS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 8, 16, 1024, 0);

    #[inline(always)]
    fn create_percpu_attach_counter(
        map: *const BpfMap,
        cg_id: u64,
        state: u64,
    ) -> i64 {
        let pcpu_init: [u64; 2] = [0, state];
        bpf_map_update_elem(
            map,
            (&raw const cg_id).cast(),
            pcpu_init.as_ptr().cast(),
            1,
        )
        .cast_signed()
    }

    #[inline(always)]
    fn create_attach_counter(
        map: *const BpfMap,
        cg_id: u64,
        state: u64,
        pending: u64,
    ) -> i64 {
        let init: [u64; 2] = [pending, state];
        bpf_map_update_elem(
            map,
            (&raw const cg_id).cast(),
            init.as_ptr().cast(),
            1,
        )
        .cast_signed()
    }

    #[inline(never)]
    fn counter(
        dst_cgrp: *mut u8,
        _path: *const u8,
        _task: &TaskStruct,
        _threadgroup: bool,
    ) -> u64 {
        let percpu_attach_counters = &raw const PERCPU_ATTACH_COUNTERS;
        let cg_id = cgroup_kn_id(dst_cgrp);
        let pcpu_counter = bpf_map_lookup_elem(
            percpu_attach_counters,
            (&raw const cg_id).cast(),
        );
        if !pcpu_counter.is_null() {
            store64(pcpu_counter, 8, load64(pcpu_counter, 8).wrapping_add(1));
        } else if create_percpu_attach_counter(percpu_attach_counters, cg_id, 1)
            != 0
        {
            return 0;
        }
        css_rstat_updated(
            dst_cgrp,
            i64::from(low32(bpf_get_smp_processor_id()).cast_signed())
                .cast_unsigned(),
        );
        0
    }

    #[inline(never)]
    fn flusher(cgrp: *mut u8, parent: *mut u8, cpu: i32) -> u64 {
        let percpu_attach_counters = &raw const PERCPU_ATTACH_COUNTERS;
        let attach_counters = &raw const ATTACH_COUNTERS;
        let cg_id = cgroup_kn_id(cgrp);
        let parent_cg_id = if parent.is_null() {
            0
        } else {
            cgroup_kn_id(parent)
        };
        let mut delta: u64 = 0;
        let pcpu_counter = bpf_map_lookup_percpu_elem(
            percpu_attach_counters,
            (&raw const cg_id).cast(),
            u64::from(cpu.cast_unsigned()),
        );
        if !pcpu_counter.is_null() {
            let state = load64(pcpu_counter, 8);
            delta =
                delta.wrapping_add(state.wrapping_sub(load64(pcpu_counter, 0)));
            store64(pcpu_counter, 0, state);
        }
        'update_parent: {
            let total_counter =
                bpf_map_lookup_elem(attach_counters, (&raw const cg_id).cast());
            if total_counter.is_null() {
                if create_attach_counter(attach_counters, cg_id, delta, 0) != 0
                {
                    return 0;
                }
                break 'update_parent;
            }
            if load64(total_counter, 0) != 0 {
                delta = delta.wrapping_add(load64(total_counter, 0));
                store64(total_counter, 0, 0);
            }
            store64(
                total_counter,
                8,
                load64(total_counter, 8).wrapping_add(delta),
            );
        }
        if delta == 0 || parent_cg_id == 0 {
            return 0;
        }
        let parent_counter = bpf_map_lookup_elem(
            attach_counters,
            (&raw const parent_cg_id).cast(),
        );
        if parent_counter.is_null() {
            create_attach_counter(attach_counters, parent_cg_id, 0, delta);
        } else {
            store64(
                parent_counter,
                0,
                load64(parent_counter, 0).wrapping_add(delta),
            );
        }
        0
    }

    #[inline(never)]
    fn dumper(meta: *const u8, cgrp: *mut u8) -> u64 {
        let attach_counters = &raw const ATTACH_COUNTERS;
        let seq: *const u8 =
            ptr::with_exposed_provenance(offset(load64(meta, 0)));
        let cg_id = if cgrp.is_null() {
            0
        } else {
            cgroup_kn_id(cgrp)
        };
        if cg_id == 0 {
            return 1;
        }
        css_rstat_flush(cgrp);
        let total_counter =
            bpf_map_lookup_elem(attach_counters, (&raw const cg_id).cast());
        if total_counter.is_null() {
            let fmt = *b"cg_id: %llu, attach_counter: 0\n\0";
            let param = [cg_id];
            bpf_seq_printf(seq, fmt.as_ptr(), 32, param.as_ptr().cast(), 8);
        } else {
            let fmt = *b"cg_id: %llu, attach_counter: %llu\n\0";
            let param = [cg_id, load64(total_counter, 8)];
            bpf_seq_printf(seq, fmt.as_ptr(), 35, param.as_ptr().cast(), 16);
        }
        0
    }

    holds!(counter, flusher, dumper => [LinuxSafe, XDP]);
};

/// `progs/type_cast.c:9` to `:77`, with the verdicts `prog_tests/type_cast.c`
/// states: `md_xdp` (`?xdp`), which casts the context to `struct xdp_buff`
/// through `bpf_cast_to_kern_ctx` and stores `kctx->rxq->dev->ifindex`
/// (`rxq` 32, `dev` 0, `ifindex` 224), `dev->nd_net.net->ns.inum` (`nd_net`
/// 264, `ns.inum` 280) and the 16 bytes of `dev->name` (288) into globals
/// beside the context field `ingress_ifindex`, returning `XDP_PASS` (2);
/// `md_skb` (`?tc`), which casts the context to `struct sk_buff`, stores its
/// `len` (112), casts `kskb->head + kskb->end` (200, 192) to `struct
/// skb_shared_info` and `kskb` again to `struct sk_buff` through
/// `bpf_core_cast` (`bpf_rdonly_cast`) and stores `meta_len` (1),
/// `frag_list->len` (8) and the `len` of the second cast; `untrusted_ptr`
/// (`?tp_btf/sys_enter`), which hands the current task, cast through
/// `bpf_core_cast`, to `bpf_task_storage_get`, a helper that takes trusted
/// tasks alone; and `kctx_u64` (`?tracepoint/syscalls/sys_enter_nanosleep`),
/// which casts the context to `u64` (`kfunc bpf_rdonly_cast type ID argument
/// must be of a struct or void`). `ASSERT_OK(err, "skel_load")` with each of
/// the first two autoloaded and `ASSERT_ERR(err, "skel_load")` with each of
/// `negative_tests[]`: the kernel loads the first two and ends the other two,
/// which read as [`ended`] at the call. Each loads through the probe loads
/// of the untrusted pointers the casts answer.
const _: () = {
    #[repr(C)]
    struct Bss {
        ifindex: i32,
        ingress_ifindex: i32,
        name: [u8; 16],
        inum: u32,
        meta_len: u32,
        frag0_len: u32,
        kskb_len: u32,
        kskb2_len: u32,
    }

    #[inline(never)]
    fn md_xdp(
        ctx: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        ingress_ifindex: u32,
        bss: &mut Bss,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let kctx = bpf_cast_to_kern_ctx(ctx);
        let rxq: *const u8 =
            ptr::with_exposed_provenance(offset(probe64(kctx, 32)));
        let dev: *const u8 =
            ptr::with_exposed_provenance(offset(probe64(rxq, 0)));
        bss.ifindex = low32(probe32(dev, 224)).cast_signed();
        let net: *const u8 =
            ptr::with_exposed_provenance(offset(probe64(dev, 264)));
        bss.inum = low32(probe32(net, 280));
        let mut i = 0;
        while i < 16 {
            bss.name[i] = low8(probe8(dev, 288 + i.cast_signed()));
            i += 1;
        }
        bss.ingress_ifindex = ingress_ifindex.cast_signed();
        2
    }

    #[inline(never)]
    fn md_skb(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        skb_shared_info_id: u32,
        sk_buff_id: u32,
        bss: &mut Bss,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let kskb = bpf_cast_to_kern_ctx(skb);
        bss.kskb_len = low32(probe32(kskb, 112));
        let head = probe64(kskb, 200);
        let end = probe32(kskb, 192);
        let shared_info = bpf_rdonly_cast(
            ptr::with_exposed_provenance(offset(head.wrapping_add(end))),
            u64::from(skb_shared_info_id),
        );
        bss.meta_len = low32(probe8(shared_info, 1));
        let frag_list: *const u8 =
            ptr::with_exposed_provenance(offset(probe64(shared_info, 8)));
        bss.frag0_len = low32(probe32(frag_list, 112));
        let kskb2 = bpf_rdonly_cast(kskb, u64::from(sk_buff_id));
        bss.kskb2_len = low32(probe32(kskb2, 112));
        0
    }

    #[inline(never)]
    fn untrusted_ptr(_regs: *const u8, _id: i64, task_struct_id: u32) -> u64 {
        let task = bpf_get_current_task_btf();
        let _task_dup = bpf_rdonly_cast(
            ptr::from_ref(task).cast(),
            u64::from(task_struct_id),
        );
        ended();
        0
    }

    #[inline(never)]
    fn kctx_u64(_ctx: *const u8) -> u64 {
        ended();
        0
    }

    holds!(md_xdp, md_skb => [LinuxSafe, XDP]);
    breaks!(untrusted_ptr, kctx_u64 => [LinuxSafe, XDP]);
};

/// `progs/jit_probe_mem.c:7` to `:57`, `test_jit_probe_mem`: a `tc` program
/// that acquires a `struct prog_test_ref_kfunc` (returning 1 at null),
/// exchanges it into the global kptr `v`, releases an answer it gets back,
/// loads `v` directly, an untrusted pointer, and past its null check adds
/// the probe loads `*(u32 *)(r9 + 0)`, `*(u32 *)(r9 + 4)` and, with `r9 +=
/// 8`, `*(u32 *)(r9 - 8)` into `total_sum`, returning 0.
/// `prog_tests/jit_probe_mem.c` states `ASSERT_OK_PTR(skel,
/// "jit_probe_mem__open_and_load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn test_jit_probe_mem(
        _ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: &mut [u8; 8],
        total_sum: &mut i64,
    ) -> u64 {
        let mut zero: u64 = 0;
        let p = bpf_kfunc_call_test_acquire(&raw mut zero);
        if p.is_null() {
            return 1;
        }
        let p = bpf_kptr_xchg(v.as_mut_ptr(), p);
        if !p.is_null() {
            bpf_kfunc_call_test_release(p);
            return 1;
        }
        let p = load_kptr(v.as_ptr(), 0);
        if p.is_null() {
            return 1;
        }
        let r9 = p.cast_const();
        let mut sum: u64 = 0;
        let r8 = probe32(r9, 0);
        sum = sum.wrapping_add(r8);
        let r8 = probe32(r9, 4);
        sum = sum.wrapping_add(r8);
        let r9 = r9.wrapping_add(8);
        let r9 = probe32(r9, -8);
        sum = sum.wrapping_add(r9);
        *total_sum = sum.cast_signed();
        0
    }

    holds!(test_jit_probe_mem => [LinuxSafe, XDP]);
};

/// `progs/test_ptr_untrusted.c:6` to `:29`: `lsm_run` (`lsm.s/bpf`), which
/// copies 127 bytes of the user string `attr->raw_tracepoint.name` (8 bytes
/// at 0 of `union bpf_attr`, a probe load) into the 128-byte global
/// `tp_name` where `cmd` stands `BPF_RAW_TRACEPOINT_OPEN` (17), and
/// `raw_tp_run` (`raw_tracepoint`); both return 0.
/// `prog_tests/ptr_untrusted.c` states `ASSERT_OK_PTR(skel, "skel_open")` on
/// `test_ptr_untrusted__open_and_load()`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn lsm_run(
        cmd: i32,
        attr: *const u8,
        _size: u32,
        _kernel: bool,
        tp_name: &mut [u8; 128],
    ) -> u64 {
        if cmd == 17 {
            bpf_copy_from_user(
                tp_name.as_mut_ptr(),
                u64::from(128_u32 - 1),
                ptr::with_exposed_provenance(offset(probe64(attr, 0))),
            );
        }
        0
    }

    #[inline(never)]
    fn raw_tp_run(_ctx: *const u8) -> u64 {
        0
    }

    holds!(lsm_run, raw_tp_run => [LinuxSafe, XDP]);
};
