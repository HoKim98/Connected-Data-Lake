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
//! `__failure_unpriv` breaks, the second loader ending the call.

use core::{mem::MaybeUninit, ptr};

use super::*;

/// `task_kfunc_load_test` of `progs/verifier_kfunc_prog_types.c`: the task
/// of the pid of the current task, a second reference to it past its null
/// check, and both released.
#[inline(always)]
fn task_kfunc_load_test() {
    let current = bpf_get_current_task_btf();
    let ref_1 = bpf_task_from_pid(current.pid);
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
/// `bpf_get_kmem_cache` and `rdonly_untrusted_mem access`: the loader
/// holding `CAP_BPF` alone ends each call.
const _: () = {
    #[inline(never)]
    fn rdonly_cast_noperfmon() -> u64 {
        ended()
    }

    #[inline(never)]
    fn probe_read_kernel_dynptr_noperfmon(dynptr_buf: &mut [u8; 8]) -> u64 {
        let mut dptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_mem(
            dynptr_buf.as_mut_ptr(),
            8,
            0,
            dptr.as_mut_ptr().cast(),
        );
        ended();
        0
    }

    #[inline(never)]
    fn stream_vprintk_noperfmon(kaddr: &u64) -> u64 {
        let _kaddr = *kaddr;
        ended();
        0
    }

    #[inline(never)]
    fn get_kmem_cache_noperfmon(kaddr: &u64) -> u64 {
        let _kaddr = *kaddr;
        ended()
    }

    #[inline(never)]
    fn subprog_untrusted_read(_p: *const u8) -> i32 {
        ended();
        0
    }

    #[inline(never)]
    fn arg_untrusted_read_noperfmon() -> u64 {
        i64::from(subprog_untrusted_read(ptr::null())).cast_unsigned()
    }

    breaks!(
        rdonly_cast_noperfmon,
        probe_read_kernel_dynptr_noperfmon,
        stream_vprintk_noperfmon,
        get_kmem_cache_noperfmon,
        arg_untrusted_read_noperfmon,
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
        i64::from(bpf_kfunc_implicit_arg(5)).cast_unsigned()
    }

    #[inline(never)]
    fn test_kfunc_implicit_arg_impl_illegal() -> u64 {
        ended()
    }

    #[inline(never)]
    fn test_kfunc_implicit_arg_legacy() -> u64 {
        i64::from(bpf_kfunc_implicit_arg_legacy(3, 4)).cast_unsigned()
    }

    #[inline(never)]
    fn test_kfunc_implicit_arg_legacy_impl() -> u64 {
        i64::from(bpf_kfunc_implicit_arg_legacy_impl(5, 6, ptr::null_mut()))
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
fn cgrps_kfunc_map_value_lookup(map: *const u8, self_id: *const u8) -> *mut u8 {
    let mut id: i32 = 0;
    let status = bpf_probe_read_kernel((&raw mut id).cast(), 4, self_id);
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
    map: *const u8,
    cgrp: *mut u8,
    self_id: *const u8,
) -> i64 {
    let mut id: i32 = 0;
    let mut status = bpf_probe_read_kernel((&raw mut id).cast(), 4, self_id);
    if status != 0 {
        return status;
    }
    let local = [0_u8; 8];
    status =
        bpf_map_update_elem(map, (&raw const id).cast(), local.as_ptr(), 1);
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
    map: *const u8,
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
/// programs.
const _: () = {
    #[inline(never)]
    fn cgrp_kfunc_acquire_untrusted(
        map: *const u8,
        cgrp: *mut u8,
        self_id: *const u8,
    ) -> u64 {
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
    fn cgrp_kfunc_acquire_no_null_check(cgrp: *mut u8) -> u64 {
        let acquired = bpf_cgroup_acquire(cgrp);
        bpf_cgroup_release(acquired);
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_acquire_fp(path: *const u8) -> u64 {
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
    fn cgrp_kfunc_acquire_trusted_walked(_cgrp: *mut u8) -> u64 {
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
    fn cgrp_kfunc_acquire_unreleased(cgrp: *mut u8) -> u64 {
        let _acquired = bpf_cgroup_acquire(cgrp);
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_xchg_unreleased(
        map: *const u8,
        cgrp: *mut u8,
        self_id: *const u8,
    ) -> u64 {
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
        map: *const u8,
        cgrp: *mut u8,
        self_id: *const u8,
    ) -> u64 {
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
        map: *const u8,
        cgrp: *mut u8,
        self_id: *const u8,
    ) -> u64 {
        let v = insert_lookup_cgrp(map, cgrp, self_id);
        if v.is_null() {
            return 0;
        }
        bpf_cgroup_release(load_kptr(v, 0));
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_release_fp(path: *const u8) -> u64 {
        let _acquired = ptr::from_ref(&path);
        ended();
        0
    }

    #[inline(never)]
    fn cgrp_kfunc_release_null(
        map: *const u8,
        cgrp: *mut u8,
        self_id: *const u8,
    ) -> u64 {
        let mut id: i32 = 0;
        let mut status =
            bpf_probe_read_kernel((&raw mut id).cast(), 4, self_id);
        if status != 0 {
            return 0;
        }
        let local = [0_u8; 8];
        status =
            bpf_map_update_elem(map, (&raw const id).cast(), local.as_ptr(), 1);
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
    fn cgrp_kfunc_release_unacquired(_cgrp: *mut u8) -> u64 {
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
fn tasks_kfunc_map_value_lookup(map: *const u8, p: &TaskStruct) -> *mut u8 {
    let mut pid: i32 = 0;
    let status = bpf_probe_read_kernel(
        (&raw mut pid).cast(),
        4,
        ptr::from_ref(&p.pid).cast(),
    );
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
fn tasks_kfunc_map_insert(map: *const u8, p: &TaskStruct) -> i64 {
    let mut pid: i32 = 0;
    let mut status = bpf_probe_read_kernel(
        (&raw mut pid).cast(),
        4,
        ptr::from_ref(&p.pid).cast(),
    );
    if status != 0 {
        return status;
    }
    let local = [0_u8; 8];
    status =
        bpf_map_update_elem(map, (&raw const pid).cast(), local.as_ptr(), 1);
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
fn insert_lookup_task(map: *const u8, task: &TaskStruct) -> *mut u8 {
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
/// kernel ends the twelve programs.
const _: () = {
    #[inline(never)]
    fn task_kfunc_acquire_untrusted(map: *const u8, task: &TaskStruct) -> u64 {
        let v = insert_lookup_task(map, task);
        if v.is_null() {
            return 0;
        }
        let _task = load_kptr(v, 0);
        ended();
        0
    }

    #[inline(never)]
    fn task_kfunc_acquire_fp(clone_flags: u64) -> u64 {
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
    fn task_kfunc_acquire_unreleased(task: &TaskStruct) -> u64 {
        let _acquired = bpf_task_acquire(task);
        0
    }

    #[inline(never)]
    fn task_kfunc_xchg_unreleased(map: *const u8, task: &TaskStruct) -> u64 {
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
    fn task_kfunc_acquire_release_no_null_check(task: &TaskStruct) -> u64 {
        let acquired = bpf_task_acquire(task);
        bpf_task_release(acquired);
        0
    }

    #[inline(never)]
    fn task_kfunc_release_untrusted(map: *const u8, task: &TaskStruct) -> u64 {
        let v = insert_lookup_task(map, task);
        if v.is_null() {
            return 0;
        }
        bpf_task_release(load_kptr(v, 0).cast());
        0
    }

    #[inline(never)]
    fn task_kfunc_release_fp(clone_flags: u64) -> u64 {
        let _acquired = ptr::from_ref(&clone_flags);
        ended();
        0
    }

    #[inline(never)]
    fn task_kfunc_release_null(map: *const u8, task: &TaskStruct) -> u64 {
        let mut pid: i32 = 0;
        let mut status = bpf_probe_read_kernel(
            (&raw mut pid).cast(),
            4,
            ptr::from_ref(&task.pid).cast(),
        );
        if status != 0 {
            return 0;
        }
        let local = [0_u8; 8];
        status = bpf_map_update_elem(
            map,
            (&raw const pid).cast(),
            local.as_ptr(),
            1,
        );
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
    fn task_kfunc_release_unacquired(_task: &TaskStruct) -> u64 {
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
        let acquired = bpf_task_from_pid(task.pid);
        bpf_task_release(acquired);
        0
    }

    #[inline(never)]
    fn task_kfunc_from_vpid_no_null_check(task: &TaskStruct) -> u64 {
        let acquired = bpf_task_from_vpid(task.pid);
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
        if tasks_kfunc_map_insert(map, task) != 0 {
            return 0;
        }
        let v = tasks_kfunc_map_value_lookup(map, task);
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
    if !bpf_cpumask_empty(cpumask) {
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
fn cpumask_map_insert(map: *const u8, mask: *mut u8) -> i64 {
    let local = [0_u8; 8];
    let key: u32 = 0;
    let status =
        bpf_map_update_elem(map, (&raw const key).cast(), local.as_ptr(), 0);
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
    fn test_insert_remove_no_release(map: *const u8, err: &mut i32) -> u64 {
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
    fn alloc_release(context: *const u8) -> u64 {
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
    fn insert_insert(context: *const u8) -> u64 {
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
    fn lookup_insert(context: *const u8) -> u64 {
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
    fn write_not_allowlisted_field(context: *const u8) -> u64 {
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
    fn set_timeout_after_insert(context: *const u8) -> u64 {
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
    fn set_status_after_insert(context: *const u8) -> u64 {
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
    fn change_timeout_after_alloc(context: *const u8) -> u64 {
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
    fn change_status_after_alloc(context: *const u8) -> u64 {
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
    fn lookup_null_bpf_tuple(context: *const u8) -> u64 {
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
    fn lookup_null_bpf_opts(context: *const u8) -> u64 {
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
    fn xdp_lookup_null_bpf_tuple(context: *const u8) -> u64 {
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
    fn xdp_lookup_null_bpf_opts(context: *const u8) -> u64 {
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
        *read_ret = bpf_sock_read_xattr(
            sock,
            b"user.bpf_test\0".as_ptr(),
            value_ptr.as_mut_ptr().cast(),
        );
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
        test_strcmp_eq(s) bpf_strcmp(s.as_ptr(), b"hello world\0".as_ptr());
        test_strcmp_neq(s) bpf_strcmp(s.as_ptr(), b"hello\0".as_ptr());
        test_strcasecmp_eq1(s) bpf_strcasecmp(s.as_ptr(), b"hello world\0".as_ptr());
        test_strcasecmp_eq2(s) bpf_strcasecmp(s.as_ptr(), b"HELLO WORLD\0".as_ptr());
        test_strcasecmp_eq3(s) bpf_strcasecmp(s.as_ptr(), b"HELLO world\0".as_ptr());
        test_strcasecmp_neq1(s) bpf_strcasecmp(s.as_ptr(), b"hello\0".as_ptr());
        test_strcasecmp_neq2(s) bpf_strcasecmp(s.as_ptr(), b"HELLO\0".as_ptr());
        test_strncasecmp_eq1(s) bpf_strncasecmp(s.as_ptr(), b"hello world\0".as_ptr(), 11);
        test_strncasecmp_eq2(s) bpf_strncasecmp(s.as_ptr(), b"HELLO WORLD\0".as_ptr(), 11);
        test_strncasecmp_eq3(s) bpf_strncasecmp(s.as_ptr(), b"HELLO world\0".as_ptr(), 11);
        test_strncasecmp_eq4(s) bpf_strncasecmp(s.as_ptr(), b"hello\0".as_ptr(), 5);
        test_strncasecmp_eq5(s) bpf_strncasecmp(s.as_ptr(), b"hello world!\0".as_ptr(), 11);
        test_strncasecmp_neq1(s) bpf_strncasecmp(s.as_ptr(), b"hello!\0".as_ptr(), 6);
        test_strncasecmp_neq2(s) bpf_strncasecmp(s.as_ptr(), b"abc\0".as_ptr(), 3);
        test_strchr_found(s) bpf_strchr(s.as_ptr(), b'e');
        test_strchr_null(s) bpf_strchr(s.as_ptr(), b'\0');
        test_strchr_notfound(s) bpf_strchr(s.as_ptr(), b'x');
        test_strchrnul_found(s) bpf_strchrnul(s.as_ptr(), b'e');
        test_strchrnul_notfound(s) bpf_strchrnul(s.as_ptr(), b'x');
        test_strnchr_found(s) bpf_strnchr(s.as_ptr(), 5, b'e');
        test_strnchr_null(s) bpf_strnchr(s.as_ptr(), 12, b'\0');
        test_strnchr_notfound(s) bpf_strnchr(s.as_ptr(), 5, b'w');
        test_strrchr_found(s) bpf_strrchr(s.as_ptr(), i32::from(b'l'));
        test_strrchr_null(s) bpf_strrchr(s.as_ptr(), i32::from(b'\0'));
        test_strrchr_notfound(s) bpf_strrchr(s.as_ptr(), i32::from(b'x'));
        test_strlen(s) bpf_strlen(s.as_ptr());
        test_strnlen(s) bpf_strnlen(s.as_ptr(), 12);
        test_strspn(s) bpf_strspn(s.as_ptr(), b"ehlo\0".as_ptr());
        test_strcspn(s) bpf_strcspn(s.as_ptr(), b"lo\0".as_ptr());
        test_strstr_found(s) bpf_strstr(s.as_ptr(), b"world\0".as_ptr());
        test_strcasestr_found(s) bpf_strcasestr(s.as_ptr(), b"woRLD\0".as_ptr());
        test_strstr_notfound(s) bpf_strstr(s.as_ptr(), b"hi\0".as_ptr());
        test_strcasestr_notfound(s) bpf_strcasestr(s.as_ptr(), b"hi\0".as_ptr());
        test_strstr_empty(s) bpf_strstr(s.as_ptr(), b"\0".as_ptr());
        test_strcasestr_empty(s) bpf_strcasestr(s.as_ptr(), b"\0".as_ptr());
        test_strnstr_found1(_s) bpf_strnstr(b"\0".as_ptr(), b"\0".as_ptr(), 0);
        test_strnstr_found2(s) bpf_strnstr(s.as_ptr(), b"hello\0".as_ptr(), 5);
        test_strnstr_found3(s) bpf_strnstr(s.as_ptr(), b"hello\0".as_ptr(), 6);
        test_strnstr_notfound1(s) bpf_strnstr(s.as_ptr(), b"hi\0".as_ptr(), 10);
        test_strnstr_notfound2(s) bpf_strnstr(s.as_ptr(), b"hello\0".as_ptr(), 4);
        test_strnstr_notfound3(_s) bpf_strnstr(b"\0".as_ptr(), b"a\0".as_ptr(), 0);
        test_strnstr_empty(s) bpf_strnstr(s.as_ptr(), b"\0".as_ptr(), 1);
        test_strncasestr_found1(_s) bpf_strncasestr(b"\0".as_ptr(), b"\0".as_ptr(), 0);
        test_strncasestr_found2(s) bpf_strncasestr(s.as_ptr(), b"heLLO\0".as_ptr(), 5);
        test_strncasestr_found3(s) bpf_strncasestr(s.as_ptr(), b"heLLO\0".as_ptr(), 6);
        test_strncasestr_notfound1(s) bpf_strncasestr(s.as_ptr(), b"hi\0".as_ptr(), 10);
        test_strncasestr_notfound2(s) bpf_strncasestr(s.as_ptr(), b"hello\0".as_ptr(), 4);
        test_strncasestr_notfound3(_s) bpf_strncasestr(b"\0".as_ptr(), b"a\0".as_ptr(), 0);
        test_strncasestr_empty(s) bpf_strncasestr(s.as_ptr(), b"\0".as_ptr(), 1);
    );
};

/// `bpf_stream_printk(stream_id, fmt)` with no argument: the format with its
/// terminating zero handed to `bpf_stream_vprintk` with the empty argument
/// array of the macro.
#[inline(always)]
fn stream_printk(stream_id: i32, fmt: &[u8]) -> i32 {
    let param: [u64; 0] = [];
    bpf_stream_vprintk(stream_id, fmt.as_ptr(), param.as_ptr().cast(), 0)
}

/// `bpf_repeat(n) body`: a `bpf_iter_num` iterator over `0` to `n`, the body
/// run while each step answers non-null, and the iterator destroyed past
/// the loop.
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
    fn stream_deadlock(arrmap: *const u8) -> u64 {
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
        if bpf_res_spin_lock(lock) != 0 {
            return 1;
        }
        if bpf_res_spin_lock(nlock) != 0 {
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
    static ARENA: u8 = 0;
    static mut ARENA_PTR: *const u8 = ptr::null();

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
        _map: *const u8,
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
    fn stream_arena_callback_fault(array: *const u8) -> u64 {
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
        i64::from(bpf_stream_print_stack(2)).cast_unsigned()
    }

    #[inline(never)]
    fn stream_print_stack_invalid_id() -> u64 {
        i64::from(bpf_stream_print_stack(0xbadcafe)).cast_unsigned()
    }

    #[inline(never)]
    fn stream_print_kfuncs_locked(block: &mut [u8; 4]) -> u64 {
        bpf_spin_lock(block.as_mut_ptr());
        let mut ret = stream_printk(
            1,
            b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\0",
        );
        if ret == 0 {
            ret = bpf_stream_print_stack(2);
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
        bpf_iter_num_new(it, 0, 1000 * 1000 * 1000);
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
        if bpf_get_prandom_u32() != 0 {
            bpf_rdonly_cast(ptr::null(), sock_id)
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
    #[inline(never)]
    fn mixed_mem_untrusted_btf_id_type(
        ringbuf: *const u8,
        zero: &i32,
        sock_id: u32,
    ) -> u64 {
        let p = bpf_ringbuf_reserve(ringbuf, 8, 0);
        if p.is_null() {
            return 1;
        }
        store64(p, 0, 42);
        let q = bpf_rdonly_cast(ptr::null(), sock_id);
        let v = if *zero != 0 {
            load64(p, 0)
        } else {
            probe64(q, 0)
        };
        bpf_ringbuf_discard(p, 0);
        v
    }

    #[inline(never)]
    fn mixed_mem_btf_id_type(
        ringbuf: *const u8,
        zero: &i32,
        nameidata_flags: *const u8,
    ) -> u64 {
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
        ) != 0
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
    fn mixed_mem_mem_type(ringbuf: *const u8, zero: &i32) -> u64 {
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
    #[inline(never)]
    fn iterate_wakeupsources(rb: *const u8) -> u64 {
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
            if bpf_probe_read_kernel((&raw mut pos).cast(), 8, next) != 0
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
            if bpf_probe_read_kernel_str(e.wrapping_add(72), 128, name) < 0 {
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
