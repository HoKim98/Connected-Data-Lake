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
    fn get_task_exe_file_and_put_kfunc_from_current_sleepable() -> u64 {
        let acquired = bpf_get_task_exe_file(bpf_get_current_task_btf());
        if acquired.is_null() {
            return 0;
        }
        bpf_put_file(acquired);
        0
    }

    #[inline(never)]
    fn get_task_exe_file_and_put_kfunc_from_current_non_sleepable(
        _file: *const u8,
    ) -> u64 {
        let acquired = bpf_get_task_exe_file(bpf_get_current_task_btf());
        if acquired.is_null() {
            return 0;
        }
        bpf_put_file(acquired);
        0
    }

    #[inline(never)]
    fn get_task_exe_file_and_put_kfunc_from_argument(task: &TaskStruct) -> u64 {
        let acquired = bpf_get_task_exe_file(task);
        if acquired.is_null() {
            return 0;
        }
        bpf_put_file(acquired);
        0
    }

    #[inline(never)]
    fn path_d_path_from_path_argument(
        path: *const u8,
        buf: &mut [u8; 64],
    ) -> u64 {
        let _ret = bpf_path_d_path(path, buf.as_mut_ptr(), 64);
        0
    }

    #[inline(never)]
    fn path_d_path_from_file_argument(
        f_path: *const u8,
        buf: &mut [u8; 64],
    ) -> u64 {
        let path = f_path;
        let _ret = bpf_path_d_path(path, buf.as_mut_ptr(), 64);
        0
    }

    #[inline(never)]
    fn inode_rename(d_inode: *const u8) -> u64 {
        let inode = d_inode;
        if inode.is_null() {
            return 0;
        }
        let ino = load64(inode, 64);
        if ino == 0 {
            return bounded((-13_i64).cast_unsigned(), -4095, 0);
        }
        0
    }

    holds!(
        get_task_exe_file_and_put_kfunc_from_current_sleepable,
        get_task_exe_file_and_put_kfunc_from_current_non_sleepable,
        get_task_exe_file_and_put_kfunc_from_argument,
        path_d_path_from_path_argument,
        path_d_path_from_file_argument,
        inode_rename,
        => [LinuxSafe, XDP]
    );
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
    fn get_task_exe_file_kfunc_null() -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn get_task_exe_file_kfunc_fp() -> u64 {
        let x = MaybeUninit::<u64>::uninit();
        let _task = ptr::from_ref(&x);
        ended();
        0
    }

    #[inline(never)]
    fn get_task_exe_file_kfunc_untrusted() -> u64 {
        let _current = bpf_get_current_task_btf();
        ended();
        0
    }

    #[inline(never)]
    fn get_task_exe_file_kfunc_unreleased() -> u64 {
        let acquired = bpf_get_task_exe_file(bpf_get_current_task_btf());
        if acquired.is_null() {
            return 0;
        }
        0
    }

    #[inline(never)]
    fn put_file_kfunc_unacquired(_file: *mut u8) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn path_d_path_kfunc_null(buf: &mut [u8; 4096]) -> u64 {
        bpf_path_d_path(ptr::null(), buf.as_mut_ptr(), 4096);
        0
    }

    #[inline(never)]
    fn path_d_path_kfunc_untrusted_from_argument(_task: &TaskStruct) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn path_d_path_kfunc_untrusted_from_current() -> u64 {
        let _current = bpf_get_current_task_btf();
        ended();
        0
    }

    #[inline(never)]
    fn path_d_path_kfunc_type_mismatch(_file: *const u8) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn path_d_path_kfunc_invalid_buf_sz(
        f_path: *const u8,
        buf: &mut [u8; 4096],
    ) -> u64 {
        bpf_path_d_path(f_path, buf.as_mut_ptr(), 4096 * 2);
        0
    }

    #[inline(never)]
    fn path_d_path_kfunc_non_lsm(_path: *const u8) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn inode_rename(d_inode: *const u8) -> u64 {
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
    macro retval($($name:ident: $r0:literal in $min:literal, $max:literal;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let r0 = i64::from($r0).cast_unsigned();
                bounded(r0, $min, $max)
            }
        )+
    }

    retval!(
        errno_zero_retval_test1: 0 in -4095, 0;
        errno_zero_retval_test2: -4095 in -4095, 0;
        errno_zero_retval_test4: -4096 in -4095, 0;
        errno_zero_retval_test5: 4096 in -4095, 0;
        errno_zero_retval_test6: 1 in -4095, 0;
        bool_retval_test1: 1 in 0, 1;
        bool_retval_test2: 0 in 0, 1;
        bool_retval_test3: -1 in 0, 1;
        bool_retval_test4: 2 in 0, 1;
    );

    #[inline(never)]
    fn void_retval_test1() -> u64 {
        i64::from(-4096_i32).cast_unsigned()
    }

    #[inline(never)]
    fn void_retval_test2() -> u64 {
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
    fn disabled_hook_test1() -> u64 {
        ended()
    }

    #[inline(never)]
    fn disabled_hook_test2() -> u64 {
        ended()
    }

    #[inline(never)]
    fn disabled_hook_test3() -> u64 {
        ended()
    }

    #[inline(never)]
    fn no_null_check(_file: *const u8) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn null_check(file: *const u8) -> u64 {
        if !file.is_null() {
            let _inode = load64(file, 32);
        }
        0
    }

    #[inline(never)]
    fn sleepable_lsm_cgroup() -> u64 {
        ended()
    }

    #[inline(never)]
    fn retval_load_resets_bounds(context: &[u8; 32]) -> u64 {
        let _r6: u64 = 0;
        let r6 = load64(context.as_ptr(), 24);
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
    fn d_path_accept(context: &[u8; 8]) -> u64 {
        let r1: *const u8 =
            ptr::with_exposed_provenance(offset(load64(context.as_ptr(), 0)));
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2 = r10.wrapping_offset(-8);
        let r6: u64 = 0;
        store64(r2, 0, r6);
        let r3: u64 = 8;
        bpf_d_path(r1, r2, low32(r3));
        0
    }

    #[inline(never)]
    fn d_path_reject(context: &[u8; 8]) -> u64 {
        let _r1 = load64(context.as_ptr(), 0);
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2 = r10.wrapping_offset(-8);
        let r6: u64 = 0;
        store64(r2, 0, r6);
        let _r3: u64 = 8;
        ended();
        0
    }

    holds!(d_path_accept => [LinuxSafe, XDP]);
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
    macro coarse($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                ended();
                0
            }
        )+

        breaks!($($name,)+ => [LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro spin_lock($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(value: Option<&mut [u8; 8]>) -> u64 {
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
        in_bpf_prog_type_kprobe_1,
        in_bpf_prog_type_tracepoint_1,
        bpf_prog_type_perf_event_1,
        bpf_prog_type_raw_tracepoint_1
    );
    spin_lock!(
        in_bpf_prog_type_kprobe_3,
        in_bpf_prog_type_tracepoint_3,
        bpf_prog_type_perf_event_3,
        bpf_prog_type_raw_tracepoint_3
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
    macro session($($name:ident: $r0:literal;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                bounded($r0, 0, 1)
            }
        )+
    }

    session!(
        kprobe_session_return_0: 0;
        kprobe_session_return_1: 1;
        kprobe_session_return_2: 2;
        uprobe_sesison_return_0: 0;
        uprobe_sesison_return_1: 1;
        uprobe_sesison_return_2: 2;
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
/// `__ksock_ctx_map` (8 bytes, the kptr `ctx` at 0) past its null check.
/// `__failure` with `__msg("func 'bpf_multi_func' doesn't have 1-th
/// argument")`, `__msg("invalid bpf_context access off=24 size=8")`,
/// `__msg("invalid bpf_context access off=16 size=8")` and
/// `__msg("calling kernel function bpf_ksock_send is not allowed")`: the
/// kernel ends the four programs.
const _: () = {
    #[inline(never)]
    fn fentry_direct_access() -> u64 {
        ended()
    }

    #[inline(never)]
    fn fexit_direct_access() -> u64 {
        ended()
    }

    #[inline(never)]
    fn fsession_direct_access() -> u64 {
        ended()
    }

    #[inline(never)]
    fn ksock_socket_sendmsg(v: Option<&mut [u8; 8]>, ret: i32) -> u64 {
        let _key: u32 = 0;
        let Some(v) = v else {
            return i64::from(ret).cast_unsigned();
        };
        let ks = bpf_kptr_xchg(v.as_mut_ptr(), ptr::null_mut());
        if ks.is_null() {
            return i64::from(ret).cast_unsigned();
        }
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
    fn cgroup_attach_autodetach() -> u64 {
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn cgroup_attach_override_allow_prog() -> u64 {
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn cgroup_attach_override_drop_prog() -> u64 {
        let r0: u64 = 0;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn ns_tc_opts_max() -> u64 {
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
/// for `i` 0 to 6, a `cgroup/skb` program: `w0 = 0` stored at `r10 - 4` as
/// the key, `bpf_map_lookup_elem` on the 8-byte array map and, past the null
/// check, `lock *(u64 *)(r0 + 0) += r1` with `r1 = val`;
/// `bpf_get_local_storage` on the cgroup storage map and `lock *(u32 *)(r0 + 0)
/// += w1` with `r1 = val`; `bpf_get_local_storage` on the per-CPU cgroup
/// storage map, a 4-byte load at 0, `r3 += 1` and its 4-byte store back; then
/// `r0 = verdict` (1) and `exit`. Each row spells one load: its name and `val`.
/// `CHECK(allow_prog[i] < 0, "prog_load")`: the kernel loads the seven
/// programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro prog_load_cnt($($name:ident: $val:expr;)+) {
        $(
            #[inline(never)]
            fn $name(
                value: Option<&mut [u8; 8]>,
                cgroup_storage: *const u8,
                percpu_cgroup_storage: *const u8,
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
                let r1 = cgroup_storage;
                let r2: u64 = 0;
                let r0 = bpf_get_local_storage(r1, r2);
                let r1: u64 = $val;
                // SAFETY: the atomic adds to the first 4 bytes of the 8-byte
                // value of the cgroup storage.
                unsafe { AtomicU32::from_ptr(r0.cast::<u32>()) }
                    .fetch_add(low32(r1), Relaxed);
                let r1 = percpu_cgroup_storage;
                let r2: u64 = 0;
                let r0 = bpf_get_local_storage(r1, r2);
                let mut r3 = load32(r0, 0);
                r3 = r3.wrapping_add(0x1);
                store32(r0, 0, r3);
                let r0: u64 = 1;
                bounded(r0, 0, 1)
            }
        )+

        holds!($($name),+ => [LinuxSafe, XDP]);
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
    fn flow_dissector_reattach_flow_dissector() -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn flow_dissector_reattach_socket_filter() -> u64 {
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
    fn fexit_bpf2bpf_fentry_to_cgroup_bpf() -> u64 {
        let r0: u64 = 0;
        bounded(r0, 0, 0)
    }

    #[inline(never)]
    fn fexit_stress() -> u64 {
        let r0: u64 = 0;
        bounded(r0, 0, 0)
    }

    #[inline(never)]
    fn module_fentry_shadow_vmlinux() -> u64 {
        let r0: u64 = 0;
        bounded(r0, 0, 0)
    }

    #[inline(never)]
    fn module_fentry_shadow_bpf_testmod() -> u64 {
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
    fn xdp_dev_bound_only_offdev_dummy1() -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn xdp_dev_bound_only_offdev_dummy2() -> u64 {
        ended()
    }

    holds!(xdp_dev_bound_only_offdev_dummy1 => [LinuxSafe, XDP]);
    breaks!(xdp_dev_bound_only_offdev_dummy2 => [LinuxSafe, XDP]);
};
