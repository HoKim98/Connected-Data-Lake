//! Sleepable programs: the programs loaded with `BPF_F_SLEEPABLE`, which
//! the kernel admits for the attach points that may sleep (`fentry`,
//! `fexit`, `fmod_ret`, `iter`, `lsm`, `uprobe` and the faultable
//! tracepoints) and ends for a tracepoint that runs where the task may not
//! fault.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/test_sleepable_tracepoints_fail.c`: `handle_sched_switch`.
//! - `verifier/sleepable.c`: "sleepable fentry accept", "sleepable fexit
//!   accept", "sleepable fmod_ret accept", "sleepable iter accept", "sleepable
//!   lsm accept", "sleepable uprobe accept", "sleepable raw tracepoint accept",
//!   "sleepable raw tracepoint reject non-faultable".
//! - `progs/test_sleepable_tracepoints.c`, with the verdict
//!   `prog_tests/sleepable_tracepoints.c` states on its `__open_and_load`:
//!   `handle_sys_enter_tp_btf`, `handle_sys_enter_raw_tp`,
//!   `handle_sys_enter_tp`, `handle_sys_exit_tp` with `copy_getcwd_arg`,
//!   `handle_raw_tp_bare`, `handle_tp_bare`, `handle_sys_enter_tp_alias`,
//!   `handle_sys_enter_raw_tp_alias`, `handle_test_run`,
//!   `handle_raw_tp_non_faultable`, `handle_tp_non_syscall`.
//! - `progs/fentry_sleepable.c`, with the verdict `prog_tests/fexit_bpf2bpf.c`
//!   states on its load against the `xdp` program `__x64_sys_nop`:
//!   `fentry_xdp`.
//! - `progs/fexit_sleep.c`, with the verdict `prog_tests/fexit_sleep.c` states
//!   on its light skeleton: `nanosleep_fentry`, `nanosleep_fexit`.
//! - `progs/test_attach_kprobe_sleepable.c`, with the verdict
//!   `prog_tests/attach_probe.c` states on its load with `BPF_F_SLEEPABLE`
//!   (`test_kprobe_sleepable`): `handle_kprobe_sleepable`.
//!
//! A sleepable program attached to a tracepoint that runs where the task
//! may not fault (`Sleepable program cannot attach to non-faultable
//! tracepoint`) reads as [`ended`].

use core::ptr;

use super::*;

/// `verifier/sleepable.c:1` to `:104`: `r0 = 0; exit` loaded with
/// `BPF_F_SLEEPABLE` as an `fentry`, an `fexit` (both `BPF_TRACE_FENTRY` on
/// `bpf_fentry_test1`), an `fmod_ret`, an `iter/task`, an `lsm/bpf`, an
/// `uprobe` and a `raw_tp/sys_enter` program, and as a `raw_tp/sched_switch`
/// program. `.result = ACCEPT` seven times and `.result = REJECT`,
/// `.errstr = "Sleepable program cannot attach to non-faultable
/// tracepoint"`: the kernel loads the seven programs and ends the eighth.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro accept($($name:ident: $context:ty),+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                sleepable();
                let r0: u64 = 0;
                r0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    accept!(
        sleepable_fentry_accept: BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        sleepable_fexit_accept: BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        sleepable_fmod_ret_accept:
            BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_MODIFY_RETURN>,
        sleepable_iter_accept:
            BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_ITER, iter::Task>,
        sleepable_lsm_accept:
            BpfRawTracepointArgs<5, BPF_PROG_TYPE_LSM, BPF_LSM_MAC, lsm::Bpf>,
        sleepable_uprobe_accept: PtRegs<BPF_PROG_TYPE_KPROBE>,
        sleepable_raw_tracepoint_accept:
            BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP>
    );

    #[inline(never)]
    fn sleepable_raw_tracepoint_reject_non_faultable(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        sleepable();
        ended()
    }

    breaks!(sleepable_raw_tracepoint_reject_non_faultable => [LinuxSafe, XDP]);
};

/// `progs/test_sleepable_tracepoints_fail.c:12` to `:18`: `return 0` from a
/// `tp_btf.s/sched_switch` program. `__failure __msg("Sleepable program
/// cannot attach to non-faultable tracepoint")`: the kernel ends the
/// program.
const _: () = {
    #[inline(never)]
    fn handle_sched_switch(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        sleepable();
        ended()
    }

    breaks!(handle_sched_switch => [LinuxSafe, XDP]);
};

/// `progs/test_sleepable_tracepoints.c:27` to `:112`, eleven sleepable
/// tracepoint programs over the `.bss` globals `target_pid`,
/// `prog_triggered`, `err` and `copied_byte`. `copy_getcwd_arg(ubuf)` stores
/// `bpf_copy_from_user(&copied_byte, 1, ubuf)` into `err`, returns it where
/// it holds nonzero, and otherwise sets `prog_triggered` to 1 and returns 0.
/// `handle_sys_enter_tp_btf` (`tp_btf.s/sys_enter`) and
/// `handle_sys_enter_raw_tp` (`raw_tp.s/sys_enter`) return 0 where the upper
/// half of `bpf_get_current_pid_tgid()` differs from `target_pid` or `id`
/// from `__NR_getcwd` (79), and otherwise `copy_getcwd_arg` of the first
/// syscall argument, `regs->di` (112 of `struct pt_regs` on x86-64) read
/// through the BTF pointer and through `BPF_CORE_READ`;
/// `handle_sys_enter_tp` (`tp.s/syscalls/sys_enter_getcwd`) takes
/// `args->args[0]` (16 of `struct syscall_trace_enter`, 32 bytes for two
/// arguments) and `handle_sys_exit_tp` (`tp.s/syscalls/sys_exit_getcwd`)
/// `regs->di` of `bpf_task_pt_regs(bpf_get_current_task_btf())`, each past
/// the `target_pid` check; `handle_test_run` returns `regs + id` where the
/// two arguments equal `0x1234` and `0x5678`, 0 otherwise; the other six
/// return 0. `prog_tests/sleepable_tracepoints.c` states
/// `ASSERT_OK_PTR(skel, "open_and_load")`: the kernel loads the eleven
/// programs.
const _: () = {
    #[inline(always)]
    fn copy_getcwd_arg(
        ubuf: u64,
        prog_triggered: &mut i32,
        err: &mut i64,
        copied_byte: &mut u8,
    ) -> u64 {
        *err = bpf_copy_from_user(
            ptr::from_mut(copied_byte),
            1,
            ptr::with_exposed_provenance(offset(ubuf)),
        )
        .cast_signed();
        if *err != 0 {
            return (*err).cast_unsigned();
        }
        *prog_triggered = 1;
        0
    }

    #[inline(always)]
    fn regs_di(regs: *const u8) -> u64 {
        let mut di: u64 = 0;
        bpf_probe_read_kernel((&raw mut di).cast(), 8, regs.wrapping_add(112));
        di
    }

    #[inline(never)]
    fn handle_sys_enter_tp_btf(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        pid_tgid: u64,
        target_pid: &i32,
        prog_triggered: &mut i32,
        err: &mut i64,
        copied_byte: &mut u8,
    ) -> u64 {
        sleepable();
        let regs: *const u8 = trusted_argument::<kernel::PtRegs>(
            core::ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr()
        .cast();
        let id = load64(core::ptr::from_ref(context).cast::<u8>(), 8);
        if pid_tgid >> 32 != i64::from(*target_pid).cast_unsigned() || id != 79
        {
            return 0;
        }
        copy_getcwd_arg(regs_di(regs), prog_triggered, err, copied_byte)
    }

    #[inline(never)]
    fn handle_sys_enter_raw_tp(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid_tgid: u64,
        target_pid: &i32,
        prog_triggered: &mut i32,
        err: &mut i64,
        copied_byte: &mut u8,
    ) -> u64 {
        sleepable();
        let regs: *const u8 = ptr::with_exposed_provenance(offset(load64(
            core::ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        let id = load64(core::ptr::from_ref(context).cast::<u8>(), 8);
        if pid_tgid >> 32 != i64::from(*target_pid).cast_unsigned() || id != 79
        {
            return 0;
        }
        copy_getcwd_arg(regs_di(regs), prog_triggered, err, copied_byte)
    }

    #[inline(never)]
    fn handle_sys_enter_tp(
        args: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid_tgid: u64,
        target_pid: &i32,
        prog_triggered: &mut i32,
        err: &mut i64,
        copied_byte: &mut u8,
    ) -> u64 {
        sleepable();
        if pid_tgid >> 32 != i64::from(*target_pid).cast_unsigned() {
            return 0;
        }
        let ubuf = load64(ptr::from_ref(args).cast::<u8>(), 16);
        copy_getcwd_arg(ubuf, prog_triggered, err, copied_byte)
    }

    #[inline(never)]
    fn handle_sys_exit_tp(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid_tgid: u64,
        target_pid: &i32,
        prog_triggered: &mut i32,
        err: &mut i64,
        copied_byte: &mut u8,
    ) -> u64 {
        sleepable();
        if pid_tgid >> 32 != i64::from(*target_pid).cast_unsigned() {
            return 0;
        }
        let regs = bpf_task_pt_regs(bpf_get_current_task_btf());
        copy_getcwd_arg(regs_di(regs), prog_triggered, err, copied_byte)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro bare($($line:literal $name:ident: $context:ty;)+) {
        $(
            #[inline(never)]
            fn $name(context: &$context) -> u64 {
                sleepable();
                let _ = context;
                0
            }
        )+
    }

    bare! {
        69 handle_raw_tp_bare:
            BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>;
        75 handle_tp_bare: TraceEntry<BPF_PROG_TYPE_TRACEPOINT>;
        81 handle_sys_enter_tp_alias: TraceEntry<BPF_PROG_TYPE_TRACEPOINT>;
        87 handle_sys_enter_raw_tp_alias:
            BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>;
        102 handle_raw_tp_non_faultable:
            BpfRawTracepointArgs<4, BPF_PROG_TYPE_RAW_TRACEPOINT>;
        109 handle_tp_non_syscall: TraceEntry<BPF_PROG_TYPE_TRACEPOINT>;
    }

    #[inline(never)]
    fn handle_test_run(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        sleepable();
        let regs = load64(core::ptr::from_ref(context).cast::<u8>(), 0);
        let id = load64(core::ptr::from_ref(context).cast::<u8>(), 8);
        if regs == 0x1234 && id == 0x5678 {
            return regs.wrapping_add(id);
        }
        0
    }

    holds!(
        handle_sys_enter_tp,
        handle_raw_tp_bare,
        handle_tp_bare,
        handle_sys_enter_tp_alias,
        handle_sys_enter_raw_tp_alias,
        handle_test_run,
        handle_raw_tp_non_faultable,
        handle_tp_non_syscall,
        => [LinuxSafe, XDP]
    );
    pending!(
        handle_sys_enter_tp_btf,
        handle_sys_enter_raw_tp,
        handle_sys_exit_tp,
        => [LinuxSafe, XDP]
    );
};

/// `progs/fentry_sleepable.c:11`, `fentry_xdp`: an `fentry.s` program that
/// copies 64 bytes from the global `user_ptr` into a frame buffer with
/// `bpf_copy_from_user`, stores the answer into `retval` and returns 0.
/// `prog_tests/fexit_bpf2bpf.c` (`test_fentry_sleepable`) sets its attach
/// target to the `xdp` program `__x64_sys_nop` of `progs/xdp_dummy.c`, whose
/// BTF lies outside the kernel BTF, so the kernel ends the sleepable attach
/// before it walks the program ("__x64_sys_nop is not sleepable"), and
/// states `ASSERT_ERR(err, "fentry_sleepable__load")`.
const _: () = {
    #[inline(never)]
    fn fentry_xdp(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        ended()
    }

    breaks!(fentry_xdp => [LinuxSafe, XDP]);
};

/// `progs/fexit_sleep.c:14` and `:24`, `nanosleep_fentry` and
/// `nanosleep_fexit`: each returns 0 where the upper half of
/// `bpf_get_current_pid_tgid()` differs from the global `pid`, and
/// otherwise adds 1 to the `int` global `fentry_cnt` or `fexit_cnt` and
/// returns 0. `prog_tests/fexit_sleep.c` states `CHECK(!fexit_skel,
/// "fexit_skel_load", "fexit skeleton failed\n")` on
/// `fexit_sleep_lskel__open_and_load`: the kernel loads both programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro count($($line:literal $name:ident: $context:ty;)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &$context,
                pid_tgid: u64,
                pid: &i32,
                cnt: &mut i32,
            ) -> u64 {
                if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
                    return 0;
                }
                *cnt = cnt.wrapping_add(1);
                0
            }
        )+
    }

    count! {
        14 nanosleep_fentry: BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>;
        24 nanosleep_fexit:
            BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT>;
    }

    holds!(nanosleep_fentry, nanosleep_fexit => [LinuxSafe, XDP]);
};

/// `progs/test_attach_kprobe_sleepable.c:16`, `handle_kprobe_sleepable`: a
/// `kprobe` program that sets the global `kprobe_res` to 1 and returns 0,
/// which `prog_tests/attach_probe.c` (`test_kprobe_sleepable`) loads with
/// `BPF_F_SLEEPABLE`, a flag the kernel admits for a `kprobe` program (the
/// uprobes) and checks at attach. `ASSERT_OK(..._load(skel),
/// "skel_kprobe_sleepable_load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn handle_kprobe_sleepable(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        kprobe_res: &mut i32,
    ) -> u64 {
        sleepable();
        let _ = context;
        *kprobe_res = 1;
        0
    }

    holds!(handle_kprobe_sleepable => [LinuxSafe, XDP]);
};
