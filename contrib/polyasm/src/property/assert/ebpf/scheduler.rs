//! Schedulers: the operators a `struct sched_ext_ops` map attaches as a
//! `sched_ext` scheduler, which the kernel checks against the member they
//! fill (its sleepable flag, the task pointers it hands over as trusted or
//! as nullable, the `scx_bpf_*` kfuncs the member admits), and the programs
//! a scheduler object loads beside them (`syscall`, `tp_btf` and `fentry`
//! programs).
//!
//! The family gathers, below `tools/testing/selftests/sched_ext`, every
//! object with the verdict its runner (`<name>.c`, which loads the object
//! through `<name>__load` or `<name>__open_and_load` and fails the run where
//! the load answers otherwise) states:
//!
//! - every object: `scx_lib_init_probe`, the `fentry/bpf_scx_reg` program of
//!   `tools/sched_ext/include/scx/common.bpf.h`, which each object includes.
//! - `minimal.bpf.c`, with the verdicts of `minimal.c` and `total_bw.c`: the
//!   map `minimal_ops` alone, which fills no operator.
//! - `maybe_null.bpf.c`, `maybe_null_fail_dsp.bpf.c` and
//!   `maybe_null_fail_yld.bpf.c`, with the verdicts of `maybe_null.c`:
//!   `maybe_null_running`, `maybe_null_success_dispatch`,
//!   `maybe_null_success_yield`; `maybe_null_running`,
//!   `maybe_null_fail_dispatch`; `maybe_null_running`, `maybe_null_fail_yield`.
//! - `non_scx_kfunc_deny.bpf.c`, with the verdict of `non_scx_kfunc_deny.c`:
//!   `tcp_ca_ssthresh`.
//! - `rt_stall.bpf.c`: `rt_stall_exit`.
//! - `prog_run.bpf.c`: `prog_run_syscall`, `prog_run_exit`.
//! - `enq_last_no_enq_fails.bpf.c`: `enq_last_no_enq_fails_exit`.
//! - `ddsp_bogus_dsq_fail.bpf.c`: `ddsp_bogus_dsq_fail_select_cpu`,
//!   `ddsp_bogus_dsq_fail_exit`.
//! - `ddsp_vtimelocal_fail.bpf.c`: `ddsp_vtimelocal_fail_select_cpu`,
//!   `ddsp_vtimelocal_fail_exit`.
//! - `select_cpu_dfl.bpf.c`: `select_cpu_dfl_enqueue`.
//! - `select_cpu_dispatch.bpf.c`: `select_cpu_dispatch_select_cpu`.
//! - `select_cpu_dispatch_bad_dsq.bpf.c`:
//!   `select_cpu_dispatch_bad_dsq_select_cpu`,
//!   `select_cpu_dispatch_bad_dsq_exit`.
//! - `select_cpu_dispatch_dbl_dsp.bpf.c`:
//!   `select_cpu_dispatch_dbl_dsp_select_cpu`,
//!   `select_cpu_dispatch_dbl_dsp_exit`.
//! - `create_dsq.bpf.c`: `create_dsq_exit_task`, `create_dsq_init_task`,
//!   `create_dsq_init`.
//! - `cyclic_kick_wait.bpf.c`: `cyclic_kick_wait_enqueue`,
//!   `cyclic_kick_wait_exit`.
//! - `dsp_local_on.bpf.c`: `dsp_local_on_select_cpu`, `dsp_local_on_enqueue`,
//!   `dsp_local_on_dispatch`, `dsp_local_on_exit`.
//! - `hotplug.bpf.c`, loaded twice: `hotplug_exit` (and
//!   `hotplug_exit_ops_load`), `hotplug_cpu_online`, `hotplug_cpu_offline`.
//! - `init_enable_count.bpf.c`: `cnt_init_task`, `cnt_exit_task`, `cnt_enable`,
//!   `cnt_disable`.
//! - `nohz_tick.bpf.c`: `nohz_tick_select_cpu`, `nohz_tick_enqueue`,
//!   `nohz_tick_running`, `nohz_tick_tick`, `nohz_tick_exit`.
//! - `dequeue_iter.bpf.c`: `dequeue_iter_init`, `dequeue_iter_select_cpu`,
//!   `dequeue_iter_enqueue`, `dequeue_iter_dispatch`, `dequeue_iter_dequeue`,
//!   `dequeue_iter_exit`.
//! - `exit.bpf.c`, loaded once per exit point: `exit_select_cpu`,
//!   `exit_enqueue`, `exit_dispatch`, `exit_enable`, `exit_init_task`,
//!   `exit_exit`, `exit_init`.
//! - `select_cpu_dfl_nodispatch.bpf.c`: `select_cpu_dfl_nodispatch_select_cpu`,
//!   `select_cpu_dfl_nodispatch_enqueue`,
//!   `select_cpu_dfl_nodispatch_init_task`.
//! - `select_cpu_vtime.bpf.c`: `select_cpu_vtime_select_cpu`,
//!   `select_cpu_vtime_dispatch`, `select_cpu_vtime_running`,
//!   `select_cpu_vtime_stopping`, `select_cpu_vtime_enable`,
//!   `select_cpu_vtime_init`.
//! - `enq_select_cpu.bpf.c`: `enq_select_cpu_select_cpu`,
//!   `enq_select_cpu_enqueue`, `enq_select_cpu_exit`, `select_cpu_from_user`.
//! - `maximal.bpf.c`, with the verdicts of `maximal.c` and `reload_loop.c`: the
//!   28 operators `maximal_select_cpu` to `maximal_exit` and
//!   `maximal_sched_switch`.
//! - `numa.bpf.c`: `numa_select_cpu`, `numa_enqueue`, `numa_dispatch`,
//!   `numa_init`, `numa_exit`.
//! - `allowed_cpus.bpf.c`: `allowed_cpus_select_cpu`, `allowed_cpus_enqueue`,
//!   `allowed_cpus_init`, `allowed_cpus_exit`, `select_cpu_from_user`.
//! - `peek_dsq.bpf.c`: `peek_dsq_enqueue`, `peek_dsq_dispatch`,
//!   `peek_dsq_init`, `peek_dsq_exit`.
//! - `dequeue_remote.bpf.c`: `dequeue_remote_select_cpu`,
//!   `dequeue_remote_enqueue`, `dequeue_remote_dequeue`,
//!   `dequeue_remote_dispatch`, `dequeue_remote_running`,
//!   `dequeue_remote_init_task`, `dequeue_remote_init`, `dequeue_remote_exit`.
//! - `dequeue.bpf.c`: `dequeue_select_cpu`, `dequeue_enqueue`,
//!   `dequeue_dequeue`, `dequeue_dispatch`, `dequeue_init_task`,
//!   `dequeue_init`, `dequeue_exit`.
//! - `enable_cmask.bpf.c` with `tools/sched_ext/include/scx/cid.bpf.h`:
//!   `enable_cmask_init_task`, `enable_cmask_enable`, `enable_cmask_set_cmask`,
//!   `enable_cmask_set_weight`, `enable_cmask_runnable`,
//!   `enable_cmask_disable`, `enable_cmask_exit`.
//!
//! The runners of the `*_fail` and `*_bad_dsq` objects attach the scheduler
//! and wait for the kernel to eject it at run time (`SCX_EXIT_ERROR`), past a
//! load they state as succeeding; the static verdict of each of their
//! programs is that load.
//!
//! A scheduler object reads as Rust in one fixed way, on top of the reading
//! of the module doc of [`super`]:
//!
//! - The arguments of an operator (the `BPF_PROG` arguments of
//!   `SEC("struct_ops/<op>")` and `SEC("struct_ops.s/<op>")`) read as the
//!   parameters of its body. A task the member hands over as trusted reads as
//!   `&kernel::TaskStruct`, and a task the member marks nullable (the `prev` of
//!   `dispatch`, the `to` of `yield`) as `*const kernel::TaskStruct`, null or a
//!   task, checked with `is_null`. `struct scx_exit_info` and `struct
//!   scx_init_task_args` read as references to [`ScxExitInfo`] and
//!   [`ScxInitTaskArgs`].
//! - The `SCX_*` constants (`SCX_DSQ_LOCAL`, `SCX_SLICE_DFL`, ...) are the
//!   `.rodata` values of `enums.autogen.bpf.h` that `SCX_ENUM_INIT` writes from
//!   the kernel BTF before the load; they read as the constants of the family
//!   at their 7.3 values. A `.rodata` value the runner writes from the machine
//!   (`nr_cpus`, `test_cpu`) reads as an argument of the body.
//! - The wrappers of `compat.bpf.h` branch on `bpf_ksym_exists`,
//!   `bpf_core_type_exists` and `LINUX_KERNEL_VERSION`, which libbpf resolves
//!   at load, so each reads as the kfunc the 7.3 kernel holds, the verifier
//!   walking the other branches as dead: `scx_bpf_dsq_insert` as
//!   [`scx_bpf_dsq_insert`], `scx_bpf_dsq_insert_vtime` as
//!   [`scx_bpf_dsq_insert_vtime`], `scx_bpf_select_cpu_and` as
//!   [`scx_bpf_select_cpu_and`], `scx_bpf_dsq_move_to_local` as
//!   [`scx_bpf_dsq_move_to_local`] and `__COMPAT_scx_bpf_*` as the kfunc it
//!   names.
//! - `scx_bpf_error(fmt, args...)` and `scx_bpf_exit(code, fmt, args...)` read
//!   as [`scx_bpf_error_bstr`] and [`scx_bpf_exit_bstr`] on the format string
//!   (`static char ___fmt[]`, `__FILE__:__LINE__: ` before the format of
//!   `scx_bpf_error`, which the program leaves unwritten, read as a byte
//!   string) and the frame array `___param` of the arguments (one zero element
//!   where the call passes none), a string argument holding its address and a
//!   signed argument sign-extended.
//! - `UEI_DEFINE(uei)` places `uei` (`struct user_exit_info`, read as
//!   [`UserExitInfo`]) in `.data`, `uei_dump` in `.data.uei_dump` (1 byte,
//!   resized to `UEI_DUMP_DFL_LEN` 32768 where the runner loads through
//!   `SCX_OPS_LOAD`) and `uei_dump_len` in `.rodata` (0, or the 32768 of
//!   `SCX_OPS_LOAD`); `UEI_RECORD(uei, ei)` reads as [`uei_record`].
//! - `bpf_printk(fmt, args...)` reads as [`bpf_trace_printk`] on the format,
//!   each argument a local the body computes before the call.
//! - The `static` functions of an object and of `common.bpf.h`
//!   (`is_migration_disabled`, `scale_by_task_weight_inverse`) read as
//!   `#[inline(always)]` functions; the weak `.kconfig` extern
//!   `CONFIG_PREEMPT_RCU` reads as an argument of the body.

use core::{
    mem::MaybeUninit,
    ptr,
    sync::atomic::{
        AtomicI32, AtomicU64,
        Ordering::{Relaxed, SeqCst},
    },
};

use super::*;

const SCX_DSQ_FLAG_BUILTIN: u64 = 1 << 63;
const SCX_DSQ_FLAG_LOCAL_ON: u64 = 1 << 62;
const SCX_DSQ_GLOBAL: u64 = SCX_DSQ_FLAG_BUILTIN | 1;
const SCX_DSQ_LOCAL: u64 = SCX_DSQ_FLAG_BUILTIN | 2;
const SCX_DSQ_LOCAL_ON: u64 = SCX_DSQ_FLAG_BUILTIN | SCX_DSQ_FLAG_LOCAL_ON;
const SCX_SLICE_DFL: u64 = 20 * 1000000;
const SCX_SLICE_INF: u64 = u64::MAX;
const SCX_KICK_IDLE: u64 = 1 << 0;
const SCX_KICK_WAIT: u64 = 1 << 2;
const SCX_ENQ_PREEMPT: u64 = 1 << 32;
const SCX_ENQ_LAST: u64 = 1 << 41;
const SCX_DEQ_CORE_SCHED_EXEC: u64 = 1 << 32;
const SCX_DEQ_SCHED_CHANGE: u64 = 1 << 33;
const SCX_PICK_IDLE_IN_NODE: u64 = 1 << 1;
const SCX_ECODE_ACT_RESTART: u64 = 1 << 48;

/// `struct user_exit_info` of `user_exit_info_common.h`, the `.data` global
/// `uei` of `UEI_DEFINE`.
#[repr(C)]
struct UserExitInfo {
    kind: i32,
    exit_cpu: i32,
    exit_code: i64,
    reason: [u8; 128],
    msg: [u8; 1024],
}

/// The fields of `struct scx_exit_info`, the argument of `ops.exit()`, the
/// programs read, each in its 7.3 kernel type.
#[repr(C)]
struct ScxExitInfo {
    kind: u32,
    exit_cpu: i32,
    exit_code: i64,
    reason: *const u8,
    msg: *const u8,
    dump: *const u8,
}

/// The fields of `struct scx_init_task_args`, the argument of
/// `ops.init_task()`, the programs read.
#[repr(C)]
struct ScxInitTaskArgs {
    fork: bool,
}

/// `UEI_RECORD(uei, ei)`: the reason, the message and `uei_dump_len` bytes
/// of the dump copied through `bpf_probe_read_kernel_str`, the exit code and
/// the exit CPU stored (`bpf_core_field_exists` holds both fields on the 7.3
/// kernel), and `kind` swapped in through `__sync_val_compare_and_swap` on
/// the value it holds.
#[inline(always)]
fn uei_record<const N: usize>(
    uei: &mut UserExitInfo,
    uei_dump: &mut [u8; N],
    uei_dump_len: u32,
    ei: &ScxExitInfo,
) {
    bpf_probe_read_kernel_str(uei.reason.as_mut_ptr(), 128, ei.reason);
    bpf_probe_read_kernel_str(uei.msg.as_mut_ptr(), 1024, ei.msg);
    bpf_probe_read_kernel_str(
        uei_dump.as_mut_ptr(),
        u64::from(uei_dump_len),
        ei.dump,
    );
    uei.exit_code = ei.exit_code;
    uei.exit_cpu = -1;
    uei.exit_cpu = ei.exit_cpu;
    let current = uei.kind;
    // SAFETY: the compare-and-swap addresses the 4 bytes of `kind`.
    let kind = unsafe { AtomicI32::from_ptr(&raw mut uei.kind) };
    let _ =
        kind.compare_exchange(current, ei.kind.cast_signed(), SeqCst, SeqCst);
}

/// `scx_bpf_dsq_insert_vtime(p, dsq_id, slice, vtime, enq_flags)` of
/// `compat.bpf.h`: `bpf_core_type_exists(struct
/// scx_bpf_dsq_insert_vtime_args)` holds on the 7.3 kernel, so the wrapper
/// writes the four fields into a frame struct and calls
/// [`__scx_bpf_dsq_insert_vtime`] on it.
#[inline(always)]
fn scx_bpf_dsq_insert_vtime(
    p: &kernel::TaskStruct,
    dsq_id: u64,
    slice: u64,
    vtime: u64,
    enq_flags: u64,
) -> bool {
    let args: [u64; 4] = [dsq_id, slice, vtime, enq_flags];
    __scx_bpf_dsq_insert_vtime(p, args.as_ptr().cast()) != 0
}

/// `scx_bpf_select_cpu_and(p, prev_cpu, wake_flags, cpus_allowed, flags)` of
/// `compat.bpf.h`: `bpf_core_type_exists(struct
/// scx_bpf_select_cpu_and_args)` holds on the 7.3 kernel, so the wrapper
/// writes `prev_cpu` (`s32` at 0), `wake_flags` (8) and `flags` (16) into a
/// frame struct and calls [`__scx_bpf_select_cpu_and`] on it.
#[inline(always)]
fn scx_bpf_select_cpu_and(
    p: &kernel::TaskStruct,
    prev_cpu: i32,
    wake_flags: u64,
    cpus_allowed: *const u8,
    flags: u64,
) -> i32 {
    let args: [u64; 3] =
        [u64::from(prev_cpu.cast_unsigned()), wake_flags, flags];
    low32(__scx_bpf_select_cpu_and(
        p,
        cpus_allowed,
        args.as_ptr().cast(),
    ))
    .cast_signed()
}

/// `is_migration_disabled(p)` of `common.bpf.h`: `bpf_core_field_exists`
/// holds `migration_disabled` on the 7.3 kernel and `LINUX_KERNEL_VERSION`
/// stands past `KERNEL_VERSION(6, 18, 0)`, so a count of 1 answers whether
/// `p` differs from the current task under `CONFIG_PREEMPT_RCU` and true
/// otherwise, and any other count answers itself.
#[inline(always)]
fn is_migration_disabled(
    p: &kernel::TaskStruct,
    config_preempt_rcu: bool,
) -> bool {
    if p.migration_disabled == 1 {
        if config_preempt_rcu {
            return !ptr::eq(bpf_get_current_task_btf(), p);
        }
        return true;
    }
    p.migration_disabled != 0
}

/// The trusted task an operation of `struct sched_ext_ops` receives at `off`
/// of its context (argument `off / 8`, a [`Trusted`] pointer of the
/// `struct_ops` program), lent as the reference the kfuncs take.
#[inline(always)]
fn task_argument<'a>(context: *const u8, off: isize) -> &'a kernel::TaskStruct {
    trusted_argument::<kernel::TaskStruct>(context, off / 8).get()
}

/// `scale_by_task_weight_inverse(p, value)` of `common.bpf.h`: `value * 100
/// / p->scx.weight`, the 64-bit division answering zero for a zero weight.
#[inline(always)]
fn scale_by_task_weight_inverse(p: &kernel::TaskStruct, value: u64) -> u64 {
    div64(value.wrapping_mul(100), u64::from(p.scx.weight))
}

/// `__sync_fetch_and_add(&counter, 1)` on a `u64` global whose answer the
/// program drops: the plain atomic add.
#[inline(always)]
fn add_one(counter: &mut u64) {
    // SAFETY: the atomic adds to the 8 bytes of the global.
    unsafe { AtomicU64::from_ptr(ptr::from_mut(counter)) }
        .fetch_add(1, Relaxed);
}

/// `tools/sched_ext/include/scx/common.bpf.h:563` to `:580`,
/// `scx_lib_init_probe`: an `fentry/bpf_scx_reg` program that reads
/// `migration_disabled` of the current task (`bpf_core_field_exists` holds
/// on the 7.3 kernel), prints a warning past 1 and stores whether it stands
/// past 0 into the weak `.data` global `__scx_prolog_disables_migration`.
/// Every object of the family includes `common.bpf.h` and loads the program
/// first, and every runner states that load as succeeding: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    fn scx_lib_init_probe(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        scx_prolog_disables_migration: &mut bool,
    ) -> u64 {
        let p = bpf_get_current_task_btf();
        let md = u32::from(p.migration_disabled);
        if md > 1 {
            let fmt = *b"scx_lib_init_probe: unexpected migration_disabled=%u \
                         upstream of BPF prolog; probe result unreliable\0";
            let _md = md;
            bpf_trace_printk(fmt.as_ptr(), 101);
        }
        *scx_prolog_disables_migration = md > 0;
        0
    }

    holds!(scx_lib_init_probe => [LinuxSafe, XDP]);
};

/// `maybe_null.bpf.c:12` to `:28`: `maybe_null_running`, the empty `enable`
/// operator; `maybe_null_success_dispatch`, the `dispatch` operator, which
/// stores `p->scx.dsq_vtime` into the `.bss` `vtime_test` where its nullable
/// `p` stands non-null; and `maybe_null_success_yield`, the `yield`
/// operator, which prints `to->comm` and `to->pid` where its nullable `to`
/// stands non-null and returns false. `maybe_null.c` states
/// `maybe_null__open_and_load()` as succeeding ("Failed to open and load
/// maybe_null skel" otherwise): the kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn maybe_null_running(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maybe_null_success_dispatch(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        vtime_test: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p: *const kernel::TaskStruct =
            trusted_argument::<kernel::TaskStruct>(context, 1).as_ptr();
        if !p.is_null() {
            // SAFETY: `p` names the task the member hands over, past its
            // null check.
            *vtime_test = unsafe { &*p }.scx.dsq_vtime;
        }
        0
    }

    #[inline(never)]
    fn maybe_null_success_yield(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let to: *const kernel::TaskStruct =
            trusted_argument::<kernel::TaskStruct>(context, 1).as_ptr();
        if !to.is_null() {
            // SAFETY: `to` names the task the member hands over, past its
            // null check.
            let to = unsafe { &*to };
            let fmt = *b"Yielding to %s[%d]\0";
            let _comm = address(to.comm.as_ptr());
            let _pid = to.pid;
            bpf_trace_printk(fmt.as_ptr(), 19);
        }
        0
    }

    holds!(maybe_null_running => [LinuxSafe, XDP]);
    pending!(
        maybe_null_success_dispatch,
        maybe_null_success_yield,
        => [LinuxSafe, XDP]
    );
};

/// `maybe_null_fail_dsp.bpf.c:12` to `:18` and `maybe_null_fail_yld.bpf.c:12`
/// to `:21`: `maybe_null_running`, the empty `enable` operator, in each
/// object; `maybe_null_fail_dispatch`, the `dispatch` operator, which stores
/// `p->scx.dsq_vtime` into `vtime_test` before any null check of its
/// nullable `p`; and `maybe_null_fail_yield`, the `yield` operator, which
/// prints `to->comm` and `to->pid` before any null check of its nullable
/// `to` (`invalid mem access 'trusted_ptr_or_null_'`). `maybe_null.c` states
/// `maybe_null_fail_dsp__open_and_load()` and
/// `maybe_null_fail_yld__open_and_load()` as failing ("Should failed to open
/// and load maybe_null_fail_dsp skel" otherwise): libbpf loads
/// `maybe_null_running` before the operator that follows it, so the kernel
/// loads `maybe_null_running` and ends the load at the other two.
const _: () = {
    #[inline(never)]
    fn maybe_null_running(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maybe_null_fail_dispatch(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        vtime_test: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p: *const kernel::TaskStruct =
            trusted_argument::<kernel::TaskStruct>(context, 1).as_ptr();
        // SAFETY: the load reads `scx.dsq_vtime` through the nullable `p`
        // the member hands over, the access the kernel checks.
        *vtime_test = unsafe { (*p).scx.dsq_vtime };
        0
    }

    #[inline(never)]
    fn maybe_null_fail_yield(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let to: *const kernel::TaskStruct =
            trusted_argument::<kernel::TaskStruct>(context, 1).as_ptr();
        let fmt = *b"Yielding to %s[%d]\0";
        // SAFETY: the address and the load reach `comm` and `pid` through
        // the nullable `to` the member hands over, the accesses the kernel
        // checks.
        let _comm = address(unsafe { &raw const (*to).comm });
        // SAFETY: as above.
        let _pid = unsafe { (*to).pid };
        bpf_trace_printk(fmt.as_ptr(), 19);
        0
    }

    holds!(maybe_null_running => [LinuxSafe, XDP]);
    breaks!(
        maybe_null_fail_dispatch,
        maybe_null_fail_yield,
        => [LinuxSafe, XDP]
    );
};

/// `non_scx_kfunc_deny.bpf.c:14` to `:23`, `tcp_ca_ssthresh`: the
/// `ssthresh` operator of a `struct tcp_congestion_ops` that calls
/// `scx_bpf_kick_cpu(0, 0)` and returns 2, a kfunc the kernel admits in the
/// operators of a `struct sched_ext_ops` alone (`calling kernel function
/// scx_bpf_kick_cpu is not allowed`). `non_scx_kfunc_deny.c` states
/// `non_scx_kfunc_deny__load(skel)` as failing ("non-SCX BPF program loaded
/// when it should have been rejected" otherwise): the kernel ends the load at
/// the call, after `scx_lib_init_probe` and before `tcp_ca_cong_avoid` and
/// `tcp_ca_undo_cwnd`, which stay outside the load. The call reads as
/// [`ended`].
const _: () = {
    #[inline(never)]
    fn tcp_ca_ssthresh(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        ended();
        2
    }

    breaks!(tcp_ca_ssthresh => [LinuxSafe, XDP]);
};

/// `rt_stall.bpf.c:14` to `:17`, `prog_run.bpf.c:16` to `:27` and
/// `enq_last_no_enq_fails.bpf.c:17` to `:20`: `rt_stall_exit`, the `exit`
/// operator, which runs `UEI_RECORD(uei, ei)`; `prog_run_syscall`, a
/// `syscall` program that creates the dispatch queue 0 and exits the
/// scheduler through `scx_bpf_exit(0xdeadbeef, "Exited from PROG_RUN")`,
/// returning 0; `prog_run_exit`, the same `exit` operator; and
/// `enq_last_no_enq_fails_exit`, the sleepable `exit` operator, which stores
/// `info->kind` into the `.bss` `exit_kind`. `rt_stall.c`, `prog_run.c` and
/// `enq_last_no_enq_fails.c` state `rt_stall__load(skel)`,
/// `prog_run__load(skel)` and `enq_last_no_enq_fails__load(skel)` as
/// succeeding ("Failed to load skel" otherwise): the kernel loads the four
/// programs.
const _: () = {
    #[inline(never)]
    fn rt_stall_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    #[inline(never)]
    fn prog_run_syscall(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        scx_bpf_create_dsq(0, (-1_i64).cast_unsigned());
        let fmt = *b"Exited from PROG_RUN\0";
        let param: [u64; 1] = [0];
        scx_bpf_exit_bstr(0xdeadbeef, fmt.as_ptr(), param.as_ptr(), 8);
        0
    }

    #[inline(never)]
    fn prog_run_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    #[inline(never)]
    fn enq_last_no_enq_fails_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        exit_kind: &mut u32,
    ) -> u64 {
        let info = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        sleepable();
        *exit_kind = info.kind;
        0
    }

    pending!(
        rt_stall_exit,
        prog_run_syscall,
        prog_run_exit,
        enq_last_no_enq_fails_exit,
        => [LinuxSafe, XDP]
    );
};

/// `ddsp_bogus_dsq_fail.bpf.c:13` to `:32` and
/// `ddsp_vtimelocal_fail.bpf.c:13` to `:30`:
/// `ddsp_bogus_dsq_fail_select_cpu` and `ddsp_vtimelocal_fail_select_cpu`,
/// the `select_cpu` operators, which pick an idle CPU of `p->cpus_ptr`
/// (`prev_cpu` where none stands idle), insert `p` through
/// `scx_bpf_dsq_insert_vtime` at `p->scx.dsq_vtime` into the bogus queue
/// `0xcafef00d` and into `SCX_DSQ_LOCAL`, and return the CPU; and the `exit`
/// operators `ddsp_bogus_dsq_fail_exit` and `ddsp_vtimelocal_fail_exit`,
/// which run `UEI_RECORD(uei, ei)`. `ddsp_bogus_dsq_fail.c` and
/// `ddsp_vtimelocal_fail.c` state the loads as succeeding ("Failed to load
/// skel" otherwise) and the run as ejected (`SCX_EXIT_ERROR`): the kernel
/// loads the four programs.
const _: () = {
    #[inline(never)]
    fn ddsp_bogus_dsq_fail_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        let mut cpu =
            low32(scx_bpf_pick_idle_cpu(kernel_pointer(p.cpus_ptr), 0))
                .cast_signed();
        if cpu < 0 {
            cpu = prev_cpu;
        }
        scx_bpf_dsq_insert_vtime(
            p,
            0xcafef00d,
            SCX_SLICE_DFL,
            p.scx.dsq_vtime,
            0,
        );
        i64::from(cpu).cast_unsigned()
    }

    #[inline(never)]
    fn ddsp_bogus_dsq_fail_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    #[inline(never)]
    fn ddsp_vtimelocal_fail_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        let mut cpu =
            low32(scx_bpf_pick_idle_cpu(kernel_pointer(p.cpus_ptr), 0))
                .cast_signed();
        if cpu < 0 {
            cpu = prev_cpu;
        }
        scx_bpf_dsq_insert_vtime(
            p,
            SCX_DSQ_LOCAL,
            SCX_SLICE_DFL,
            p.scx.dsq_vtime,
            0,
        );
        i64::from(cpu).cast_unsigned()
    }

    #[inline(never)]
    fn ddsp_vtimelocal_fail_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    pending!(
        ddsp_bogus_dsq_fail_select_cpu,
        ddsp_bogus_dsq_fail_exit,
        ddsp_vtimelocal_fail_select_cpu,
        ddsp_vtimelocal_fail_exit,
        => [LinuxSafe, XDP]
    );
};

/// `select_cpu_dfl.bpf.c:17` to `:34`, `select_cpu_dfl_enqueue`: the
/// `enqueue` operator takes the idle cpumask, stores true into the `.bss`
/// `saw_local` where `task_is_test(p)` (`!bpf_strncmp(p->comm, 9,
/// "select_cpu")`, the `.rodata` string of 11 bytes) holds and the CPU of
/// `p` stands idle, releases the mask and inserts `p` into `SCX_DSQ_GLOBAL`.
/// `select_cpu_dfl.c` states `select_cpu_dfl__load` as succeeding: the
/// kernel loads the program.
const _: () = {
    #[inline(always)]
    fn task_is_test(p: &kernel::TaskStruct) -> bool {
        bpf_strncmp(p.comm.as_ptr(), 9, b"select_cpu\0".as_ptr()).cast_signed()
            == 0
    }

    #[inline(never)]
    fn select_cpu_dfl_enqueue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        saw_local: &mut bool,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let enq_flags = load64(context, 8);
        let idle_mask = scx_bpf_get_idle_cpumask();
        if task_is_test(p)
            && (bpf_cpumask_test_cpu(
                u64::from(
                    low32(scx_bpf_task_cpu(p)).cast_signed().cast_unsigned(),
                ),
                &idle_mask,
            ) != 0)
        {
            *saw_local = true;
        }
        scx_bpf_put_idle_cpumask(idle_mask);
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
        0
    }

    pending!(select_cpu_dfl_enqueue => [LinuxSafe, XDP]);
};

/// `select_cpu_dispatch.bpf.c:15` to `:34`,
/// `select_cpu_dispatch_bad_dsq.bpf.c:17` to `:29` and
/// `select_cpu_dispatch_dbl_dsp.bpf.c:17` to `:30`:
/// `select_cpu_dispatch_select_cpu`, the `select_cpu` operator, which
/// inserts `p` into `SCX_DSQ_LOCAL` where `prev_cpu` or a picked CPU stands
/// idle (`goto dispatch`) and into `SCX_DSQ_GLOBAL` on `prev_cpu` otherwise;
/// `select_cpu_dispatch_bad_dsq_select_cpu`, which inserts `p` into the
/// bogus queue `0xcafef00d`; `select_cpu_dispatch_dbl_dsp_select_cpu`, which
/// inserts `p` into `SCX_DSQ_GLOBAL` twice, both returning `prev_cpu`; and
/// the `exit` operators of the last two, which run `UEI_RECORD(uei, ei)`.
/// `select_cpu_dispatch.c`, `select_cpu_dispatch_bad_dsq.c` and
/// `select_cpu_dispatch_dbl_dsp.c` state the loads as succeeding, the last
/// two with the run ejected (`SCX_EXIT_ERROR`): the kernel loads the five
/// programs.
const _: () = {
    #[inline(never)]
    fn select_cpu_dispatch_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        let mut dsq_id = SCX_DSQ_LOCAL;
        let mut cpu = prev_cpu;
        'dispatch: {
            if scx_bpf_test_and_clear_cpu_idle(i64::from(cpu).cast_unsigned())
                != 0
            {
                break 'dispatch;
            }
            cpu = low32(scx_bpf_pick_idle_cpu(kernel_pointer(p.cpus_ptr), 0))
                .cast_signed();
            if cpu >= 0 {
                break 'dispatch;
            }
            dsq_id = SCX_DSQ_GLOBAL;
            cpu = prev_cpu;
        }
        scx_bpf_dsq_insert(p, dsq_id, SCX_SLICE_DFL, 0);
        i64::from(cpu).cast_unsigned()
    }

    #[inline(never)]
    fn select_cpu_dispatch_bad_dsq_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        scx_bpf_dsq_insert(p, 0xcafef00d, SCX_SLICE_DFL, 0);
        i64::from(prev_cpu).cast_unsigned()
    }

    #[inline(never)]
    fn select_cpu_dispatch_bad_dsq_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    #[inline(never)]
    fn select_cpu_dispatch_dbl_dsp_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, 0);
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, 0);
        i64::from(prev_cpu).cast_unsigned()
    }

    #[inline(never)]
    fn select_cpu_dispatch_dbl_dsp_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    pending!(
        select_cpu_dispatch_select_cpu,
        select_cpu_dispatch_bad_dsq_select_cpu,
        select_cpu_dispatch_bad_dsq_exit,
        select_cpu_dispatch_dbl_dsp_select_cpu,
        select_cpu_dispatch_dbl_dsp_exit,
        => [LinuxSafe, XDP]
    );
};

/// `create_dsq.bpf.c:13` to `:50`: `create_dsq_exit_task`, the `exit_task`
/// operator, which destroys the queue `p->pid`; `create_dsq_init_task`, the
/// sleepable `init_task` operator, which creates the queue `p->pid` on any
/// node, raises `scx_bpf_error("Failed to create DSQ for %s[%d]", p->comm,
/// p->pid)` at an error and returns the error; and `create_dsq_init`, the
/// sleepable `init` operator, which creates the queues 0 to 1023 through
/// `bpf_for(i, 0, 1024)`, returning 0 past `scx_bpf_error("Failed to create
/// DSQ %d", i)` at the first error, and destroys them through a second
/// `bpf_for`. `create_dsq.c` states `create_dsq__load(skel)` as succeeding:
/// the kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn create_dsq_exit_task(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        scx_bpf_destroy_dsq(i64::from(p.pid).cast_unsigned());
        0
    }

    #[inline(never)]
    fn create_dsq_init_task(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let err = low32(scx_bpf_create_dsq(
            i64::from(p.pid).cast_unsigned(),
            (-1_i64).cast_unsigned(),
        ))
        .cast_signed();
        if err != 0 {
            let fmt =
                *b"create_dsq.bpf.c:26: Failed to create DSQ for %s[%d]\0";
            let param: [u64; 2] =
                [address(p.comm.as_ptr()), i64::from(p.pid).cast_unsigned()];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
        }
        i64::from(err).cast_unsigned()
    }

    #[inline(never)]
    fn create_dsq_init(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let mut first = MaybeUninit::<u64>::uninit();
        let first = first.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(first, 0, 1024);
        loop {
            let t = bpf_iter_num_next(first);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0));
            if !(0..1024).contains(&i) {
                break;
            }
            let err = low32(scx_bpf_create_dsq(
                u64::from(i),
                (-1_i64).cast_unsigned(),
            ))
            .cast_signed();
            if err != 0 {
                let fmt = *b"create_dsq.bpf.c:40: Failed to create DSQ %d\0";
                let param: [u64; 1] = [u64::from(i)];
                scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 8);
                bpf_iter_num_destroy(first);
                return 0;
            }
        }
        bpf_iter_num_destroy(first);
        let mut second = MaybeUninit::<u64>::uninit();
        let second = second.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(second, 0, 1024);
        loop {
            let t = bpf_iter_num_next(second);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0));
            if !(0..1024).contains(&i) {
                break;
            }
            scx_bpf_destroy_dsq(u64::from(i));
        }
        bpf_iter_num_destroy(second);
        0
    }

    pending!(
        create_dsq_exit_task,
        create_dsq_init_task,
        create_dsq_init,
        => [LinuxSafe, XDP]
    );
};

/// `cyclic_kick_wait.bpf.c:22` to `:60`: `cyclic_kick_wait_enqueue`, the
/// `enqueue` operator, which adds 1 to the `.bss` `nr_enqueues`, inserts a
/// kernel thread (`p->flags & PF_KTHREAD`, `0x00200000`) into
/// `SCX_DSQ_LOCAL` with `SCX_SLICE_INF` and `SCX_ENQ_PREEMPT`, inserts any
/// other task into `SCX_DSQ_GLOBAL` and kicks with `SCX_KICK_WAIT` the CPU
/// `target_cpu(this_cpu)` names (the cycle `test_cpu_a` to `test_cpu_b` to
/// `test_cpu_c` to `test_cpu_a`, the `.rodata` values the runner writes from
/// the CPUs it finds), adding 1 to `nr_wait_kicks`; and
/// `cyclic_kick_wait_exit`, which runs `UEI_RECORD(uei, ei)`.
/// `cyclic_kick_wait.c` states `cyclic_kick_wait__load(skel)` as
/// succeeding: the kernel loads the two programs. `cyclic_kick_wait_enqueue`
/// takes the 2 arguments of `enqueue` (`struct task_struct *p`, `u64
/// enq_flags`) as its context.
const _: () = {
    #[inline(always)]
    fn target_cpu(
        cpu: i32,
        test_cpu_a: i32,
        test_cpu_b: i32,
        test_cpu_c: i32,
    ) -> i32 {
        if cpu == test_cpu_a {
            return test_cpu_b;
        }
        if cpu == test_cpu_b {
            return test_cpu_c;
        }
        if cpu == test_cpu_c {
            return test_cpu_a;
        }
        -1
    }

    #[inline(never)]
    fn cyclic_kick_wait_enqueue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        nr_enqueues: &mut u64,
        nr_wait_kicks: &mut u64,
        test_cpu_a: i32,
        test_cpu_b: i32,
        test_cpu_c: i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let enq_flags = load64(context, 8);
        let this_cpu = low32(bpf_get_smp_processor_id()).cast_signed();
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicU64::from_ptr(ptr::from_mut(nr_enqueues)) }
            .fetch_add(1, Relaxed);
        if p.flags & 0x00200000 != 0 {
            scx_bpf_dsq_insert(
                p,
                SCX_DSQ_LOCAL,
                SCX_SLICE_INF,
                enq_flags | SCX_ENQ_PREEMPT,
            );
            return 0;
        }
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
        let tgt = target_cpu(this_cpu, test_cpu_a, test_cpu_b, test_cpu_c);
        if tgt < 0 || tgt == this_cpu {
            return 0;
        }
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicU64::from_ptr(ptr::from_mut(nr_wait_kicks)) }
            .fetch_add(1, Relaxed);
        scx_bpf_kick_cpu(i64::from(tgt).cast_unsigned(), SCX_KICK_WAIT);
        0
    }

    #[inline(never)]
    fn cyclic_kick_wait_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    pending!(
        cyclic_kick_wait_enqueue,
        cyclic_kick_wait_exit,
        => [LinuxSafe, XDP]
    );
};

/// `dsp_local_on.bpf.c:19` to `:58`: `dsp_local_on_select_cpu`, which
/// returns `prev_cpu`; `dsp_local_on_enqueue`, which pushes `p->pid` into the
/// `BPF_MAP_TYPE_QUEUE` `queue` (8192 `s32` values), raising
/// `scx_bpf_error("Failed to enqueue %s[%d]", p->comm, p->pid)` where the
/// push fails; `dsp_local_on_dispatch`, which pops a pid, takes its task
/// through `bpf_task_from_pid`, picks `bpf_get_prandom_u32() % nr_cpus`
/// (the `.rodata` value the runner writes from `libbpf_num_possible_cpus`)
/// where the task may run on every CPU and `is_migration_disabled(p)` stays
/// false and the CPU of the task otherwise, inserts it into `SCX_DSQ_LOCAL_ON
/// | target` and releases it; and `dsp_local_on_exit`, which runs
/// `UEI_RECORD(uei, ei)`. `dsp_local_on.c` states `dsp_local_on__load(skel)`
/// as succeeding: the kernel loads the four programs.
const _: () = {
    static QUEUE: BpfMap = BpfMap::new(BPF_MAP_TYPE_QUEUE, 0, 4, 8192, 0);

    #[inline(never)]
    fn dsp_local_on_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        i64::from(prev_cpu).cast_unsigned()
    }

    #[inline(never)]
    fn dsp_local_on_enqueue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let queue = &raw const QUEUE;
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let pid = p.pid;
        if bpf_map_push_elem(queue, (&raw const pid).cast(), 0).cast_signed()
            != 0
        {
            let fmt = *b"dsp_local_on.bpf.c:31: Failed to enqueue %s[%d]\0";
            let param: [u64; 2] =
                [address(p.comm.as_ptr()), i64::from(p.pid).cast_unsigned()];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
        }
        0
    }

    #[inline(never)]
    fn dsp_local_on_dispatch(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        nr_cpus: i32,
        config_preempt_rcu: bool,
    ) -> u64 {
        let queue = &raw const QUEUE;
        let mut pid: i32 = 0;
        if bpf_map_pop_elem(queue, (&raw mut pid).cast()).cast_signed() != 0 {
            return 0;
        }
        let Some(p) = bpf_task_from_pid(i64::from(pid).cast_unsigned()) else {
            return 0;
        };
        let task: &kernel::TaskStruct = &p;
        let target = if task.nr_cpus_allowed == nr_cpus
            && !is_migration_disabled(task, config_preempt_rcu)
        {
            mod32(low32(bpf_get_prandom_u32()), nr_cpus.cast_unsigned())
                .cast_signed()
        } else {
            low32(scx_bpf_task_cpu(task)).cast_signed()
        };
        scx_bpf_dsq_insert(
            task,
            SCX_DSQ_LOCAL_ON | i64::from(target).cast_unsigned(),
            SCX_SLICE_DFL,
            0,
        );
        bpf_task_release(p);
        0
    }

    #[inline(never)]
    fn dsp_local_on_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    holds!(dsp_local_on_select_cpu => [LinuxSafe, XDP]);
    pending!(
        dsp_local_on_enqueue,
        dsp_local_on_dispatch,
        dsp_local_on_exit,
        => [LinuxSafe, XDP]
    );
};

/// `hotplug.bpf.c:15` to `:45` with `hotplug_test.h`: `hotplug_exit`, the
/// `exit` operator of both maps, which runs `UEI_RECORD(uei, ei)`; and the
/// sleepable `cpu_online` and `cpu_offline` operators `hotplug_cpu_online`
/// and `hotplug_cpu_offline`, which run `exit_from_hotplug(cpu, onlining)`:
/// the queue 0 created, then `scx_bpf_exit(code, "hotplug event detected (%d
/// going %s)", cpu, onlining ? "online" : "offline")` with `code`
/// `SCX_ECODE_ACT_RESTART | HOTPLUG_EXIT_RSN` (`1 << 0`), `| HOTPLUG_ONLINING`
/// (`1 << 1`) for an online CPU, the two strings in `.rodata`. `hotplug.c`
/// states `hotplug__load(skel)` as succeeding and loads the object a second
/// time through `SCX_OPS_OPEN` and `SCX_OPS_LOAD`, which sets `uei_dump_len`
/// to 32768 and resizes `uei_dump` to it: the kernel loads the three programs
/// in both loads. The second load reads as `hotplug_exit_ops_load`, the two
/// other operators reading the same in both loads.
const _: () = {
    #[inline(always)]
    fn exit_from_hotplug(cpu: i32, onlining: bool) {
        scx_bpf_create_dsq(0, (-1_i64).cast_unsigned());
        let mut code = (SCX_ECODE_ACT_RESTART | (1 << 0)).cast_signed();
        if onlining {
            code |= 1 << 1;
        }
        let fmt = *b"hotplug event detected (%d going %s)\0";
        let going = if onlining {
            address(b"online\0".as_ptr())
        } else {
            address(b"offline\0".as_ptr())
        };
        let param: [u64; 2] = [i64::from(cpu).cast_unsigned(), going];
        scx_bpf_exit_bstr(
            code.cast_unsigned(),
            fmt.as_ptr(),
            param.as_ptr(),
            16,
        );
    }

    #[inline(never)]
    fn hotplug_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    #[inline(never)]
    fn hotplug_exit_ops_load(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 32768],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 32768, ei);
        0
    }

    #[inline(never)]
    fn hotplug_cpu_online(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let cpu =
            low32(load32(ptr::from_ref(context).cast::<u8>(), 0)).cast_signed();
        exit_from_hotplug(cpu, true);
        0
    }

    #[inline(never)]
    fn hotplug_cpu_offline(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let cpu =
            low32(load32(ptr::from_ref(context).cast::<u8>(), 0)).cast_signed();
        exit_from_hotplug(cpu, false);
        0
    }

    pending!(
        hotplug_exit,
        hotplug_exit_ops_load,
        hotplug_cpu_online,
        hotplug_cpu_offline,
        => [LinuxSafe, XDP]
    );
};

/// `init_enable_count.bpf.c:18` to `:44`: `cnt_init_task`, the sleepable
/// `init_task` operator, which adds 1 to the `.bss` `init_task_cnt` and to
/// `init_fork_cnt` or `init_transition_cnt` as `args->fork` holds, returning
/// 0; and `cnt_exit_task`, `cnt_enable` and `cnt_disable`, which add 1 to
/// `exit_task_cnt`, `enable_cnt` and `disable_cnt`. `init_enable_count.c`
/// states `init_enable_count__load(skel)` as succeeding: the kernel loads the
/// four programs.
const _: () = {
    #[inline(never)]
    fn cnt_init_task(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        init_task_cnt: &mut u64,
        init_fork_cnt: &mut u64,
        init_transition_cnt: &mut u64,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        // SAFETY: the 8 bytes at 8 of the context hold the non-null
        // `ScxInitTaskArgs` the kernel passes to the operation.
        let args: &ScxInitTaskArgs = unsafe {
            &*ptr::with_exposed_provenance::<ScxInitTaskArgs>(offset(load64(
                context, 8,
            )))
        };
        add_one(init_task_cnt);
        if args.fork {
            add_one(init_fork_cnt);
        } else {
            add_one(init_transition_cnt);
        }
        0
    }

    #[inline(never)]
    fn cnt_exit_task(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        exit_task_cnt: &mut u64,
    ) -> u64 {
        add_one(exit_task_cnt);
        0
    }

    #[inline(never)]
    fn cnt_enable(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        enable_cnt: &mut u64,
    ) -> u64 {
        add_one(enable_cnt);
        0
    }

    #[inline(never)]
    fn cnt_disable(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        disable_cnt: &mut u64,
    ) -> u64 {
        add_one(disable_cnt);
        0
    }

    holds!(cnt_exit_task, cnt_enable, cnt_disable => [LinuxSafe, XDP]);
    pending!(cnt_init_task => [LinuxSafe, XDP]);
};

/// `nohz_tick.bpf.c:19` to `:54`: `nohz_tick_select_cpu`, which returns
/// `prev_cpu`; `nohz_tick_enqueue`, which inserts `p` into `SCX_DSQ_GLOBAL`
/// with the slice 1000000 while the `.bss` `finite_phase` holds and
/// `SCX_SLICE_INF` otherwise and kicks `test_cpu` (the `.rodata` value the
/// runner writes from the CPU it picks) with `SCX_KICK_IDLE` on
/// `SCX_ENQ_LAST`; `nohz_tick_running` and `nohz_tick_tick`, which add 1 to
/// `nr_finite_running`, `nr_inf_running` or `nr_finite_ticks` on `test_cpu`;
/// and `nohz_tick_exit`, which runs `UEI_RECORD(uei, ei)`. `nohz_tick.c`
/// states `nohz_tick__load(ctx->skel)` as succeeding: the kernel loads the
/// five programs.
const _: () = {
    #[inline(never)]
    fn nohz_tick_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        i64::from(prev_cpu).cast_unsigned()
    }

    #[inline(never)]
    fn nohz_tick_enqueue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        finite_phase: &bool,
        test_cpu: i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let enq_flags = load64(context, 8);
        let slice = if *finite_phase {
            1000000
        } else {
            SCX_SLICE_INF
        };
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, slice, enq_flags);
        if enq_flags & SCX_ENQ_LAST != 0 {
            scx_bpf_kick_cpu(
                i64::from(test_cpu).cast_unsigned(),
                SCX_KICK_IDLE,
            );
        }
        0
    }

    #[inline(never)]
    fn nohz_tick_running(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        finite_phase: &bool,
        nr_finite_running: &mut u64,
        nr_inf_running: &mut u64,
        test_cpu: i32,
    ) -> u64 {
        if low32(bpf_get_smp_processor_id()).cast_signed() != test_cpu {
            return 0;
        }
        let counter = if *finite_phase {
            nr_finite_running
        } else {
            nr_inf_running
        };
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicU64::from_ptr(ptr::from_mut(counter)) }
            .fetch_add(1, Relaxed);
        0
    }

    #[inline(never)]
    fn nohz_tick_tick(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        finite_phase: &bool,
        nr_finite_ticks: &mut u64,
        test_cpu: i32,
    ) -> u64 {
        if low32(bpf_get_smp_processor_id()).cast_signed() == test_cpu
            && *finite_phase
        {
            // SAFETY: the atomic adds to the 8 bytes of the global.
            unsafe { AtomicU64::from_ptr(ptr::from_mut(nr_finite_ticks)) }
                .fetch_add(1, Relaxed);
        }
        0
    }

    #[inline(never)]
    fn nohz_tick_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    holds!(nohz_tick_tick => [LinuxSafe, XDP]);
    holds!(nohz_tick_select_cpu => [LinuxSafe, XDP]);
    pending!(
        nohz_tick_enqueue,
        nohz_tick_running,
        nohz_tick_exit,
        => [LinuxSafe, XDP]
    );
};

/// `dequeue_iter.bpf.c:22` to `:61`: `dequeue_iter_init`, the sleepable
/// `init` operator, which returns the answer of creating the queue
/// `TEST_DSQ_ID` (1000); `dequeue_iter_select_cpu`, which returns
/// `prev_cpu`; `dequeue_iter_enqueue`, which inserts `p` into the queue;
/// `dequeue_iter_dispatch`, which moves its first task to the local queue;
/// `dequeue_iter_dequeue`, which walks the queue through
/// `bpf_iter_scx_dsq_new` and `bpf_iter_scx_dsq_next` where the iterator
/// starts, destroys it and adds 1 to the `.bss` `dq_count`; and
/// `dequeue_iter_exit`, which runs `UEI_RECORD(uei, ei)` and destroys the
/// queue. `dequeue_iter.c` states `dequeue_iter__load(skel)` as succeeding:
/// the kernel loads the six programs.
const _: () = {
    #[inline(never)]
    fn dequeue_iter_init(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        i64::from(
            low32(scx_bpf_create_dsq(1000, (-1_i64).cast_unsigned()))
                .cast_signed(),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn dequeue_iter_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        i64::from(prev_cpu).cast_unsigned()
    }

    #[inline(never)]
    fn dequeue_iter_enqueue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let enq_flags = load64(context, 8);
        scx_bpf_dsq_insert(p, 1000, SCX_SLICE_DFL, enq_flags);
        0
    }

    #[inline(never)]
    fn dequeue_iter_dispatch(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        scx_bpf_dsq_move_to_local(1000, 0);
        0
    }

    #[inline(never)]
    fn dequeue_iter_dequeue(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        dq_count: &mut u64,
    ) -> u64 {
        let mut it = MaybeUninit::<[u64; 6]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        if low32(bpf_iter_scx_dsq_new(it, 1000, 0)).cast_signed() == 0 {
            while !bpf_iter_scx_dsq_next(it).is_null() {}
        }
        bpf_iter_scx_dsq_destroy(it);
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicU64::from_ptr(ptr::from_mut(dq_count)) }
            .fetch_add(1, Relaxed);
        0
    }

    #[inline(never)]
    fn dequeue_iter_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        scx_bpf_destroy_dsq(1000);
        0
    }

    holds!(dequeue_iter_select_cpu => [LinuxSafe, XDP]);
    pending!(
        dequeue_iter_init,
        dequeue_iter_enqueue,
        dequeue_iter_dispatch,
        dequeue_iter_dequeue,
        dequeue_iter_exit,
        => [LinuxSafe, XDP]
    );
};

/// `exit.bpf.c:13` to `:73` with `exit_test.h`: `exit_select_cpu`,
/// `exit_enqueue`, `exit_dispatch`, `exit_enable`, `exit_init_task` and the
/// sleepable `exit_init`, each of which runs `EXIT_CLEANLY()`
/// (`scx_bpf_exit(exit_point, "%d", exit_point)`) where the `.rodata`
/// `exit_point` names it (`EXIT_SELECT_CPU` 0 to `EXIT_INIT` 5) and then
/// does its work: the default CPU selection, the insertion into the queue
/// `DSQ_ID` (0), the move from it, nothing, 0, and the answer of creating
/// the queue; and `exit_exit`, which runs `UEI_RECORD(uei, ei)`. `exit.c`
/// loads the object once per `exit_point` from 0 to 5 (`skel->rodata->
/// exit_point = tc`) and states each `exit__load(skel)` as succeeding: the
/// kernel loads the seven programs in each of the six loads, which read as
/// one expansion of `exit_object!` per value.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro exit_object($exit_point:literal, $enable:ident, $init_task:ident) {
        const _: () = {
            const EXIT_POINT: i32 = $exit_point;

            #[inline(always)]
            fn exit_cleanly() {
                let fmt = *b"%d\0";
                let param: [u64; 1] = [i64::from(EXIT_POINT).cast_unsigned()];
                scx_bpf_exit_bstr(
                    i64::from(EXIT_POINT).cast_unsigned(),
                    fmt.as_ptr(),
                    param.as_ptr(),
                    8,
                );
            }

            #[inline(never)]
            fn exit_select_cpu(
                context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
            ) -> u64 {
                let context = ptr::from_ref(context).cast::<u8>();
                let p = task_argument(context, 0);
                let prev_cpu = low32(load32(context, 8)).cast_signed();
                let wake_flags = load64(context, 16);
                let mut found = false;
                if EXIT_POINT == 0 {
                    exit_cleanly();
                }
                i64::from(
                    low32(scx_bpf_select_cpu_dfl(
                        p,
                        i64::from(prev_cpu).cast_unsigned(),
                        wake_flags,
                        &raw mut found,
                    ))
                    .cast_signed(),
                )
                .cast_unsigned()
            }

            #[inline(never)]
            fn exit_enqueue(
                context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
            ) -> u64 {
                let context = ptr::from_ref(context).cast::<u8>();
                let p = task_argument(context, 0);
                let enq_flags = load64(context, 8);
                if EXIT_POINT == 1 {
                    exit_cleanly();
                }
                scx_bpf_dsq_insert(p, 0, SCX_SLICE_DFL, enq_flags);
                0
            }

            #[inline(never)]
            fn exit_dispatch(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
            ) -> u64 {
                if EXIT_POINT == 2 {
                    exit_cleanly();
                }
                scx_bpf_dsq_move_to_local(0, 0);
                0
            }

            #[inline(never)]
            fn exit_enable(
                _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
            ) -> u64 {
                if EXIT_POINT == 3 {
                    exit_cleanly();
                }
                0
            }

            #[inline(never)]
            fn exit_init_task(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
            ) -> u64 {
                if EXIT_POINT == 4 {
                    exit_cleanly();
                }
                0
            }

            #[inline(never)]
            fn exit_exit(
                context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
                uei: &mut UserExitInfo,
                uei_dump: &mut [u8; 1],
            ) -> u64 {
                let ei = trusted_argument::<ScxExitInfo>(
                    ptr::from_ref(context).cast::<u8>(),
                    0,
                )
                .get();
                uei_record(uei, uei_dump, 0, ei);
                0
            }

            #[inline(never)]
            fn exit_init(
                _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
            ) -> u64 {
                sleepable();
                if EXIT_POINT == 5 {
                    exit_cleanly();
                }
                i64::from(
                    low32(scx_bpf_create_dsq(0, (-1_i64).cast_unsigned()))
                        .cast_signed(),
                )
                .cast_unsigned()
            }

    $enable!(exit_enable => [LinuxSafe, XDP]);
    $init_task!(exit_init_task => [LinuxSafe, XDP]);
            pending!(
                exit_select_cpu,
                exit_enqueue,
                exit_dispatch,
                exit_exit,
                exit_init,
                => [LinuxSafe, XDP]
            );
        };
    }

    exit_object!(0, holds, holds);
    exit_object!(1, holds, holds);
    exit_object!(2, holds, holds);
    exit_object!(3, pending, holds);
    exit_object!(4, holds, pending);
    exit_object!(5, holds, holds);
};

/// `select_cpu_dfl_nodispatch.bpf.c:19` to `:81`:
/// `select_cpu_dfl_nodispatch_select_cpu`, which looks up the `struct
/// task_ctx` (`force_local`, 1 byte at 0) of `p` in the
/// `BPF_MAP_TYPE_TASK_STORAGE` `task_ctx_stor`, returns `-ESRCH` (-3) past
/// `scx_bpf_error("task_ctx lookup failed")` where it lacks one, and returns
/// the default CPU selection with `&tctx->force_local` as `is_idle`;
/// `select_cpu_dfl_nodispatch_enqueue`, which inserts `p` into
/// `SCX_DSQ_LOCAL` where `force_local` holds, clearing it and storing true
/// into the `.bss` `saw_local`, and into `SCX_DSQ_GLOBAL` otherwise; and
/// `select_cpu_dfl_nodispatch_init_task`, which creates the storage
/// (`BPF_LOCAL_STORAGE_GET_F_CREATE`) and returns 0, or `-ENOMEM` (-12).
/// `select_cpu_dfl_nodispatch.c` states the load as succeeding: the kernel
/// loads the three programs.
const _: () = {
    static TASK_CTX_STOR: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 1, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn select_cpu_dfl_nodispatch_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        let wake_flags = load64(context, 16);
        let tctx = bpf_task_storage_get(task_ctx_stor, p, ptr::null_mut(), 0);
        if tctx.is_null() {
            let fmt = *b"select_cpu_dfl_nodispatch.bpf.c:42: task_ctx lookup \
                         failed\0";
            let param: [u64; 1] = [0];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 8);
            return (-3_i64).cast_unsigned();
        }
        let cpu = low32(scx_bpf_select_cpu_dfl(
            p,
            i64::from(prev_cpu).cast_unsigned(),
            wake_flags,
            tctx.cast(),
        ))
        .cast_signed();
        i64::from(cpu).cast_unsigned()
    }

    #[inline(never)]
    fn select_cpu_dfl_nodispatch_enqueue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        saw_local: &mut bool,
    ) -> u64 {
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let enq_flags = load64(context, 8);
        let mut dsq_id = SCX_DSQ_GLOBAL;
        let tctx = bpf_task_storage_get(task_ctx_stor, p, ptr::null_mut(), 0);
        if tctx.is_null() {
            let fmt = *b"select_cpu_dfl_nodispatch.bpf.c:60: task_ctx lookup \
                         failed\0";
            let param: [u64; 1] = [0];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 8);
            return 0;
        }
        if load8(tctx, 0) != 0 {
            dsq_id = SCX_DSQ_LOCAL;
            store8(tctx, 0, 0);
            *saw_local = true;
        }
        scx_bpf_dsq_insert(p, dsq_id, SCX_SLICE_DFL, enq_flags);
        0
    }

    #[inline(never)]
    fn select_cpu_dfl_nodispatch_init_task(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        if bpf_task_storage_get(task_ctx_stor, p, ptr::null_mut(), 1).is_null()
        {
            return (-12_i64).cast_unsigned();
        }
        0
    }

    pending!(
        select_cpu_dfl_nodispatch_select_cpu,
        select_cpu_dfl_nodispatch_enqueue,
        select_cpu_dfl_nodispatch_init_task,
        => [LinuxSafe, XDP]
    );
};

/// `select_cpu_vtime.bpf.c:17` to `:82`: `select_cpu_vtime_select_cpu`,
/// which picks an idle CPU of `p->cpus_ptr` (`goto ddsp`) or claims
/// `prev_cpu` and inserts `p` into the queue `VTIME_DSQ` (0) at
/// `task_vtime(p)`, the vtime of `p` raised to `vtime_now - SCX_SLICE_DFL`;
/// `select_cpu_vtime_dispatch`, which stores true into the `.bss`
/// `consumed` where it moves a task from the queue;
/// `select_cpu_vtime_running`, which raises the `static` `.bss` `vtime_now`
/// to the vtime of `p`; `select_cpu_vtime_stopping`, which adds
/// `scale_by_task_weight_inverse(p, SCX_SLICE_DFL - p->scx.slice)` to the
/// vtime of `p` through `scx_bpf_task_set_dsq_vtime`;
/// `select_cpu_vtime_enable`, which sets it to `vtime_now`; and the sleepable
/// `select_cpu_vtime_init`, which returns the answer of creating the queue.
/// `select_cpu_vtime.c` states `select_cpu_vtime__load(skel)` as
/// succeeding: the kernel loads the six programs.
const _: () = {
    #[inline(always)]
    fn vtime_before(a: u64, b: u64) -> bool {
        a.wrapping_sub(b).cast_signed() < 0
    }

    #[inline(always)]
    fn task_vtime(p: &kernel::TaskStruct, vtime_now: u64) -> u64 {
        let vtime = p.scx.dsq_vtime;
        if vtime_before(vtime, vtime_now.wrapping_sub(SCX_SLICE_DFL)) {
            vtime_now.wrapping_sub(SCX_SLICE_DFL)
        } else {
            vtime
        }
    }

    #[inline(never)]
    fn select_cpu_vtime_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        vtime_now: &u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        let mut cpu =
            low32(scx_bpf_pick_idle_cpu(kernel_pointer(p.cpus_ptr), 0))
                .cast_signed();
        'ddsp: {
            if cpu >= 0 {
                break 'ddsp;
            }
            cpu = prev_cpu;
            scx_bpf_test_and_clear_cpu_idle(i64::from(cpu).cast_unsigned());
        }
        scx_bpf_dsq_insert_vtime(
            p,
            0,
            SCX_SLICE_DFL,
            task_vtime(p, *vtime_now),
            0,
        );
        i64::from(cpu).cast_unsigned()
    }

    #[inline(never)]
    fn select_cpu_vtime_dispatch(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        consumed: &mut bool,
    ) -> u64 {
        if scx_bpf_dsq_move_to_local(0, 0) != 0 {
            *consumed = true;
        }
        0
    }

    #[inline(never)]
    fn select_cpu_vtime_running(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        vtime_now: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        if vtime_before(*vtime_now, p.scx.dsq_vtime) {
            *vtime_now = p.scx.dsq_vtime;
        }
        0
    }

    #[inline(never)]
    fn select_cpu_vtime_stopping(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let delta = scale_by_task_weight_inverse(
            p,
            SCX_SLICE_DFL.wrapping_sub(p.scx.slice),
        );
        scx_bpf_task_set_dsq_vtime(p, p.scx.dsq_vtime.wrapping_add(delta));
        0
    }

    #[inline(never)]
    fn select_cpu_vtime_enable(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        vtime_now: &u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        scx_bpf_task_set_dsq_vtime(p, *vtime_now);
        0
    }

    #[inline(never)]
    fn select_cpu_vtime_init(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        i64::from(
            low32(scx_bpf_create_dsq(0, (-1_i64).cast_unsigned()))
                .cast_signed(),
        )
        .cast_unsigned()
    }

    pending!(
        select_cpu_vtime_select_cpu,
        select_cpu_vtime_dispatch,
        select_cpu_vtime_running,
        select_cpu_vtime_stopping,
        select_cpu_vtime_enable,
        select_cpu_vtime_init,
        => [LinuxSafe, XDP]
    );
};

/// `enq_select_cpu.bpf.c:14` to `:65`: `enq_select_cpu_select_cpu`, which
/// returns `prev_cpu`; `enq_select_cpu_enqueue`, which runs the default CPU
/// selection from the CPU of `p` and inserts `p` into `SCX_DSQ_LOCAL_ON |
/// cpu` where the CPU stands idle and into `SCX_DSQ_GLOBAL` otherwise;
/// `enq_select_cpu_exit`, which runs `UEI_RECORD(uei, ei)`; and
/// `select_cpu_from_user`, a `syscall` program that takes the task of
/// `input->pid` (`struct task_cpu_arg`, `pid` at 0), returning `-EINVAL`
/// (-22) where it lacks one, runs the default CPU selection inside an RCU
/// read region, answering `-EBUSY` (-16) for a busy CPU, and releases the
/// task. `enq_select_cpu.c` states `enq_select_cpu__load(skel)` as
/// succeeding and runs `select_cpu_from_user` through
/// `bpf_prog_test_run_opts`: the kernel loads the four programs.
const _: () = {
    #[inline(never)]
    fn enq_select_cpu_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        i64::from(prev_cpu).cast_unsigned()
    }

    #[inline(never)]
    fn enq_select_cpu_enqueue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let enq_flags = load64(context, 8);
        let prev_cpu = low32(scx_bpf_task_cpu(p)).cast_signed();
        let mut found = false;
        let cpu = low32(scx_bpf_select_cpu_dfl(
            p,
            i64::from(prev_cpu).cast_unsigned(),
            0,
            &raw mut found,
        ))
        .cast_signed();
        if found {
            scx_bpf_dsq_insert(
                p,
                SCX_DSQ_LOCAL_ON | i64::from(cpu).cast_unsigned(),
                SCX_SLICE_DFL,
                enq_flags,
            );
            return 0;
        }
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
        0
    }

    #[inline(never)]
    fn enq_select_cpu_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    #[inline(never)]
    fn select_cpu_from_user(input: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let Some(p) = bpf_task_from_pid(
            i64::from(
                low32(load32(ptr::from_ref(input).cast::<u8>(), 0))
                    .cast_signed(),
            )
            .cast_unsigned(),
        ) else {
            return (-22_i64).cast_unsigned();
        };
        let mut found = false;
        bpf_rcu_read_lock();
        let mut cpu = low32(scx_bpf_select_cpu_dfl(
            &p,
            i64::from(low32(bpf_get_smp_processor_id()).cast_signed())
                .cast_unsigned(),
            0,
            &raw mut found,
        ))
        .cast_signed();
        if !found {
            cpu = -16;
        }
        bpf_rcu_read_unlock();
        bpf_task_release(p);
        i64::from(cpu).cast_unsigned()
    }

    holds!(enq_select_cpu_select_cpu => [LinuxSafe, XDP]);
    pending!(
        enq_select_cpu_enqueue,
        enq_select_cpu_exit,
        select_cpu_from_user,
        => [LinuxSafe, XDP]
    );
};

/// `maximal.bpf.c:17` to `:135`: the operators of every member of `struct
/// sched_ext_ops` (`maximal_select_cpu`, which returns `prev_cpu`;
/// `maximal_enqueue`, which inserts `p` into the queue `DSQ_ID` (0);
/// `maximal_dispatch`, which moves a task from it; `maximal_yield` and
/// `maximal_core_sched_before`, which return false; `maximal_init_task`,
/// `maximal_cgroup_init` and `maximal_cgroup_prep_move`, which return 0;
/// the sleepable `maximal_init`, which returns the answer of creating the
/// queue; and the empty others) and `maximal_sched_switch`, a
/// `tp_btf/sched_switch` program returning 0. `maximal.c` and
/// `reload_loop.c` state `maximal__load(skel)` as succeeding and `maximal.c`
/// attaches `maximal_sched_switch`: the kernel loads the 29 programs.
const _: () = {
    #[inline(never)]
    fn maximal_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        i64::from(prev_cpu).cast_unsigned()
    }

    #[inline(never)]
    fn maximal_enqueue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let enq_flags = load64(context, 8);
        scx_bpf_dsq_insert(p, 0, SCX_SLICE_DFL, enq_flags);
        0
    }

    #[inline(never)]
    fn maximal_dequeue(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_dispatch(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        scx_bpf_dsq_move_to_local(0, 0);
        0
    }

    #[inline(never)]
    fn maximal_runnable(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_running(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_stopping(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_quiescent(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_yield(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_core_sched_before(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_set_weight(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_set_cpumask(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_update_idle(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_sched_switch(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_cpu_online(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_cpu_offline(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_init_task(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_enable(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_exit_task(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_disable(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_cgroup_init(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_cgroup_exit(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_cgroup_prep_move(
        _context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_cgroup_move(
        _context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_cgroup_cancel_move(
        _context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_cgroup_set_weight(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_cgroup_set_bandwidth(
        _context: &BpfRawTracepointArgs<4, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn maximal_init(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        i64::from(
            low32(scx_bpf_create_dsq(0, (-1_i64).cast_unsigned()))
                .cast_signed(),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn maximal_exit(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    holds!(
        maximal_dequeue,
        maximal_runnable,
        maximal_running,
        maximal_stopping,
        maximal_quiescent,
        maximal_yield,
        maximal_core_sched_before,
        maximal_set_weight,
        maximal_set_cpumask,
        maximal_update_idle,
        maximal_sched_switch,
        maximal_cpu_online,
        maximal_cpu_offline,
        maximal_init_task,
        maximal_enable,
        maximal_exit_task,
        maximal_disable,
        maximal_cgroup_init,
        maximal_cgroup_exit,
        maximal_cgroup_prep_move,
        maximal_cgroup_move,
        maximal_cgroup_cancel_move,
        maximal_cgroup_set_weight,
        maximal_cgroup_set_bandwidth,
        maximal_exit,
        => [LinuxSafe, XDP]
    );
    holds!(maximal_select_cpu => [LinuxSafe, XDP]);
    pending!(
        maximal_enqueue,
        maximal_dispatch,
        maximal_init,
        => [LinuxSafe, XDP]
    );
};

/// `numa.bpf.c:20` to `:115`: `numa_select_cpu`, which runs
/// `validate_local_idle_state()` (the current task of the running CPU,
/// taken through `scx_bpf_cpu_curr` inside an RCU read region and checked
/// against null, idle where `curr->flags & PF_IDLE` (`0x00000002`) holds;
/// the idle bit of the CPU in the idle cpumask of its node; and
/// `scx_bpf_error("running CPU %d should be marked as busy", cpu)` for a
/// busy CPU marked idle), picks an idle CPU of the node of the task, then
/// any CPU of it, with `__COMPAT_SCX_PICK_IDLE_IN_NODE` (the `.rodata` value
/// the runner sets to `SCX_PICK_IDLE_IN_NODE`), returns `prev_cpu` where
/// neither stands and the CPU of the task lies outside `p->cpus_ptr`, and
/// raises `scx_bpf_error("CPU %d should be in node %d", cpu, node)` for a
/// CPU of another node; `numa_enqueue` and `numa_dispatch`, which insert into
/// and move from the queue of the node; the sleepable `numa_init`, which
/// creates one queue per node through `bpf_for(node, 0,
/// __COMPAT_scx_bpf_nr_node_ids())`, the macro calling the kfunc again at
/// each bound check; and `numa_exit`, which runs `UEI_RECORD(uei, ei)`.
/// `numa.c` states `numa__load(skel)` as succeeding: the kernel loads the
/// five programs.
const _: () = {
    #[inline(always)]
    fn validate_local_idle_state() {
        let cpu = low32(bpf_get_smp_processor_id()).cast_signed();
        let node = low32(scx_bpf_cpu_node(i64::from(cpu).cast_unsigned()))
            .cast_signed();
        bpf_rcu_read_lock();
        let curr = scx_bpf_cpu_curr(i64::from(cpu).cast_unsigned());
        // SAFETY: the load reads `flags` of the task `scx_bpf_cpu_curr`
        // answers inside the RCU read region, past its null check.
        let curr_is_idle =
            !curr.is_null() && unsafe { &*curr }.flags & 0x00000002 != 0;
        bpf_rcu_read_unlock();
        let idle_cpumask =
            scx_bpf_get_idle_cpumask_node(i64::from(node).cast_unsigned());
        let cpu_is_idle =
            bpf_cpumask_test_cpu(u64::from(cpu.cast_unsigned()), &idle_cpumask)
                != 0;
        scx_bpf_put_cpumask(idle_cpumask);
        if !curr_is_idle && cpu_is_idle {
            let fmt =
                *b"numa.bpf.c:46: running CPU %d should be marked as busy\0";
            let param: [u64; 1] = [i64::from(cpu).cast_unsigned()];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 8);
        }
    }

    #[inline(never)]
    fn numa_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        let task_cpu = low32(scx_bpf_task_cpu(p)).cast_signed();
        let node = low32(scx_bpf_cpu_node(i64::from(task_cpu).cast_unsigned()))
            .cast_signed();
        validate_local_idle_state();
        let mut cpu = low32(scx_bpf_pick_idle_cpu_node(
            kernel_pointer(p.cpus_ptr),
            i64::from(node).cast_unsigned(),
            SCX_PICK_IDLE_IN_NODE,
        ))
        .cast_signed();
        if cpu < 0 {
            cpu = low32(scx_bpf_pick_any_cpu_node(
                kernel_pointer(p.cpus_ptr),
                i64::from(node).cast_unsigned(),
                SCX_PICK_IDLE_IN_NODE,
            ))
            .cast_signed();
        }
        if cpu < 0
            && !(bpf_cpumask_test_cpu(
                u64::from(task_cpu.cast_unsigned()),
                rcu_pointer::<kernel::Cpumask>(p.cpus_ptr).get(),
            ) != 0)
        {
            return i64::from(prev_cpu).cast_unsigned();
        }
        if low32(scx_bpf_cpu_node(i64::from(cpu).cast_unsigned())).cast_signed()
            != node
        {
            let fmt = *b"numa.bpf.c:80: CPU %d should be in node %d\0";
            let param: [u64; 2] = [
                i64::from(cpu).cast_unsigned(),
                i64::from(node).cast_unsigned(),
            ];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
        }
        i64::from(cpu).cast_unsigned()
    }

    #[inline(never)]
    fn numa_enqueue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let enq_flags = load64(context, 8);
        let node = low32(scx_bpf_cpu_node(
            i64::from(low32(scx_bpf_task_cpu(p)).cast_signed()).cast_unsigned(),
        ))
        .cast_signed();
        scx_bpf_dsq_insert(
            p,
            i64::from(node).cast_unsigned(),
            SCX_SLICE_DFL,
            enq_flags,
        );
        0
    }

    #[inline(never)]
    fn numa_dispatch(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let cpu = low32(load32(context, 0)).cast_signed();
        let node = low32(scx_bpf_cpu_node(i64::from(cpu).cast_unsigned()))
            .cast_signed();
        scx_bpf_dsq_move_to_local(i64::from(node).cast_unsigned(), 0);
        0
    }

    #[inline(never)]
    fn numa_init(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(
            it,
            0,
            i64::from(low32(scx_bpf_nr_node_ids()).cast_signed())
                .cast_unsigned(),
        );
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let node = low32(load32(t, 0)).cast_signed();
            if node < 0 || node.cast_unsigned() >= low32(scx_bpf_nr_node_ids())
            {
                break;
            }
            let err = low32(scx_bpf_create_dsq(
                i64::from(node).cast_unsigned(),
                i64::from(node).cast_unsigned(),
            ))
            .cast_signed();
            if err != 0 {
                bpf_iter_num_destroy(it);
                return i64::from(err).cast_unsigned();
            }
        }
        bpf_iter_num_destroy(it);
        0
    }

    #[inline(never)]
    fn numa_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    pending!(
        numa_select_cpu,
        numa_enqueue,
        numa_dispatch,
        numa_init,
        numa_exit,
        => [LinuxSafe, XDP]
    );
};

/// `allowed_cpus.bpf.c:15` to `:170`: the kptr `allowed_cpumask` (`struct
/// bpf_cpumask __kptr *`) of the private section `.data.PREF_CPUS`;
/// `allowed_cpus_select_cpu`, which runs `validate_local_idle_state()` (the
/// check of `numa.bpf.c` on the idle cpumask of the machine), returns
/// `-EINVAL` (-22) where `allowed_cpumask` stands null and otherwise picks an
/// idle CPU of it through `scx_bpf_select_cpu_and`, which it checks through
/// `validate_selected_cpu(p, cpu)` (the mask loaded again, the CPU in it and
/// in `p->cpus_ptr`, `scx_bpf_error` otherwise) and inserts `p` into
/// `SCX_DSQ_LOCAL` on, returning `prev_cpu` where none stands idle;
/// `allowed_cpus_enqueue`, which inserts `p` into `SCX_DSQ_GLOBAL` and kicks
/// an idle CPU of the mask with `SCX_KICK_IDLE`; the sleepable
/// `allowed_cpus_init`, which creates a cpumask (`-ENOMEM` -12 for null),
/// exchanges it into the kptr, releasing an answer it gets back, and sets the
/// first online CPU in the mask it loads inside an RCU read region;
/// `allowed_cpus_exit`, which runs `UEI_RECORD(uei, ei)`; and
/// `select_cpu_from_user`, a `syscall` program that runs
/// `scx_bpf_select_cpu_and` for the task of `input->pid` within its own
/// `cpus_ptr`. `allowed_cpus.c` states `allowed_cpus__load(skel)` as
/// succeeding and runs `select_cpu_from_user`: the kernel loads the five
/// programs.
const _: () = {
    #[inline(always)]
    fn validate_local_idle_state() {
        let cpu = low32(bpf_get_smp_processor_id()).cast_signed();
        bpf_rcu_read_lock();
        let curr = scx_bpf_cpu_curr(i64::from(cpu).cast_unsigned());
        // SAFETY: the load reads `flags` of the task `scx_bpf_cpu_curr`
        // answers inside the RCU read region, past its null check.
        let curr_is_idle =
            !curr.is_null() && unsafe { &*curr }.flags & 0x00000002 != 0;
        bpf_rcu_read_unlock();
        let idle = scx_bpf_get_idle_cpumask();
        let cpu_is_idle =
            bpf_cpumask_test_cpu(u64::from(cpu.cast_unsigned()), &idle) != 0;
        scx_bpf_put_idle_cpumask(idle);
        if !curr_is_idle && cpu_is_idle {
            let fmt = *b"allowed_cpus.bpf.c:40: running CPU %d should be \
                         marked as busy\0";
            let param: [u64; 1] = [i64::from(cpu).cast_unsigned()];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 8);
        }
    }

    #[inline(always)]
    fn validate_selected_cpu(
        p: &kernel::TaskStruct,
        cpu: i32,
        pref_cpus: &mut Kptr<kernel::BpfCpumask>,
    ) {
        let allowed = load_kptr(ptr::from_ref(pref_cpus).cast(), 0);
        if allowed.is_null() {
            let fmt = *b"allowed_cpus.bpf.c:49: allowed domain not \
                         initialized\0";
            let param: [u64; 1] = [0];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 8);
            return;
        }
        let param: [u64; 3] = [
            i64::from(cpu).cast_unsigned(),
            i64::from(p.pid).cast_unsigned(),
            address(p.comm.as_ptr()),
        ];
        if !(bpf_cpumask_test_cpu(
            u64::from(cpu.cast_unsigned()),
            kernel_object(allowed.cast()),
        ) != 0)
        {
            let fmt = *b"allowed_cpus.bpf.c:54: CPU %d not in the allowed \
                         domain for %d (%s)\0";
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 24);
        }
        if !(bpf_cpumask_test_cpu(
            u64::from(cpu.cast_unsigned()),
            rcu_pointer::<kernel::Cpumask>(p.cpus_ptr).get(),
        ) != 0)
        {
            let fmt = *b"allowed_cpus.bpf.c:58: CPU %d not in the affinity \
                         mask for %d (%s)\0";
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 24);
        }
    }

    #[inline(never)]
    fn allowed_cpus_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        pref_cpus: &mut Kptr<kernel::BpfCpumask>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        let wake_flags = load64(context, 16);
        validate_local_idle_state();
        let allowed = load_kptr(ptr::from_ref(pref_cpus).cast(), 0);
        if allowed.is_null() {
            let fmt = *b"allowed_cpus.bpf.c:71: allowed domain not \
                         initialized\0";
            let param: [u64; 1] = [0];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 8);
            return (-22_i64).cast_unsigned();
        }
        let cpu = scx_bpf_select_cpu_and(p, prev_cpu, wake_flags, allowed, 0);
        if cpu >= 0 {
            validate_selected_cpu(p, cpu, pref_cpus);
            scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SCX_SLICE_DFL, 0);
            return i64::from(cpu).cast_unsigned();
        }
        i64::from(prev_cpu).cast_unsigned()
    }

    #[inline(never)]
    fn allowed_cpus_enqueue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        pref_cpus: &mut Kptr<kernel::BpfCpumask>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let prev_cpu = low32(scx_bpf_task_cpu(p)).cast_signed();
        scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, 0);
        validate_local_idle_state();
        let allowed = load_kptr(ptr::from_ref(pref_cpus).cast(), 0);
        if allowed.is_null() {
            let fmt = *b"allowed_cpus.bpf.c:99: allowed domain not \
                         initialized\0";
            let param: [u64; 1] = [0];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 8);
            return 0;
        }
        let cpu = scx_bpf_select_cpu_and(p, prev_cpu, 0, allowed, 0);
        if cpu >= 0 {
            validate_selected_cpu(p, cpu, pref_cpus);
            scx_bpf_kick_cpu(i64::from(cpu).cast_unsigned(), SCX_KICK_IDLE);
        }
        0
    }

    #[inline(never)]
    fn allowed_cpus_init(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
        pref_cpus: &mut Kptr<kernel::BpfCpumask>,
    ) -> u64 {
        sleepable();
        let Some(mask) = bpf_cpumask_create() else {
            return (-12_i64).cast_unsigned();
        };
        let mask = bpf_kptr_xchg(ptr::from_mut(pref_cpus), Some(mask));
        if let Some(mask) = mask {
            bpf_cpumask_release(mask);
        }
        bpf_rcu_read_lock();
        let mask = load_kptr(ptr::from_ref(pref_cpus).cast(), 0);
        if !mask.is_null() {
            let online = scx_bpf_get_online_cpumask();
            bpf_cpumask_set_cpu(
                bpf_cpumask_first(&online),
                kernel_object(mask.cast()),
            );
            scx_bpf_put_cpumask(online);
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn allowed_cpus_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    #[inline(never)]
    fn select_cpu_from_user(input: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let Some(p) = bpf_task_from_pid(
            i64::from(
                low32(load32(ptr::from_ref(input).cast::<u8>(), 0))
                    .cast_signed(),
            )
            .cast_unsigned(),
        ) else {
            return (-22_i64).cast_unsigned();
        };
        bpf_rcu_read_lock();
        let task: &kernel::TaskStruct = &p;
        let cpu = scx_bpf_select_cpu_and(
            task,
            low32(bpf_get_smp_processor_id()).cast_signed(),
            0,
            kernel_pointer(task.cpus_ptr),
            0,
        );
        bpf_rcu_read_unlock();
        bpf_task_release(p);
        i64::from(cpu).cast_unsigned()
    }

    pending!(
        allowed_cpus_select_cpu,
        allowed_cpus_enqueue,
        allowed_cpus_init,
        allowed_cpus_exit,
        select_cpu_from_user,
        => [LinuxSafe, XDP]
    );
};

/// `peek_dsq.bpf.c:19` to `:242`: the `.data` globals of the object (read
/// as one struct of the fields the programs reach), the `.bss`
/// `debug_ksym_exists` and the `BPF_MAP_TYPE_ARRAY` `peek_results`
/// (`MAX_SAMPLES` 100 `long` values); `peek_dsq_enqueue`, which counts the
/// call, swaps the CPU into `insert_test_cpu` where it holds -1, and on the
/// first swap peeks the empty queue `test_dsq_id`, storing the answer, and
/// inserts `p` into the queue, storing its pid and its address, inserting
/// into `real_dsq_id` until `phase1_complete` and into a random queue of the
/// pool (`dsq_pool_base_id + bpf_ktime_get_ns() % DSQ_POOL_SIZE`, 8) past
/// it; `peek_dsq_dispatch`, which on the CPU of the first insertion peeks
/// the queue, storing the answer and the pid of a non-null answer, moves the
/// task and sets `phase1_complete`, moves from `real_dsq_id` until then, and
/// past it runs `scan_dsq_pool()` (a peek of each queue of the pool, the pid
/// of a non-null answer recorded through `record_peek_result` into the first
/// of 10 slots of `peek_results` from `pid % MAX_SAMPLES` that holds -1 or
/// the pid, and the first task moved), moving from `real_dsq_id` where it
/// moves none; the sleepable `peek_dsq_init`, which stores whether the
/// kernel holds `scx_bpf_dsq_peek`, resets the counters, creates the two
/// queues and the 8 of the pool (`scx_bpf_error` and the error at a
/// failure) and writes -1 into the 100 slots; and `peek_dsq_exit`, which
/// destroys the queues and runs `UEI_RECORD(uei, ei)`. The
/// `__COMPAT_scx_bpf_dsq_peek` wrapper reads as [`scx_bpf_dsq_peek`]
/// (`LINUX_KERNEL_VERSION` stands past 7.1), and `debug_ksym_exists`
/// receives 1. `peek_dsq.c` states `peek_dsq__load(skel)` as succeeding: the
/// kernel loads the four programs.
const _: () = {
    static PEEK_RESULTS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 100, 0);

    #[repr(C)]
    struct PeekDsqData {
        dsq_peek_result1: i32,
        dsq_inserted_pid: i64,
        insert_test_cpu: i32,
        dsq_peek_result2: i64,
        dsq_peek_result2_pid: i64,
        dsq_peek_result2_expected: i64,
        test_dsq_id: i32,
        real_dsq_id: i32,
        enqueue_count: i32,
        dispatch_count: i32,
        dsq_pool_base_id: i32,
        phase1_complete: i32,
        total_peek_attempts: i64,
        successful_peeks: i64,
    }

    #[inline(always)]
    fn get_random_dsq_id(data: &PeekDsqData) -> i32 {
        let time = bpf_ktime_get_ns();
        low32(
            i64::from(data.dsq_pool_base_id)
                .cast_unsigned()
                .wrapping_add(time % 8),
        )
        .cast_signed()
    }

    #[inline(always)]
    fn record_peek_result(pid: i64) {
        if pid <= 0 {
            return;
        }
        let peek_results = &raw const PEEK_RESULTS;
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, 10);
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let ix = low32(load32(t, 0));
            if !(0..10).contains(&ix) {
                break;
            }
            let slot_key =
                low32(pid.cast_unsigned().wrapping_add(u64::from(ix)) % 100);
            let slot_pid_ptr =
                bpf_map_lookup_elem(peek_results, (&raw const slot_key).cast());
            if slot_pid_ptr.is_null() {
                continue;
            }
            let slot = load64(slot_pid_ptr, 0).cast_signed();
            if slot == -1 || slot == pid {
                store64(slot_pid_ptr, 0, pid.cast_unsigned());
                break;
            }
        }
        bpf_iter_num_destroy(it);
    }

    #[inline(always)]
    fn scan_dsq_pool(data: &mut PeekDsqData) -> i32 {
        let mut moved = 0;
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, 8);
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if !(0..8).contains(&i) {
                break;
            }
            let dsq_id = data.dsq_pool_base_id.wrapping_add(i);
            data.total_peek_attempts = data.total_peek_attempts.wrapping_add(1);
            let task = scx_bpf_dsq_peek(i64::from(dsq_id).cast_unsigned());
            if !task.is_null() {
                data.successful_peeks = data.successful_peeks.wrapping_add(1);
                // SAFETY: the load reads `pid` of the task `scx_bpf_dsq_peek`
                // answers, past its null check.
                record_peek_result(i64::from(unsafe { &*task }.pid));
                if moved == 0
                    && (scx_bpf_dsq_move_to_local(
                        i64::from(dsq_id).cast_unsigned(),
                        0,
                    ) != 0)
                {
                    moved = 1;
                    break;
                }
            }
        }
        bpf_iter_num_destroy(it);
        moved
    }

    #[inline(never)]
    fn peek_dsq_enqueue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        data: &mut PeekDsqData,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let enq_flags = load64(context, 8);
        data.enqueue_count = data.enqueue_count.wrapping_add(1);
        let cpu = low32(bpf_get_smp_processor_id()).cast_signed();
        // SAFETY: the compare-and-swap addresses the 4 bytes of the global.
        let swapped =
            unsafe { AtomicI32::from_ptr(&raw mut data.insert_test_cpu) }
                .compare_exchange(-1, cpu, SeqCst, SeqCst);
        let last_insert_test_cpu = match swapped {
            Ok(old) | Err(old) => old,
        };
        if last_insert_test_cpu == -1 {
            let fmt = *b"peek_dsq_enqueue beginning phase 1 peek test on cpu \
                         %d\0";
            let _cpu = cpu;
            bpf_trace_printk(fmt.as_ptr(), 55);
            let peek_result =
                scx_bpf_dsq_peek(i64::from(data.test_dsq_id).cast_unsigned());
            data.dsq_peek_result1 = low32(address(peek_result)).cast_signed();
            data.dsq_inserted_pid = i64::from(p.pid);
            scx_bpf_dsq_insert(
                p,
                i64::from(data.test_dsq_id).cast_unsigned(),
                0,
                enq_flags,
            );
            data.dsq_peek_result2_expected = address(p).cast_signed();
        } else if data.phase1_complete == 0 {
            scx_bpf_dsq_insert(
                p,
                i64::from(data.real_dsq_id).cast_unsigned(),
                0,
                enq_flags,
            );
        } else {
            let random_dsq_id = get_random_dsq_id(data);
            scx_bpf_dsq_insert(
                p,
                i64::from(random_dsq_id).cast_unsigned(),
                0,
                enq_flags,
            );
        }
        0
    }

    #[inline(never)]
    fn peek_dsq_dispatch(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        data: &mut PeekDsqData,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let cpu = low32(load32(context, 0)).cast_signed();
        data.dispatch_count = data.dispatch_count.wrapping_add(1);
        if data.insert_test_cpu == cpu && data.dsq_peek_result2 == -1 {
            let fmt = *b"peek_dsq_dispatch completing phase 1 peek test on \
                         cpu %d\0";
            let _cpu = cpu;
            bpf_trace_printk(fmt.as_ptr(), 57);
            let peek_result =
                scx_bpf_dsq_peek(i64::from(data.test_dsq_id).cast_unsigned());
            data.dsq_peek_result2 = address(peek_result).cast_signed();
            data.dsq_peek_result2_pid = if peek_result.is_null() {
                -1
            } else {
                // SAFETY: the load reads `pid` of the task
                // `scx_bpf_dsq_peek` answers, past its null check.
                i64::from(unsafe { &*peek_result }.pid)
            };
            scx_bpf_dsq_move_to_local(
                i64::from(data.test_dsq_id).cast_unsigned(),
                0,
            );
            data.phase1_complete = 1;
            let fmt = *b"Phase 1 complete, starting phase 2 stress testing\0";
            bpf_trace_printk(fmt.as_ptr(), 50);
        } else if data.phase1_complete == 0 {
            scx_bpf_dsq_move_to_local(
                i64::from(data.real_dsq_id).cast_unsigned(),
                0,
            );
        } else if scan_dsq_pool(data) == 0 {
            scx_bpf_dsq_move_to_local(
                i64::from(data.real_dsq_id).cast_unsigned(),
                0,
            );
        }
        0
    }

    #[inline(never)]
    fn peek_dsq_init(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
        data: &mut PeekDsqData,
        debug_ksym_exists: &mut bool,
    ) -> u64 {
        sleepable();
        let peek_results = &raw const PEEK_RESULTS;
        *debug_ksym_exists = true;
        data.insert_test_cpu = -1;
        data.enqueue_count = 0;
        data.dispatch_count = 0;
        data.phase1_complete = 0;
        data.total_peek_attempts = 0;
        data.successful_peeks = 0;
        let mut err = low32(scx_bpf_create_dsq(
            i64::from(data.test_dsq_id).cast_unsigned(),
            (-1_i64).cast_unsigned(),
        ))
        .cast_signed();
        if err != 0 {
            let fmt = *b"peek_dsq.bpf.c:195: Failed to create DSQ %d: %d\0";
            let param: [u64; 2] = [
                i64::from(data.test_dsq_id).cast_unsigned(),
                i64::from(err).cast_unsigned(),
            ];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
            return i64::from(err).cast_unsigned();
        }
        err = low32(scx_bpf_create_dsq(
            i64::from(data.real_dsq_id).cast_unsigned(),
            (-1_i64).cast_unsigned(),
        ))
        .cast_signed();
        if err != 0 {
            let fmt = *b"peek_dsq.bpf.c:200: Failed to create DSQ %d: %d\0";
            let param: [u64; 2] = [
                i64::from(data.real_dsq_id).cast_unsigned(),
                i64::from(err).cast_unsigned(),
            ];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
            return i64::from(err).cast_unsigned();
        }
        let mut pool = MaybeUninit::<u64>::uninit();
        let pool = pool.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(pool, 0, 8);
        loop {
            let t = bpf_iter_num_next(pool);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if !(0..8).contains(&i) {
                break;
            }
            let dsq_id = data.dsq_pool_base_id.wrapping_add(i);
            err = low32(scx_bpf_create_dsq(
                i64::from(dsq_id).cast_unsigned(),
                (-1_i64).cast_unsigned(),
            ))
            .cast_signed();
            if err != 0 {
                let fmt = *b"peek_dsq.bpf.c:210: Failed to create DSQ pool \
                             entry %d: %d\0";
                let param: [u64; 2] = [
                    i64::from(dsq_id).cast_unsigned(),
                    i64::from(err).cast_unsigned(),
                ];
                scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
                bpf_iter_num_destroy(pool);
                return i64::from(err).cast_unsigned();
            }
        }
        bpf_iter_num_destroy(pool);
        let mut samples = MaybeUninit::<u64>::uninit();
        let samples = samples.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(samples, 0, 100);
        loop {
            let t = bpf_iter_num_next(samples);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if !(0..100).contains(&i) {
                break;
            }
            let key = i.cast_unsigned();
            let pid: i64 = -1;
            bpf_map_update_elem(
                peek_results,
                (&raw const key).cast(),
                (&raw const pid).cast(),
                0,
            );
        }
        bpf_iter_num_destroy(samples);
        0
    }

    #[inline(never)]
    fn peek_dsq_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        data: &PeekDsqData,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        scx_bpf_destroy_dsq(i64::from(data.test_dsq_id).cast_unsigned());
        scx_bpf_destroy_dsq(i64::from(data.real_dsq_id).cast_unsigned());
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, 8);
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if !(0..8).contains(&i) {
                break;
            }
            let dsq_id = data.dsq_pool_base_id.wrapping_add(i);
            scx_bpf_destroy_dsq(i64::from(dsq_id).cast_unsigned());
        }
        bpf_iter_num_destroy(it);
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    pending!(
        peek_dsq_enqueue,
        peek_dsq_dispatch,
        peek_dsq_init,
        peek_dsq_exit,
        => [LinuxSafe, XDP]
    );
};

/// `dequeue_remote.bpf.c:25` to `:256`: the `BPF_MAP_TYPE_QUEUE`
/// `global_queue` (32768 `s32` values), the `BPF_MAP_TYPE_TASK_STORAGE`
/// `task_ctx_stor` of `struct task_ctx` (`state` 0, `enq_cpu` 4,
/// `enqueue_seq` 8; `TASK_NONE` 0, `TASK_ENQUEUED` 1, `TASK_DISPATCHED` 2),
/// the `.bss` `test_use_move_to_local` and the `.bss` counters (read as one
/// struct); `dequeue_remote_select_cpu`, which returns `prev_cpu`;
/// `dequeue_remote_enqueue`, which inserts a task without storage into
/// `SCX_DSQ_GLOBAL`, raises `scx_bpf_error` for a task already enqueued,
/// marks it enqueued on its CPU with the next sequence number, inserts it
/// into `SHARED_DSQ` (0) under `test_use_move_to_local` or pushes its pid
/// into the queue (inserting into `SCX_DSQ_GLOBAL` and marking it dispatched
/// where the push fails, `goto out`), counts the enqueue and kicks its CPU;
/// `dequeue_remote_dequeue`, which counts the call, raises `scx_bpf_error`
/// on `SCX_DEQ_CORE_SCHED_EXEC` for a task without a core cookie
/// (`task_has_core_cookie`, the `core_cookie` the x86-64 kernel BTF places
/// at 984, read through `BPF_CORE_READ`) and for a task outside custody, and
/// marks it `TASK_NONE` on `SCX_DEQ_SCHED_CHANGE` and dispatched otherwise;
/// `dequeue_remote_dispatch`, which moves from `SHARED_DSQ` under
/// `test_use_move_to_local` and otherwise pops up to `MAX_DISPATCH_POPS` (8)
/// pids, skipping the stale ones, and inserts the first enqueued task into
/// `SCX_DSQ_LOCAL_ON | cpu` where it may run on `cpu` and into
/// `SCX_DSQ_GLOBAL` otherwise, kicking `cpu` where the queue still holds a
/// pid; `dequeue_remote_running`, which raises `scx_bpf_error` for a task
/// still enqueued and counts a run on a CPU other than the enqueue CPU;
/// `dequeue_remote_init_task`, which creates the storage and resets it;
/// the sleepable `dequeue_remote_init`, which creates `SHARED_DSQ`; and
/// `dequeue_remote_exit`, which runs `UEI_RECORD(uei, ei)`.
/// `dequeue_remote.c` loads the object through `SCX_OPS_OPEN` and
/// `SCX_OPS_LOAD` (`uei_dump_len` 32768) and states the load as succeeding:
/// the kernel loads the eight programs. `dequeue_remote_enqueue` and
/// `dequeue_remote_dispatch` take the 2 arguments of their operation
/// (`struct task_struct *p`, `u64 enq_flags`; `s32 cpu`, `struct
/// task_struct *prev`) as their context; `global_queue` and `task_ctx_stor`
/// (a 4-byte key and the 16-byte `struct task_ctx`, `BPF_F_NO_PREALLOC`)
/// read as the statics of the block.
const _: () = {
    static GLOBAL_QUEUE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_QUEUE, 0, 4, 32768, 0);
    static TASK_CTX_STOR: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC);

    #[repr(C)]
    struct Counters {
        enqueue_cnt: u64,
        dequeue_cnt: u64,
        dispatch_dequeue_cnt: u64,
        change_dequeue_cnt: u64,
        remote_dispatch_cnt: u64,
        remote_running_cnt: u64,
        missed_dequeue_cnt: u64,
        core_sched_exec_dequeue_cnt: u64,
    }

    #[inline(always)]
    fn task_has_core_cookie(p: &kernel::TaskStruct) -> bool {
        let mut core_cookie = 0_u64;
        bpf_probe_read_kernel(
            (&raw mut core_cookie).cast(),
            8,
            ptr::from_ref(p).cast::<u8>().wrapping_add(984),
        );
        core_cookie != 0
    }

    #[inline(never)]
    fn dequeue_remote_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        i64::from(prev_cpu).cast_unsigned()
    }

    #[inline(never)]
    fn dequeue_remote_enqueue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        test_use_move_to_local: &bool,
        counters: &mut Counters,
    ) -> u64 {
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        let global_queue = &raw const GLOBAL_QUEUE;
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let enq_flags = load64(context, 8);
        let pid = p.pid;
        let tctx = bpf_task_storage_get(task_ctx_stor, p, ptr::null_mut(), 0);
        if tctx.is_null() {
            scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
            return 0;
        }
        if load32(tctx, 0) == 1 {
            let fmt = *b"dequeue_remote.bpf.c:95: %d (%s): enqueue while in \
                         ENQUEUED state seq=%llu\0";
            let param: [u64; 3] = [
                i64::from(p.pid).cast_unsigned(),
                address(p.comm.as_ptr()),
                load64(tctx, 8),
            ];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 24);
        }
        store32(tctx, 0, 1);
        store32(
            tctx,
            4,
            u64::from(low32(scx_bpf_task_cpu(p)).cast_signed().cast_unsigned()),
        );
        store64(tctx, 8, load64(tctx, 8).wrapping_add(1));
        'out: {
            if *test_use_move_to_local {
                scx_bpf_dsq_insert(p, 0, SCX_SLICE_DFL, enq_flags);
            } else if bpf_map_push_elem(
                global_queue,
                (&raw const pid).cast(),
                0,
            )
            .cast_signed()
                != 0
            {
                scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
                store32(tctx, 0, 2);
                store32(tctx, 4, u64::from((-1_i32).cast_unsigned()));
                break 'out;
            }
            add_one(&mut counters.enqueue_cnt);
        }
        scx_bpf_kick_cpu(
            i64::from(low32(scx_bpf_task_cpu(p)).cast_signed()).cast_unsigned(),
            SCX_KICK_IDLE,
        );
        0
    }

    #[inline(never)]
    fn dequeue_remote_dequeue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        counters: &mut Counters,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let deq_flags = load64(context, 8);
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        add_one(&mut counters.dequeue_cnt);
        let tctx = bpf_task_storage_get(task_ctx_stor, p, ptr::null_mut(), 0);
        if tctx.is_null() {
            return 0;
        }
        if deq_flags & SCX_DEQ_CORE_SCHED_EXEC != 0 && !task_has_core_cookie(p)
        {
            add_one(&mut counters.core_sched_exec_dequeue_cnt);
            let fmt =
                *b"dequeue_remote.bpf.c:139: %d (%s): late ops.dequeue() \
                         with SCX_DEQ_CORE_SCHED_EXEC (enq_cpu=%d cpu=%d \
                         seq=%llu)\0";
            let param: [u64; 5] = [
                i64::from(p.pid).cast_unsigned(),
                address(p.comm.as_ptr()),
                i64::from(low32(load32(tctx, 4)).cast_signed()).cast_unsigned(),
                i64::from(low32(scx_bpf_task_cpu(p)).cast_signed())
                    .cast_unsigned(),
                load64(tctx, 8),
            ];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 40);
        }
        if load32(tctx, 0) != 1 {
            let fmt = *b"dequeue_remote.bpf.c:146: %d (%s): dequeue outside \
                         custody deq_flags=0x%llx state=%d seq=%llu\0";
            let param: [u64; 5] = [
                i64::from(p.pid).cast_unsigned(),
                address(p.comm.as_ptr()),
                deq_flags,
                load32(tctx, 0),
                load64(tctx, 8),
            ];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 40);
        }
        if deq_flags & SCX_DEQ_SCHED_CHANGE != 0 {
            add_one(&mut counters.change_dequeue_cnt);
            store32(tctx, 0, 0);
        } else {
            add_one(&mut counters.dispatch_dequeue_cnt);
            store32(tctx, 0, 2);
        }
        0
    }

    #[inline(never)]
    fn dequeue_remote_dispatch(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        test_use_move_to_local: &bool,
        counters: &mut Counters,
    ) -> u64 {
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        let global_queue = &raw const GLOBAL_QUEUE;
        let cpu =
            low32(load32(ptr::from_ref(context).cast::<u8>(), 0)).cast_signed();
        let mut pid: i32 = 0;
        if *test_use_move_to_local {
            scx_bpf_dsq_move_to_local(0, 0);
            return 0;
        }
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, 8);
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if !(0..8).contains(&i) {
                break;
            }
            if bpf_map_pop_elem(global_queue, (&raw mut pid).cast())
                .cast_signed()
                != 0
            {
                bpf_iter_num_destroy(it);
                return 0;
            }
            let Some(p) = bpf_task_from_pid(i64::from(pid).cast_unsigned())
            else {
                continue;
            };
            let task: &kernel::TaskStruct = &p;
            let tctx =
                bpf_task_storage_get(task_ctx_stor, task, ptr::null_mut(), 0);
            if tctx.is_null() || load32(tctx, 0) != 1 {
                bpf_task_release(p);
                continue;
            }
            if bpf_cpumask_test_cpu(
                u64::from(cpu.cast_unsigned()),
                rcu_pointer::<kernel::Cpumask>(task.cpus_ptr).get(),
            ) != 0
            {
                if low32(scx_bpf_task_cpu(task)).cast_signed() != cpu {
                    add_one(&mut counters.remote_dispatch_cnt);
                }
                scx_bpf_dsq_insert(
                    task,
                    SCX_DSQ_LOCAL_ON | i64::from(cpu).cast_unsigned(),
                    SCX_SLICE_DFL,
                    0,
                );
            } else {
                scx_bpf_dsq_insert(task, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, 0);
            }
            bpf_task_release(p);
            bpf_iter_num_destroy(it);
            return 0;
        }
        bpf_iter_num_destroy(it);
        if bpf_map_peek_elem(global_queue, (&raw mut pid).cast()).cast_signed()
            == 0
        {
            scx_bpf_kick_cpu(i64::from(cpu).cast_unsigned(), SCX_KICK_IDLE);
        }
        0
    }

    #[inline(never)]
    fn dequeue_remote_running(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        counters: &mut Counters,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        let tctx = bpf_task_storage_get(task_ctx_stor, p, ptr::null_mut(), 0);
        if tctx.is_null() {
            return 0;
        }
        if load32(tctx, 0) == 1 {
            add_one(&mut counters.missed_dequeue_cnt);
            let fmt = *b"dequeue_remote.bpf.c:219: %d (%s): running without \
                         ops.dequeue() (enq_cpu=%d cpu=%d seq=%llu)\0";
            let param: [u64; 5] = [
                i64::from(p.pid).cast_unsigned(),
                address(p.comm.as_ptr()),
                i64::from(low32(load32(tctx, 4)).cast_signed()).cast_unsigned(),
                i64::from(low32(scx_bpf_task_cpu(p)).cast_signed())
                    .cast_unsigned(),
                load64(tctx, 8),
            ];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 40);
            return 0;
        }
        let enq_cpu = low32(load32(tctx, 4)).cast_signed();
        if enq_cpu >= 0 && enq_cpu != low32(scx_bpf_task_cpu(p)).cast_signed() {
            add_one(&mut counters.remote_running_cnt);
        }
        store32(tctx, 4, u64::from((-1_i32).cast_unsigned()));
        0
    }

    #[inline(never)]
    fn dequeue_remote_init_task(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        let tctx = bpf_task_storage_get(task_ctx_stor, p, ptr::null_mut(), 1);
        if tctx.is_null() {
            return (-12_i64).cast_unsigned();
        }
        store32(tctx, 0, 0);
        store32(tctx, 4, u64::from((-1_i32).cast_unsigned()));
        store64(tctx, 8, 0);
        0
    }

    #[inline(never)]
    fn dequeue_remote_init(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        i64::from(
            low32(scx_bpf_create_dsq(0, (-1_i64).cast_unsigned()))
                .cast_signed(),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn dequeue_remote_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 32768],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 32768, ei);
        0
    }

    holds!(dequeue_remote_select_cpu => [LinuxSafe, XDP]);
    pending!(
        dequeue_remote_enqueue,
        dequeue_remote_dequeue,
        dequeue_remote_dispatch,
        dequeue_remote_running,
        dequeue_remote_init_task,
        dequeue_remote_init,
        dequeue_remote_exit,
        => [LinuxSafe, XDP]
    );
};

/// `dequeue.bpf.c:25` to `:376`: the `BPF_MAP_TYPE_QUEUE` `global_queue`
/// (32768 `s32` values), the `BPF_MAP_TYPE_TASK_STORAGE` `task_ctx_stor` of
/// `struct task_ctx` (`state` 0, `enqueue_seq` 8; `TASK_NONE` 0,
/// `TASK_ENQUEUED` 1, `TASK_DISPATCHED` 2), the `.bss` `test_scenario` the
/// runner writes before each attach and the `.bss` counters (read as one
/// struct); `dequeue_select_cpu`, which in the scenarios 0 and 1 inserts `p`
/// into `SCX_DSQ_LOCAL` or `SCX_DSQ_GLOBAL` and marks it dispatched and in
/// the scenario 2 raises `scx_bpf_error` for a task already enqueued,
/// inserts it into `SHARED_DSQ` (0), counts the enqueue and marks it
/// enqueued with the next sequence number; `dequeue_enqueue`, which does the
/// same for the scenarios 3 to 5, pushes the pid into the queue in the
/// scenario 6 (inserting into `SCX_DSQ_GLOBAL` and counting
/// `bpf_queue_full` where the push fails), inserts into `SCX_DSQ_GLOBAL`
/// otherwise and kicks the CPU of the task; `dequeue_dequeue`, which counts
/// the call, raises `scx_bpf_error` in the scenarios of the builtin queues
/// and for a state outside the transition, and marks the task `TASK_NONE`
/// on `SCX_DEQ_SCHED_CHANGE` and dispatched from `TASK_ENQUEUED`
/// otherwise; `dequeue_dispatch`, which in the scenario 6 pops a pid, takes
/// its task and inserts it into `SCX_DSQ_LOCAL_ON | cpu` or
/// `SCX_DSQ_GLOBAL` unless its state reads `TASK_NONE`, and moves from
/// `SHARED_DSQ` otherwise; `dequeue_init_task`, which creates the storage;
/// the sleepable `dequeue_init`, which creates `SHARED_DSQ`; and
/// `dequeue_exit`, which runs `UEI_RECORD(uei, ei)`. `dequeue.c` states
/// `dequeue__load(skel)` as succeeding: the kernel loads the seven programs.
/// `dequeue_select_cpu` and `dequeue_enqueue` take the arguments of their
/// operation (`struct task_struct *p`, `s32 prev_cpu`, `u64 wake_flags`; `p`,
/// `u64 enq_flags`) as their context; `global_queue` and `task_ctx_stor` (a
/// 4-byte key and the 16-byte `struct task_ctx`, `BPF_F_NO_PREALLOC`) read
/// as the statics of the block.
const _: () = {
    static GLOBAL_QUEUE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_QUEUE, 0, 4, 32768, 0);
    static TASK_CTX_STOR: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC);

    #[repr(C)]
    struct Counters {
        enqueue_cnt: u64,
        dequeue_cnt: u64,
        dispatch_dequeue_cnt: u64,
        change_dequeue_cnt: u64,
        bpf_queue_full: u64,
    }

    #[inline(always)]
    fn enqueued_twice(p: &kernel::TaskStruct, tctx: *mut u8, fmt: &[u8]) {
        if load32(tctx, 0) == 1 {
            let param: [u64; 3] = [
                i64::from(p.pid).cast_unsigned(),
                address(p.comm.as_ptr()),
                load64(tctx, 8),
            ];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 24);
        }
    }

    #[inline(never)]
    fn dequeue_select_cpu(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        test_scenario: &u32,
        counters: &mut Counters,
    ) -> u64 {
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let prev_cpu = low32(load32(context, 8)).cast_signed();
        let tctx = bpf_task_storage_get(task_ctx_stor, p, ptr::null_mut(), 0);
        if tctx.is_null() {
            return i64::from(prev_cpu).cast_unsigned();
        }
        match *test_scenario {
            0 => {
                scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SCX_SLICE_DFL, 0);
                store32(tctx, 0, 2);
            }
            1 => {
                scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, 0);
                store32(tctx, 0, 2);
            }
            2 => {
                enqueued_twice(
                    p,
                    tctx,
                    b"dequeue.bpf.c:136: %d (%s): enqueue while in ENQUEUED \
                      state seq=%llu\0",
                );
                scx_bpf_dsq_insert(p, 0, SCX_SLICE_DFL, 0);
                add_one(&mut counters.enqueue_cnt);
                store32(tctx, 0, 1);
                store64(tctx, 8, load64(tctx, 8).wrapping_add(1));
            }
            _ => {}
        }
        i64::from(prev_cpu).cast_unsigned()
    }

    #[inline(never)]
    fn dequeue_enqueue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        test_scenario: &u32,
        counters: &mut Counters,
    ) -> u64 {
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        let global_queue = &raw const GLOBAL_QUEUE;
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let enq_flags = load64(context, 8);
        let pid = p.pid;
        let tctx = bpf_task_storage_get(task_ctx_stor, p, ptr::null_mut(), 0);
        if tctx.is_null() {
            return 0;
        }
        match *test_scenario {
            3 => {
                scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SCX_SLICE_DFL, enq_flags);
                store32(tctx, 0, 2);
            }
            4 => {
                scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
                store32(tctx, 0, 2);
            }
            5 => {
                enqueued_twice(
                    p,
                    tctx,
                    b"dequeue.bpf.c:190: %d (%s): enqueue while in ENQUEUED \
                      state seq=%llu\0",
                );
                scx_bpf_dsq_insert(p, 0, SCX_SLICE_DFL, enq_flags);
                add_one(&mut counters.enqueue_cnt);
                store32(tctx, 0, 1);
                store64(tctx, 8, load64(tctx, 8).wrapping_add(1));
            }
            6 => {
                enqueued_twice(
                    p,
                    tctx,
                    b"dequeue.bpf.c:209: %d (%s): enqueue while in ENQUEUED \
                      state seq=%llu\0",
                );
                if bpf_map_push_elem(global_queue, (&raw const pid).cast(), 0)
                    .cast_signed()
                    != 0
                {
                    scx_bpf_dsq_insert(
                        p,
                        SCX_DSQ_GLOBAL,
                        SCX_SLICE_DFL,
                        enq_flags,
                    );
                    add_one(&mut counters.bpf_queue_full);
                    store32(tctx, 0, 2);
                } else {
                    add_one(&mut counters.enqueue_cnt);
                    store32(tctx, 0, 1);
                    store64(tctx, 8, load64(tctx, 8).wrapping_add(1));
                }
            }
            _ => {
                scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
                store32(tctx, 0, 2);
            }
        }
        scx_bpf_kick_cpu(
            i64::from(low32(scx_bpf_task_cpu(p)).cast_signed()).cast_unsigned(),
            SCX_KICK_IDLE,
        );
        0
    }

    #[inline(never)]
    fn dequeue_dequeue(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        test_scenario: &u32,
        counters: &mut Counters,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let deq_flags = load64(context, 8);
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        add_one(&mut counters.dequeue_cnt);
        let tctx = bpf_task_storage_get(task_ctx_stor, p, ptr::null_mut(), 0);
        if tctx.is_null() {
            return 0;
        }
        let param: [u64; 2] =
            [i64::from(p.pid).cast_unsigned(), address(p.comm.as_ptr())];
        if *test_scenario == 0 || *test_scenario == 3 {
            let fmt = *b"dequeue.bpf.c:250: %d (%s): dequeue called for local \
                         DSQ scenario\0";
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
            return 0;
        }
        if *test_scenario == 1 || *test_scenario == 4 {
            let fmt =
                *b"dequeue.bpf.c:256: %d (%s): dequeue called for global \
                         DSQ scenario\0";
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
            return 0;
        }
        let state = load32(tctx, 0);
        if deq_flags & SCX_DEQ_SCHED_CHANGE != 0 {
            add_one(&mut counters.change_dequeue_cnt);
            if state != 1 && state != 2 {
                let fmt = *b"dequeue.bpf.c:271: %d (%s): invalid property \
                             change dequeue state=%d seq=%llu\0";
                let param: [u64; 4] = [
                    i64::from(p.pid).cast_unsigned(),
                    address(p.comm.as_ptr()),
                    load32(tctx, 0),
                    load64(tctx, 8),
                ];
                scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 32);
            }
            store32(tctx, 0, 0);
        } else {
            add_one(&mut counters.dispatch_dequeue_cnt);
            if state != 1 && state != 0 {
                let fmt =
                    *b"dequeue.bpf.c:299: %d (%s): dispatch dequeue from \
                             state %d seq=%llu\0";
                let param: [u64; 4] = [
                    i64::from(p.pid).cast_unsigned(),
                    address(p.comm.as_ptr()),
                    load32(tctx, 0),
                    load64(tctx, 8),
                ];
                scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 32);
            }
            if load32(tctx, 0) == 1 {
                store32(tctx, 0, 2);
            }
        }
        0
    }

    #[inline(never)]
    fn dequeue_dispatch(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        test_scenario: &u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let cpu = low32(load32(context, 0)).cast_signed();
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        let global_queue = &raw const GLOBAL_QUEUE;
        if *test_scenario == 6 {
            let mut pid: i32 = 0;
            if bpf_map_pop_elem(global_queue, (&raw mut pid).cast())
                .cast_signed()
                != 0
            {
                return 0;
            }
            let Some(p) = bpf_task_from_pid(i64::from(pid).cast_unsigned())
            else {
                return 0;
            };
            let task: &kernel::TaskStruct = &p;
            let tctx =
                bpf_task_storage_get(task_ctx_stor, task, ptr::null_mut(), 0);
            if tctx.is_null() || load32(tctx, 0) == 0 {
                bpf_task_release(p);
                return 0;
            }
            if bpf_cpumask_test_cpu(
                u64::from(cpu.cast_unsigned()),
                rcu_pointer::<kernel::Cpumask>(task.cpus_ptr).get(),
            ) != 0
            {
                scx_bpf_dsq_insert(
                    task,
                    SCX_DSQ_LOCAL_ON | i64::from(cpu).cast_unsigned(),
                    SCX_SLICE_DFL,
                    0,
                );
            } else {
                scx_bpf_dsq_insert(task, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, 0);
            }
            bpf_task_release(p);
        } else {
            scx_bpf_dsq_move_to_local(0, 0);
        }
        0
    }

    #[inline(never)]
    fn dequeue_init_task(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        let tctx = bpf_task_storage_get(task_ctx_stor, p, ptr::null_mut(), 1);
        if tctx.is_null() {
            return (-12_i64).cast_unsigned();
        }
        0
    }

    #[inline(never)]
    fn dequeue_init(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let ret = low32(scx_bpf_create_dsq(0, (-1_i64).cast_unsigned()))
            .cast_signed();
        if ret != 0 {
            return i64::from(ret).cast_unsigned();
        }
        0
    }

    #[inline(never)]
    fn dequeue_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    pending!(
        dequeue_select_cpu,
        dequeue_enqueue,
        dequeue_dequeue,
        dequeue_dispatch,
        dequeue_init_task,
        dequeue_init,
        dequeue_exit,
        => [LinuxSafe, XDP]
    );
};

/// `enable_cmask.bpf.c:14` to `:206` with `cid.bpf.h`: the operators of a
/// `struct sched_ext_ops_cid` over the `BPF_MAP_TYPE_ARENA` `arena` (`1 <<
/// 16` pages), the `BPF_MAP_TYPE_TASK_STORAGE` `task_ctx_stor` of `struct
/// task_ctx` (`enable_fp` 0, `enabled` 8, `pending` 9) and the `.bss`
/// counters (read as one struct). `lookup_task_ctx(p)` raises
/// `scx_bpf_error` where the task lacks a storage, and `check_mask(p, m, fp,
/// mm)` answers `-EINVAL` (-22) for a `struct scx_cmask` (`base` 0,
/// `nr_cids` 4, `alloc_words` 8, `bits` 16, in the arena) whose header
/// differs from `scx_bpf_nr_cids()` and `CMASK_NR_WORDS`, and walks the cids
/// through `bpf_for`, answering `-ENOENT` (-2) for a cid without a CPU and
/// `-EIO` (-5) with the cid in `mm` where `cmask_test(cid, m)` differs from
/// the bit of `p->cpus_ptr`, and otherwise writes the fingerprint of the
/// bits into `fp`. `enable_cmask_init_task`, the sleepable `init_task`
/// operator, creates the storage (`-ENOMEM` -12 for null);
/// `enable_cmask_enable` checks the mask at `args->cmask_arena_addr` into
/// `enable_fp` and marks the task enabled and pending, raising
/// `scx_bpf_error` for a task enabled twice and a failed check;
/// `enable_cmask_set_cmask` checks its mask into a frame local `fp`, which
/// it reads past a successful check alone, and clears `pending` where the
/// fingerprint matches `enable_fp`; `enable_cmask_set_weight` and
/// `enable_cmask_runnable` raise `scx_bpf_error` for a pending task;
/// `enable_cmask_disable` clears both flags; and `enable_cmask_exit` runs
/// `UEI_RECORD(uei, ei)`. `asm volatile("" :: "r"(&arena))` reads as the map
/// pointer the program loads. `enable_cmask.c` states
/// `enable_cmask__load(skel)` as succeeding: the kernel loads the seven
/// programs.
const _: () = {
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 1 << 16, BPF_F_MMAPABLE);
    static TASK_CTX_STOR: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC);

    #[repr(C)]
    struct Counters {
        nr_enable: u64,
        nr_initial_set_cmask: u64,
        nr_set_cmask: u64,
        nr_set_weight: u64,
    }

    #[repr(C)]
    struct MaskMismatch {
        cid: i32,
        want: bool,
        got: bool,
    }

    #[repr(C)]
    struct ScxEnableArgs {
        cmask_arena_addr: u64,
    }

    #[inline(always)]
    fn lookup_task_ctx(p: &kernel::TaskStruct) -> *mut u8 {
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        let tctx = bpf_task_storage_get(task_ctx_stor, p, ptr::null_mut(), 0);
        if tctx.is_null() {
            let fmt = *b"enable_cmask.bpf.c:50: task_ctx lookup failed for \
                         %s[%d]\0";
            let param: [u64; 2] =
                [address(p.comm.as_ptr()), i64::from(p.pid).cast_unsigned()];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
        }
        tctx
    }

    #[inline(always)]
    fn cmask_test(cid: u32, m: u64) -> bool {
        let base = low32(arena_load(m, 4));
        let nr_cids = low32(arena_load(m.wrapping_add(4), 4));
        if !(cid >= base && cid < base.wrapping_add(nr_cids)) {
            return false;
        }
        let word = (cid / 64).wrapping_sub(base / 64);
        let bits = arena_load(
            m.wrapping_add(16)
                .wrapping_add(u64::from(word).wrapping_mul(8)),
            8,
        );
        bits & (1 << (cid & 63)) != 0
    }

    #[inline(always)]
    fn check_mask(
        p: &kernel::TaskStruct,
        m: u64,
        fp: *mut u8,
        mm: &mut MaskMismatch,
    ) -> i32 {
        let nr_cids = low32(scx_bpf_nr_cids());
        let mut h: u64 = 0;
        let nr_words = low32((u64::from(nr_cids) + 63) / 64 + 1);
        if low32(arena_load(m, 4)) != 0
            || low32(arena_load(m.wrapping_add(4), 4)) != nr_cids
            || low32(arena_load(m.wrapping_add(8), 4)) != nr_words
        {
            return -22;
        }
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(
            it,
            0,
            i64::from(nr_cids.cast_signed()).cast_unsigned(),
        );
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let cid = low32(load32(t, 0)).cast_signed();
            if cid < 0 || cid.cast_unsigned() >= nr_cids {
                break;
            }
            let cpu = low32(scx_bpf_cid_to_cpu(i64::from(cid).cast_unsigned()))
                .cast_signed();
            if cpu < 0 {
                bpf_iter_num_destroy(it);
                return -2;
            }
            let want = bpf_cpumask_test_cpu(
                u64::from(cpu.cast_unsigned()),
                rcu_pointer::<kernel::Cpumask>(p.cpus_ptr).get(),
            ) != 0;
            let got = cmask_test(cid.cast_unsigned(), m);
            if want != got {
                mm.cid = cid;
                mm.want = want;
                mm.got = got;
                bpf_iter_num_destroy(it);
                return -5;
            }
            h = h.wrapping_mul(31).wrapping_add(u64::from(got));
        }
        bpf_iter_num_destroy(it);
        store64(fp, 0, h);
        0
    }

    #[inline(never)]
    fn enable_cmask_init_task(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        sleepable();
        let task_ctx_stor = &raw const TASK_CTX_STOR;
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        if bpf_task_storage_get(task_ctx_stor, p, ptr::null_mut(), 1).is_null()
        {
            return (-12_i64).cast_unsigned();
        }
        0
    }

    #[inline(never)]
    fn enable_cmask_enable(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        counters: &mut Counters,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        // SAFETY: the 8 bytes at 8 of the context hold the non-null
        // `ScxEnableArgs` the kernel passes to the operation.
        let args: &ScxEnableArgs = unsafe {
            &*ptr::with_exposed_provenance::<ScxEnableArgs>(offset(load64(
                context, 8,
            )))
        };
        let m = args.cmask_arena_addr;
        let mut mm = MaskMismatch {
            cid: 0,
            want: false,
            got: false,
        };
        let _arena = &raw const ARENA;
        let tctx = lookup_task_ctx(p);
        if tctx.is_null() {
            return 0;
        }
        add_one(&mut counters.nr_enable);
        if load8(tctx, 8) != 0 || load8(tctx, 9) != 0 {
            let fmt = *b"enable_cmask.bpf.c:113: enable: %s[%d] enabled \
                         twice\0";
            let param: [u64; 2] =
                [address(p.comm.as_ptr()), i64::from(p.pid).cast_unsigned()];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
            return 0;
        }
        let ret = check_mask(p, m, tctx, &mut mm);
        if ret != 0 {
            let fmt = *b"enable_cmask.bpf.c:119: enable: %s[%d] cmask check \
                         failed %d cid=%d want=%d got=%d\0";
            let param: [u64; 6] = [
                address(p.comm.as_ptr()),
                i64::from(p.pid).cast_unsigned(),
                i64::from(ret).cast_unsigned(),
                i64::from(mm.cid).cast_unsigned(),
                u64::from(mm.want),
                u64::from(mm.got),
            ];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 48);
            return 0;
        }
        store8(tctx, 8, 1);
        store8(tctx, 9, 1);
        0
    }

    #[inline(never)]
    fn enable_cmask_set_cmask(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        counters: &mut Counters,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let m = load64(context, 8);
        let mut mm = MaskMismatch {
            cid: 0,
            want: false,
            got: false,
        };
        let mut fp = MaybeUninit::<u64>::uninit();
        let _arena = &raw const ARENA;
        let tctx = lookup_task_ctx(p);
        if tctx.is_null() {
            return 0;
        }
        add_one(&mut counters.nr_set_cmask);
        if load8(tctx, 8) == 0 {
            let fmt = *b"enable_cmask.bpf.c:142: set_cmask: %s[%d] not \
                         enabled\0";
            let param: [u64; 2] =
                [address(p.comm.as_ptr()), i64::from(p.pid).cast_unsigned()];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
            return 0;
        }
        let ret = check_mask(p, m, fp.as_mut_ptr().cast(), &mut mm);
        if ret != 0 {
            let fmt = *b"enable_cmask.bpf.c:148: set_cmask: %s[%d] cmask \
                         check failed %d cid=%d want=%d got=%d\0";
            let param: [u64; 6] = [
                address(p.comm.as_ptr()),
                i64::from(p.pid).cast_unsigned(),
                i64::from(ret).cast_unsigned(),
                i64::from(mm.cid).cast_unsigned(),
                u64::from(mm.want),
                u64::from(mm.got),
            ];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 48);
            return 0;
        }
        if load8(tctx, 9) != 0 {
            // SAFETY: `check_mask` writes `fp` on the path that answers 0.
            if unsafe { fp.assume_init() } != load64(tctx, 0) {
                let fmt = *b"enable_cmask.bpf.c:155: set_cmask: %s[%d] \
                             initial mask differs from enable()\0";
                let param: [u64; 2] = [
                    address(p.comm.as_ptr()),
                    i64::from(p.pid).cast_unsigned(),
                ];
                scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
                return 0;
            }
            store8(tctx, 9, 0);
            add_one(&mut counters.nr_initial_set_cmask);
        }
        0
    }

    #[inline(never)]
    fn enable_cmask_set_weight(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
        counters: &mut Counters,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let tctx = lookup_task_ctx(p);
        if tctx.is_null() {
            return 0;
        }
        add_one(&mut counters.nr_set_weight);
        if load8(tctx, 9) != 0 {
            let fmt = *b"enable_cmask.bpf.c:174: set_weight: %s[%d] before \
                         the initial set_cmask()\0";
            let param: [u64; 2] =
                [address(p.comm.as_ptr()), i64::from(p.pid).cast_unsigned()];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
        }
        0
    }

    #[inline(never)]
    fn enable_cmask_runnable(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let tctx = lookup_task_ctx(p);
        if tctx.is_null() {
            return 0;
        }
        if load8(tctx, 9) != 0 {
            let fmt = *b"enable_cmask.bpf.c:187: runnable: %s[%d] before the \
                         initial set_cmask()\0";
            let param: [u64; 2] =
                [address(p.comm.as_ptr()), i64::from(p.pid).cast_unsigned()];
            scx_bpf_error_bstr(fmt.as_ptr(), param.as_ptr(), 16);
        }
        0
    }

    #[inline(never)]
    fn enable_cmask_disable(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let p = task_argument(context, 0);
        let tctx = lookup_task_ctx(p);
        if tctx.is_null() {
            return 0;
        }
        store8(tctx, 8, 0);
        store8(tctx, 9, 0);
        0
    }

    #[inline(never)]
    fn enable_cmask_exit(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
        uei: &mut UserExitInfo,
        uei_dump: &mut [u8; 1],
    ) -> u64 {
        let ei = trusted_argument::<ScxExitInfo>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .get();
        uei_record(uei, uei_dump, 0, ei);
        0
    }

    pending!(
        enable_cmask_init_task,
        enable_cmask_enable,
        enable_cmask_set_cmask,
        enable_cmask_set_weight,
        enable_cmask_runnable,
        enable_cmask_disable,
        enable_cmask_exit,
        => [LinuxSafe, XDP]
    );
};
