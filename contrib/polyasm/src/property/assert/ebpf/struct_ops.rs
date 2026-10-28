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
//!
//! The programs a source marks `__auxiliary` stand outside the family. The
//! argument array of a `struct_ops` program reads as `&[u8; N]`, 8 bytes per
//! argument, and a `__ref` argument (the `struct task_struct *task` of
//! `test_refcounted` and `test_return_ref_kptr`) as the raw pointer the
//! program releases through [`bpf_task_release`] or returns; an exit that
//! still holds it (`Unreleased reference id=1 alloc_insn=0`), an exit whose
//! `r0` the member's return type leaves out (`R0 is not a known value`,
//! `dereference of modified trusted_ptr_`), a tail call of a program that
//! takes one (`program with __ref argument cannot tail call`), a load of it
//! after its release (`Reference may already be released`), a store
//! through a plain BTF pointer the program walks to (`only read is
//! supported`) and a member the struct keeps closed or non-sleepable
//! (`attach to unsupported member`) read as [`ended`]; the exit of a member
//! returning a kptr reads as [`bounded`] with `[0, 0]` for a scalar.
//! `struct st_ops_args` holds `a`, 8 bytes at 0.

use core::ptr;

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
    fn test_unsupported_field_sleepable() -> u64 {
        ended()
    }

    #[inline(never)]
    fn untrusted_write(_skb: *mut u8, _sch: *const u8) -> u64 {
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
        _dummy: i32,
        task: *mut TaskStruct,
    ) -> u64 {
        bpf_task_release(task);
        bounded(1, 0, 0)
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn kptr_return_fail__local_kptr(
        _dummy: i32,
        task: *mut TaskStruct,
        local_type_id: u64,
    ) -> u64 {
        bpf_task_release(task);
        let _t = bpf_obj_new(local_type_id);
        ended()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn kptr_return_fail__nonzero_offset(
        _dummy: i32,
        _task: *mut TaskStruct,
    ) -> u64 {
        ended()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn kptr_return_fail__wrong_type(
        _dummy: i32,
        task: *mut TaskStruct,
        cgrp: *mut u8,
    ) -> u64 {
        let _ret = bpf_cgroup_acquire(cgrp);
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
    #[inline(never)]
    fn test_refcounted_multi(
        context: &[u8; 24],
        _prog_array: *const u8,
    ) -> u64 {
        let refcounted_task: *mut TaskStruct = ptr::with_exposed_provenance_mut(
            offset(load64(context.as_ptr(), 16)),
        );
        bpf_task_release(refcounted_task);
        ended();
        0
    }

    #[inline(never)]
    fn subprog_release(_context: &[u8; 16]) -> i32 {
        ended();
        0
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn refcounted_fail__global_subprog(context: &[u8; 16]) -> u64 {
        let task: *mut TaskStruct = ptr::with_exposed_provenance_mut(offset(
            load64(context.as_ptr(), 8),
        ));
        bpf_task_release(task);
        i64::from(subprog_release(context)).cast_unsigned()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn refcounted_fail__ref_leak(_dummy: i32, _task: *mut TaskStruct) -> u64 {
        ended()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn refcounted_fail__tail_call(
        context: &[u8; 16],
        _prog_array: *const u8,
    ) -> u64 {
        let task: *mut TaskStruct = ptr::with_exposed_provenance_mut(offset(
            load64(context.as_ptr(), 8),
        ));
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
    fn test_epilogue_exit(context: &[u8; 8]) -> u64 {
        let r1: *mut u8 = ptr::with_exposed_provenance_mut(offset(load64(
            context.as_ptr(),
            0,
        )));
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
    fn syscall_epilogue_exit0() -> u64 {
        let mut args: u64 = 1;
        i64::from(bpf_kfunc_st_ops_test_epilogue((&raw mut args).cast()))
            .cast_unsigned()
    }

    #[inline(never)]
    fn syscall_epilogue_exit1() -> u64 {
        let mut args: u64 = 0;
        i64::from(bpf_kfunc_st_ops_test_epilogue((&raw mut args).cast()))
            .cast_unsigned()
    }

    holds!(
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
            fn $name(context: &[u8; 8]) -> u64 {
                let r1: *mut u8 =
                    ptr::with_exposed_provenance_mut(offset(load64(context.as_ptr(), 0)));
                let r6 = r1;
                bpf_kfunc_st_ops_inc10(r1);
                let r1 = r6;
                i64::from(subprog(r1)).cast_unsigned()
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro run($($name:ident: $kfunc:ident;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let mut args: u64 = 0;
                i64::from($kfunc((&raw mut args).cast())).cast_unsigned()
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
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
    fn syscall_pro_epilogue() -> u64 {
        let mut args: u64 = 0;
        i64::from(bpf_kfunc_st_ops_test_pro_epilogue((&raw mut args).cast()))
            .cast_unsigned()
    }

    holds!(syscall_pro_epilogue => [LinuxSafe, XDP]);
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
            fn $name(context: *const u8) -> u64 {
                let mut r1 = address(context);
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

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro run($($name:ident: $kfunc:ident;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let mut args: u64 = 0;
                i64::from($kfunc((&raw mut args).cast())).cast_unsigned()
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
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
