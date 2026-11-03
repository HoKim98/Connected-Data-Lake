//! Global functions: the functions the kernel checks once against their
//! prototype alone, the arguments each prototype admits (memory or null,
//! non-null memory, the context of every program type, trusted, nullable
//! and untrusted kernel objects, dynptrs), the calls whose arguments fall
//! outside it, the global functions a dead path leaves unchecked, and the
//! frames and call chains global functions add to.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_global_subprogs.c`: `chained_global_func_calls_success`,
//!   `chained_global_func_calls_bad`, `guarded_unsupp_global_called`,
//!   `unguarded_unsupp_global_called`, `arg_tag_nullable_ptr_fail`,
//!   `anon_user_mem_invalid`, `anon_user_mem_valid`,
//!   `anon_user_mem_huge_size_invalid`, `arg_tag_nonnull_ptr_good`,
//!   `arg_tag_nonnull_ptr_null_bad`, `arg_tag_ctx_raw_tp`,
//!   `arg_tag_ctx_raw_tp_writable`, `arg_tag_ctx_raw_tp_btf`, `arg_tag_ctx_tp`,
//!   `arg_tag_ctx_kprobe`, `arg_tag_ctx_perf`, `arg_tag_ctx_iter_task`,
//!   `arg_tag_ctx_fentry`, `arg_tag_ctx_fexit`, `arg_tag_ctx_fmod_ret`,
//!   `arg_tag_ctx_lsm`, `arg_tag_ctx_struct_ops`, `arg_tag_ctx_syscall`,
//!   `arg_tag_ctx_syscall_bpf_for`, `arg_tag_ctx_syscall_tailcall`,
//!   `arg_tag_ctx_syscall_tailcall_fixed_off_bad`,
//!   `arg_tag_ctx_syscall_tailcall_var_off_bad`,
//!   `arg_tag_ctx_syscall_fixed_off_bad`, `arg_tag_ctx_syscall_var_off_bad`,
//!   `arg_tag_dynptr`, `return_from_void_global`; the tail call target
//!   `syscall_tailcall_target` (`__auxiliary`) stands in the slot of
//!   `syscall_prog_array`.
//! - `progs/verifier_global_ptr_args.c`: `trusted_task_arg_nullable`,
//!   `null_btf_id_arg_global_subprog`, `trusted_task_arg_nonnull_fail1`,
//!   `trusted_task_arg_nonnull_fail2`, `trusted_task_arg_nonnull`,
//!   `flavor_ptr_nullable`, `flavor_ptr_nonnull`, `trusted_destroy_fail`,
//!   `trusted_acq_rel`, `untrusted_bad_tags`, `untrusted_bad_type`,
//!   `trusted_to_untrusted`, `anything_to_untrusted`, `untrusted_to_trusted`,
//!   `trusted_to_untrusted_mem`, `trusted_btf_field_to_writable_mem`,
//!   `anything_to_untrusted_mem`, `pkt_ptr_to_global_mem_arg_no_change`,
//!   `pkt_ptr_to_global_mem_arg_changes_data`.
//! - `progs/verifier_btf_unreliable_prog.c`: `btf_unreliable_kprobe`.
//! - `progs/test_global_func1.c`: `global_func1`.
//! - `progs/test_global_func2.c`: `global_func2`.
//! - `progs/test_global_func3.c`: `global_func3`.
//! - `progs/test_global_func4.c`: `global_func4`.
//! - `progs/test_global_func5.c`: `global_func5`.
//! - `progs/test_global_func6.c`: `global_func6`.
//! - `progs/test_global_func7.c`: `global_func7`.
//! - `progs/test_global_func8.c`: `global_func8`.
//! - `progs/test_global_func9.c`: `global_func9`.
//! - `progs/test_global_func10.c`: `global_func10`.
//! - `progs/test_global_func11.c`: `global_func11`.
//! - `progs/test_global_func12.c`: `global_func12`.
//! - `progs/test_global_func13.c`: `global_func13`.
//! - `progs/test_global_func14.c`: `global_func14`.
//! - `progs/test_global_func15.c`: `global_func15`,
//!   `global_func15_tricky_pruning`.
//! - `progs/test_global_func16.c`: `global_func16`.
//! - `progs/test_global_func17.c`: `global_func17`.
//! - `progs/test_global_func_ctx_args.c`: `kprobe_typedef_ctx`,
//!   `kprobe_resolved_ctx`, `kprobe_workaround_ctx`, `raw_tp_ctx`,
//!   `raw_tp_writable_ctx`, `perf_event_ctx`, `arg_tag_ctx_raw_tp`,
//!   `arg_tag_ctx_perf`, `arg_tag_ctx_kprobe`.
//! - `progs/test_global_func_deep_stack.c`: `global_func_deep_stack_success`,
//!   `global_func_deep_stack_fail`.
//! - `progs/test_global_func_args.c`, with the verdict
//!   `prog_tests/global_func_args.c` states on its load: `test_cls`.
//!
//! The contexts stand as the kernel sizes them: `struct __sk_buff` 192
//! bytes (`len` 0, `ifindex` 40, `tc_index` 44, `family` 140, `data` 76,
//! `data_end` 80), the record of a `tracepoint` ([`TraceEntry`], 8192 bytes),
//! the 96 bytes of a `raw_tp`, `struct pt_regs` 168 bytes, `struct
//! bpf_perf_event_data` 184 bytes and the 65535 bytes of a `syscall` program
//! ([`Syscall`]). A `cgroup_skb` and an `iter` program return 0 or 1, an
//! `fentry` and an `fexit` program 0, and an `lsm` hook that returns an error
//! number `[-4095, 0]`.

use core::{mem::MaybeUninit, ptr};

use super::*;

/// The 4-byte field at `off` of the `struct __sk_buff` the pointer
/// addresses, read as the `int` the source names (`skb->len` at 0,
/// `skb->ifindex` at 40, `skb->family` at 140).
#[inline(always)]
fn skb_field<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32>(
    skb: *const SkBuff<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
    off: isize,
) -> i32 {
    low32(load32(skb.cast::<u8>(), off)).cast_signed()
}

/// `progs/verifier_global_subprogs.c:48` and `:73`,
/// `chained_global_func_calls_success` and `chained_global_func_calls_bad`:
/// the global `global_calls_good_only` returns `global_good`, which returns
/// `arr[0]` of the global `int arr[1]`, and the main program adds
/// `global_dead` (`arr[0] * 2`) where the frozen `call_dead_subprog` stands
/// true; the global `global_calls_bad` adds `global_good` and `global_bad`,
/// which returns `arr[unkn_idx]` for the global `int unkn_idx`.
/// `SEC("?raw_tp") __success __log_level(6)
/// __msg("('global_calls_good_only') is global and assumed valid.")
/// __msg("Validating global_good() func") __msg("('global_good') is safe for
/// any args that match its prototype")` with the instruction counts per
/// function, and `__failure __log_level(2) __msg("('global_calls_bad') is
/// global and assumed valid.") __msg("Validating global_bad() func")
/// __msg("math between map_value pointer and register")`: the kernel loads
/// the first program and ends the second.
const _: () = {
    static mut ARR: [i32; 1] = [0; 1];
    static mut UNKN_IDX: i32 = 0;
    const CALL_DEAD_SUBPROG: bool = false;

    #[inline(never)]
    fn global_bad() -> i64 {
        global();
        let arr = &raw const ARR;
        let unkn_idx = &raw const UNKN_IDX;
        // SAFETY: `arr` and `unkn_idx` name the globals `arr` and `unkn_idx`
        // of the program, which it reads alone.
        unsafe {
            i64::from((*arr)[offset(i64::from(*unkn_idx).cast_unsigned())])
        }
    }

    #[inline(never)]
    fn global_good() -> i64 {
        global();
        let arr = &raw const ARR;
        // SAFETY: `arr` names the global `arr` of the program, which it
        // reads alone.
        unsafe { i64::from((*arr)[0]) }
    }

    #[inline(never)]
    fn global_calls_bad() -> i64 {
        global();
        global_good().wrapping_add(global_bad())
    }

    #[inline(never)]
    fn global_calls_good_only() -> i64 {
        global();
        global_good()
    }

    #[inline(never)]
    fn global_dead() -> i64 {
        global();
        let arr = &raw const ARR;
        // SAFETY: `arr` names the global `arr` of the program, which it
        // reads alone.
        unsafe { i64::from((*arr)[0]).wrapping_mul(2) }
    }

    #[inline(never)]
    fn chained_global_func_calls_success(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut sum: i64 = 0;
        if CALL_DEAD_SUBPROG {
            sum = sum.wrapping_add(global_dead());
        }
        u64::from(low32(
            global_calls_good_only().wrapping_add(sum).cast_unsigned(),
        ))
    }

    #[inline(never)]
    fn chained_global_func_calls_bad(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        u64::from(low32(global_calls_bad().cast_unsigned()))
    }

    holds!(chained_global_func_calls_success => [LinuxSafe, XDP]);
    breaks!(chained_global_func_calls_bad => [LinuxSafe, XDP]);
};

/// `progs/verifier_global_subprogs.c:97` and `:106`,
/// `guarded_unsupp_global_called` and `unguarded_unsupp_global_called`: the
/// global `global_unsupp(const int *mem)` returns 0 for null and `mem[100]`
/// otherwise; the first program calls it with null where the frozen
/// `skip_unsupp_global` (true) stands false, and the second calls it with
/// the 4-byte frame local `x = 0`. `SEC("?raw_tp") __success` and
/// `__failure __log_level(2) __msg("Func#1 ('global_unsupp') is global and
/// assumed valid.") __msg("Validating global_unsupp() func#1...")
/// __msg("value is outside of the allowed memory range")`: the kernel loads
/// the first program, which leaves the function unchecked, and ends the
/// second.
const _: () = {
    const SKIP_UNSUPP_GLOBAL: bool = true;

    #[inline(never)]
    fn global_unsupp(mem: *const i32) -> i32 {
        global();
        if mem.is_null() {
            return 0;
        }
        // SAFETY: `mem` names memory of 4 bytes, the argument the kernel
        // checks against the prototype.
        unsafe { mem.wrapping_add(100).read() }
    }

    #[inline(never)]
    fn guarded_unsupp_global_called(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        if !SKIP_UNSUPP_GLOBAL {
            return u64::from(global_unsupp(ptr::null()).cast_unsigned());
        }
        0
    }

    #[inline(never)]
    fn unguarded_unsupp_global_called(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let x: i32 = 0;
        u64::from(global_unsupp(&x).cast_unsigned())
    }

    holds!(guarded_unsupp_global_called => [LinuxSafe, XDP]);
    breaks!(unguarded_unsupp_global_called => [LinuxSafe, XDP]);
};

/// `progs/verifier_global_subprogs.c:125`, `arg_tag_nullable_ptr_fail`: the
/// global `subprog_nullable_ptr_bad(int *p)` returns `(*p) * 2`, the load ahead
/// of any null check, called with the frame local `x = 42`. `SEC("?raw_tp")
/// __failure __log_level(2) __msg("invalid mem access 'mem_or_null'")`: the
/// kernel ends the load, the prototype admitting null.
const _: () = {
    #[inline(never)]
    fn subprog_nullable_ptr_bad(p: *const i32) -> i32 {
        global();
        // SAFETY: `p` names null or memory of 4 bytes, the argument the
        // kernel checks against the prototype.
        unsafe { p.read() }.wrapping_mul(2)
    }

    #[inline(never)]
    fn arg_tag_nullable_ptr_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let x: i32 = 42;
        u64::from(subprog_nullable_ptr_bad(&x).cast_unsigned())
    }

    breaks!(arg_tag_nullable_ptr_fail => [LinuxSafe, XDP]);
};

/// `progs/verifier_global_subprogs.c:144` to `:168`, `anon_user_mem_invalid`,
/// `anon_user_mem_valid` and `anon_user_mem_huge_size_invalid`: the global
/// `subprog_user_anon_mem(user_struct_t *t)` returns `t->x`, or 0 for null;
/// a `tracepoint` program hands it the context pointer, or the frame local
/// `t = { .x = 42 }`; and the global `subprog_user_anon_mem_huge(int
/// (*p)[0x3fffffff])` takes the 4-byte frame local `tiny` cast to that
/// pointer type. `__failure __log_level(2) __msg("Caller passes invalid args
/// into func#1 ('subprog_user_anon_mem')")`, `__success __log_level(2)
/// __msg("Func#1 ('subprog_user_anon_mem') is safe for any args that match
/// its prototype")` and `__failure __log_level(2) __msg("R1 memory size
/// 4294967292 is too large")`: the kernel loads the second program and ends
/// the first and the third, the call of the third naming 4294967292 bytes of
/// memory.
const _: () = {
    #[repr(C)]
    struct UserStructT {
        x: i32,
    }

    #[inline(never)]
    fn subprog_user_anon_mem(t: *const UserStructT) -> i32 {
        global();
        if t.is_null() {
            return 0;
        }
        // SAFETY: `t` names memory of 4 bytes, the argument the kernel
        // checks against the prototype.
        unsafe { (*t).x }
    }

    #[inline(never)]
    fn anon_user_mem_invalid(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        u64::from(
            subprog_user_anon_mem(ptr::from_ref(context).cast())
                .cast_unsigned(),
        )
    }

    #[inline(never)]
    fn anon_user_mem_valid(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let t = UserStructT { x: 42 };
        u64::from(subprog_user_anon_mem(&t).cast_unsigned())
    }

    #[inline(never)]
    fn anon_user_mem_huge_size_invalid(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let tiny: i32 = 42;
        let _p = ptr::from_ref(&tiny);
        ended()
    }

    pending!(anon_user_mem_valid => [LinuxSafe, XDP]);
    breaks!(
        anon_user_mem_invalid,
        anon_user_mem_huge_size_invalid,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_global_subprogs.c:187` and `:196`,
/// `arg_tag_nonnull_ptr_good` and `arg_tag_nonnull_ptr_null_bad`: the global
/// `subprog_nonnull_ptr_good(int *p1 __arg_nonnull, int *p2
/// __arg_nonnull)` returns `(*p1) * (*p2)`, called with the global `x = 47`
/// and the frame local `y = 74`, or with null and `y`. `SEC("?raw_tp")
/// __success __log_level(2)` and `__failure __log_level(2) __msg("R1 is
/// expected to be non-NULL")`: the kernel loads the first program and ends
/// the second.
const _: () = {
    #[inline(never)]
    fn subprog_nonnull_ptr_good(p1: &i32, p2: &i32) -> i32 {
        global();
        (*p1).wrapping_mul(*p2)
    }

    #[inline(never)]
    fn arg_tag_nonnull_ptr_good(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        x: &i32,
    ) -> u64 {
        let y: i32 = 74;
        u64::from(subprog_nonnull_ptr_good(x, &y).cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_nonnull_ptr_null_bad(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let _y: i32 = 74;
        ended()
    }

    pending!(arg_tag_nonnull_ptr_good => [LinuxSafe, XDP]);
    breaks!(arg_tag_nonnull_ptr_null_bad => [LinuxSafe, XDP]);
};

/// `progs/verifier_global_subprogs.c:224` to `:389`, `arg_tag_ctx_raw_tp`,
/// `arg_tag_ctx_raw_tp_writable`, `arg_tag_ctx_raw_tp_btf`,
/// `arg_tag_ctx_tp`, `arg_tag_ctx_kprobe`, `arg_tag_ctx_perf`,
/// `arg_tag_ctx_iter_task`, `arg_tag_ctx_fentry`, `arg_tag_ctx_fexit`,
/// `arg_tag_ctx_fmod_ret`, `arg_tag_ctx_lsm`, `arg_tag_ctx_struct_ops` and
/// `arg_tag_ctx_syscall`: each program type hands its context to global
/// functions that take it through `__arg_ctx`, under `void *` or the
/// canonical type of the context: `subprog_ctx_tag`, which answers
/// `bpf_get_stack(ctx, stack, sizeof(stack), 0)` for the global `long
/// stack[128]`, and functions that return 0 (`raw_tp_canonical`,
/// `raw_tp_u64_array`, `tp_whatever`, `kprobe_subprog_pt_regs`,
/// `kprobe_subprog_typedef`, `perf_subprog_regs`, `perf_subprog_typedef`,
/// `perf_subprog_canonical`, `iter_subprog_void`, `iter_subprog_typed`,
/// `tracing_subprog_void`, `tracing_subprog_u64`); the program returns the
/// sum, that sum `& 1` for `iter/task`, adds it to the global `acc` and
/// returns 0 for `fentry` and `fexit`, and turns it into -1 outside `[-4095,
/// 0]` (`set_if_not_errno_or_zero`) for `lsm/bpf`. `__success
/// __log_level(2)` (thirteen times): the kernel loads the thirteen programs.
const _: () = {
    static mut STACK: [i64; 128] = [0; 128];

    #[inline(never)]
    fn subprog_ctx_tag<C>(ctx: *const C) -> i32 {
        global();
        let stack = (&raw mut STACK).cast::<u8>();
        low32(bpf_get_stack(ctx.cast(), stack, 1024, 0)).cast_signed()
    }

    #[inline(never)]
    fn raw_tp_canonical<C>(_ctx: *const C) -> i32 {
        global();
        0
    }

    #[inline(never)]
    fn raw_tp_u64_array<C>(_ctx: *const C) -> i32 {
        global();
        0
    }

    #[inline(never)]
    fn tp_whatever<C>(_ctx: *const C) -> i32 {
        global();
        0
    }

    #[inline(never)]
    fn kprobe_subprog_pt_regs(
        _ctx: *const PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> i32 {
        global();
        0
    }

    #[inline(never)]
    fn kprobe_subprog_typedef(
        _ctx: *const PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> i32 {
        global();
        0
    }

    #[inline(never)]
    fn perf_subprog_regs(
        _ctx: *const BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> i32 {
        global();
        0
    }

    #[inline(never)]
    fn perf_subprog_typedef(
        _ctx: *const BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> i32 {
        global();
        0
    }

    #[inline(never)]
    fn perf_subprog_canonical(
        _ctx: *const BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> i32 {
        global();
        0
    }

    #[inline(never)]
    fn iter_subprog_void(
        _ctx: *const BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Task,
        >,
    ) -> i32 {
        global();
        0
    }

    #[inline(never)]
    fn iter_subprog_typed(
        _ctx: *const BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Task,
        >,
    ) -> i32 {
        global();
        0
    }

    #[inline(never)]
    fn tracing_subprog_void<C>(_ctx: *const C) -> i32 {
        global();
        0
    }

    #[inline(never)]
    fn tracing_subprog_u64<C>(_ctx: *const C) -> i32 {
        global();
        0
    }

    #[inline(never)]
    fn arg_tag_ctx_raw_tp(
        ctx: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        let sum = subprog_ctx_tag(ctx)
            .wrapping_add(raw_tp_canonical(ctx))
            .wrapping_add(raw_tp_u64_array(ctx));
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_ctx_raw_tp_writable(
        ctx: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE>,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        let sum = subprog_ctx_tag(ctx)
            .wrapping_add(raw_tp_canonical(ctx))
            .wrapping_add(raw_tp_u64_array(ctx));
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_ctx_raw_tp_btf(
        ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP>,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        let sum = subprog_ctx_tag(ctx)
            .wrapping_add(raw_tp_canonical(ctx))
            .wrapping_add(raw_tp_u64_array(ctx));
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_ctx_tp(ctx: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>) -> u64 {
        let ctx = ptr::from_ref(ctx);
        let sum = subprog_ctx_tag(ctx).wrapping_add(tp_whatever(ctx));
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_ctx_kprobe(ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        let ctx = ptr::from_ref(ctx);
        let sum = subprog_ctx_tag(ctx)
            .wrapping_add(kprobe_subprog_pt_regs(ctx))
            .wrapping_add(kprobe_subprog_typedef(ctx));
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_ctx_perf(
        ctx: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        let sum = subprog_ctx_tag(ctx)
            .wrapping_add(perf_subprog_regs(ctx))
            .wrapping_add(perf_subprog_typedef(ctx))
            .wrapping_add(perf_subprog_canonical(ctx));
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_ctx_iter_task(
        ctx: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::Task,
        >,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        let sum =
            iter_subprog_void(ctx).wrapping_add(iter_subprog_typed(ctx)) & 1;
        bounded(u64::from(sum.cast_unsigned()), 0, 1)
    }

    #[inline(never)]
    fn arg_tag_ctx_fentry(
        ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        acc: &mut i32,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        *acc = (*acc).wrapping_add(
            tracing_subprog_void(ctx).wrapping_add(tracing_subprog_u64(ctx)),
        );
        bounded(0, 0, 0)
    }

    #[inline(never)]
    fn arg_tag_ctx_fexit(
        ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT>,
        acc: &mut i32,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        *acc = (*acc).wrapping_add(
            tracing_subprog_void(ctx).wrapping_add(tracing_subprog_u64(ctx)),
        );
        bounded(0, 0, 0)
    }

    #[inline(never)]
    fn arg_tag_ctx_fmod_ret(
        ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_MODIFY_RETURN>,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        let sum =
            tracing_subprog_void(ctx).wrapping_add(tracing_subprog_u64(ctx));
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_ctx_lsm(
        ctx: &BpfRawTracepointArgs<5, BPF_PROG_TYPE_LSM, BPF_LSM_MAC, lsm::Bpf>,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        let mut ret = i64::from(
            tracing_subprog_void(ctx).wrapping_add(tracing_subprog_u64(ctx)),
        );
        if ret < -4095 || ret > 0 {
            ret = -1;
        }
        bounded(ret.cast_unsigned(), -4095, 0)
    }

    #[inline(never)]
    fn arg_tag_ctx_struct_ops(
        ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        let sum =
            tracing_subprog_void(ctx).wrapping_add(tracing_subprog_u64(ctx));
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_ctx_syscall(ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let ctx = ptr::from_ref(ctx);
        let sum = tracing_subprog_void(ctx)
            .wrapping_add(tracing_subprog_u64(ctx))
            .wrapping_add(tp_whatever(ctx));
        u64::from(sum.cast_unsigned())
    }

    holds!(
        arg_tag_ctx_raw_tp_writable,
        arg_tag_ctx_raw_tp_btf,
        arg_tag_ctx_tp,
        arg_tag_ctx_iter_task,
        arg_tag_ctx_fentry,
        arg_tag_ctx_fexit,
        arg_tag_ctx_fmod_ret,
        arg_tag_ctx_lsm,
        arg_tag_ctx_struct_ops,
        arg_tag_ctx_syscall,
        => [LinuxSafe, XDP]
    );
    holds!(arg_tag_ctx_raw_tp, arg_tag_ctx_kprobe, arg_tag_ctx_perf => [LinuxSafe, XDP]);
};

/// `progs/verifier_global_subprogs.c:407` to `:477`,
/// `arg_tag_ctx_syscall_bpf_for`, `arg_tag_ctx_syscall_tailcall`,
/// `arg_tag_ctx_syscall_tailcall_fixed_off_bad`,
/// `arg_tag_ctx_syscall_tailcall_var_off_bad`,
/// `arg_tag_ctx_syscall_fixed_off_bad` and
/// `arg_tag_ctx_syscall_var_off_bad`: the global `syscall_array_bpf_for(void
/// *ctx __arg_ctx)` multiplies each of the first 100 `int` of the context by
/// its index under `bpf_for(i, 0, 100)`; a `syscall` program hands it its
/// context; `bpf_tail_call` takes the context, the context moved by 8 or by
/// `bpf_get_prandom_u32() & 4`, with `syscall_prog_array` and index 0; and
/// `subprog_ctx_tag` takes the context moved by 8 or by
/// `bpf_get_prandom_u32() & 4`. `SEC("?syscall") __success __log_level(2)`
/// (twice) and `__failure __log_level(2)` with `__msg("dereference of
/// modified ctx ptr R1 off=8 disallowed")` and `__msg("variable ctx access
/// var_off=(0x0; 0x4) disallowed")` (twice each): the kernel loads the
/// first two programs and ends the other four.
const _: () = {
    static SYSCALL_PROG_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    static mut STACK: [i64; 128] = [0; 128];

    #[inline(never)]
    fn subprog_ctx_tag(ctx: *const Syscall<BPF_PROG_TYPE_SYSCALL>) -> i32 {
        global();
        let stack = (&raw mut STACK).cast::<u8>();
        low32(bpf_get_stack(ctx.cast(), stack, 1024, 0)).cast_signed()
    }

    #[inline(never)]
    fn syscall_array_bpf_for(ctx: *mut Syscall<BPF_PROG_TYPE_SYSCALL>) -> i32 {
        global();
        let arr = ctx.cast::<u8>();
        let mut it = 0_u64;
        let it = (&raw mut it).cast::<u8>();
        bpf_iter_num_new(it, 0, 100);
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if i < 0 || i >= 100 {
                break;
            }
            let element =
                arr.wrapping_add(offset(u64::from(i.cast_unsigned()) * 4));
            let value = low32(load32(element, 0)).cast_signed().wrapping_mul(i);
            store32(element, 0, u64::from(value.cast_unsigned()));
        }
        bpf_iter_num_destroy(it);
        0
    }

    #[inline(never)]
    fn arg_tag_ctx_syscall_bpf_for(
        ctx: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        u64::from(syscall_array_bpf_for(ptr::from_mut(ctx)).cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_ctx_syscall_tailcall(
        ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let syscall_prog_array = &raw const SYSCALL_PROG_ARRAY;
        bpf_tail_call(ctx, syscall_prog_array, 0);
        0
    }

    #[inline(never)]
    fn arg_tag_ctx_syscall_tailcall_fixed_off_bad(
        ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let syscall_prog_array = &raw const SYSCALL_PROG_ARRAY;
        let mut p = ctx;
        p = p.wrapping_add(8);
        bpf_tail_call(p, syscall_prog_array, 0);
        0
    }

    #[inline(never)]
    fn arg_tag_ctx_syscall_tailcall_var_off_bad(
        ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let syscall_prog_array = &raw const SYSCALL_PROG_ARRAY;
        let mut off = u64::from(random);
        let mut p = ctx;
        off &= 4;
        p = p.wrapping_add(offset(off));
        bpf_tail_call(p, syscall_prog_array, 0);
        0
    }

    #[inline(never)]
    fn arg_tag_ctx_syscall_fixed_off_bad(
        ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let mut p = ctx;
        p = p.wrapping_add(8);
        u64::from(subprog_ctx_tag(p.cast()).cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_ctx_syscall_var_off_bad(
        ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let mut off = u64::from(random);
        let mut p = ctx;
        off &= 4;
        p = p.wrapping_add(offset(off));
        u64::from(subprog_ctx_tag(p.cast()).cast_unsigned())
    }

    holds!(arg_tag_ctx_syscall_tailcall => [LinuxSafe, XDP]);
    pending!(arg_tag_ctx_syscall_bpf_for => [LinuxSafe, XDP]);
    breaks!(
        arg_tag_ctx_syscall_tailcall_fixed_off_bad,
        arg_tag_ctx_syscall_tailcall_var_off_bad,
        arg_tag_ctx_syscall_fixed_off_bad,
        arg_tag_ctx_syscall_var_off_bad,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_global_subprogs.c:509` and `:525`, `arg_tag_dynptr` and
/// `return_from_void_global`: an XDP program initializes the dynptr `dptr`
/// over its packet through `bpf_dynptr_from_xdp(ctx, 0, &dptr)` and hands it
/// to the global `subprog_dynptr(struct bpf_dynptr *dptr)`, which loads the
/// first `long` of `bpf_dynptr_data(dptr, 0, 8)` and of `bpf_dynptr_slice(dptr,
/// 0, &buf, 8)` past their null checks; and a `tc` program calls the `void`
/// global `foo` and moves `r0` into `r1`. `__success __log_level(2)` and
/// `__failure __msg("R0 !read_ok")`: the kernel loads the first program and
/// ends the second.
const _: () = {
    #[inline(never)]
    fn subprog_dynptr(dptr: *const u8) -> i32 {
        global();
        let mut buf = [0_i64; 1];
        let d = bpf_dynptr_data(dptr, 0, 8);
        if d.is_null() {
            return 0;
        }
        let mut t = load64(d, 0).wrapping_add(1);
        let d = bpf_dynptr_slice(dptr, 0, buf.as_mut_ptr().cast(), 8);
        if d.is_null() {
            return low32(t).cast_signed();
        }
        t = load64(d, 0).wrapping_add(2);
        low32(t).cast_signed()
    }

    #[inline(never)]
    fn arg_tag_dynptr(ctx: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let mut dptr = MaybeUninit::<[u8; 16]>::uninit();
        let dptr = dptr.as_mut_ptr().cast::<u8>();
        bpf_dynptr_from_xdp(ctx, 0, dptr);
        u64::from(subprog_dynptr(dptr).cast_unsigned())
    }

    #[inline(never)]
    fn foo() {
        global();
    }

    #[inline(never)]
    fn return_from_void_global(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        foo();
        let _r1 = ended();
        0
    }

    pending!(arg_tag_dynptr => [LinuxSafe, XDP]);
    breaks!(return_from_void_global => [LinuxSafe, XDP]);
};

/// `progs/verifier_global_ptr_args.c:27` and `:63`,
/// `trusted_task_arg_nullable` and `null_btf_id_arg_global_subprog`: the
/// global `subprog_trusted_task_nullable(struct task_struct *task
/// __arg_trusted __arg_nullable)` returns `task->pid + task->tgid`, or 0 for
/// null, and `subprog_trusted_task_nullable_extra_layer` adds its answers
/// for `task` and for null; a `tp_btf/task_newtask` program hands them
/// null, the running task `t1`, and the reference `t2` that
/// `bpf_task_acquire(t1)` answers before and past its null check, then
/// releases `t2`; and a program hands `r1` to the first function, `r1` at
/// 42 where `bpf_get_prandom_u32() > 42` and 0 otherwise.
/// `SEC("?tp_btf/task_newtask") __success __log_level(2)
/// __msg("Validating subprog_trusted_task_nullable() func#1...") __msg(":
/// R1=trusted_ptr_or_null_task_struct(")` and `__failure
/// __flag(BPF_F_TEST_STATE_FREQ) __msg("R1 type=scalar expected=ptr_,
/// trusted_ptr_, rcu_ptr_")`: the kernel loads the first program and ends
/// the second.
const _: () = {
    #[inline(never)]
    fn subprog_trusted_task_nullable(task: Option<&kernel::TaskStruct>) -> i32 {
        global();
        let Some(task) = task else {
            return 0;
        };
        task.pid.wrapping_add(task.tgid)
    }

    #[inline(never)]
    fn subprog_trusted_task_nullable_extra_layer(
        task: Option<&kernel::TaskStruct>,
    ) -> i32 {
        global();
        subprog_trusted_task_nullable(task)
            .wrapping_add(subprog_trusted_task_nullable(None))
    }

    #[inline(never)]
    fn trusted_task_arg_nullable(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let t1 = bpf_get_current_task_btf();
        let t2 = bpf_task_acquire(t1);
        let t2_ref = t2.as_deref();
        let mut res: i32 = 0;
        res = res.wrapping_add(subprog_trusted_task_nullable(None));
        res = res.wrapping_add(subprog_trusted_task_nullable(Some(t1)));
        res = res
            .wrapping_add(subprog_trusted_task_nullable_extra_layer(Some(t1)));
        res = res.wrapping_add(subprog_trusted_task_nullable(t2_ref));
        res =
            res.wrapping_add(subprog_trusted_task_nullable_extra_layer(t2_ref));
        if let Some(t2) = t2 {
            res = res.wrapping_add(subprog_trusted_task_nullable(Some(&t2)));
            res = res.wrapping_add(subprog_trusted_task_nullable_extra_layer(
                Some(&t2),
            ));
            bpf_task_release(t2);
        }
        u64::from(res.cast_unsigned())
    }

    #[inline(never)]
    fn null_btf_id_arg_global_subprog(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        random: u64,
    ) -> u64 {
        let r0 = random;
        let mut r1: u64 = 42;
        'l1: {
            if r0 > 42 {
                break 'l1;
            }
            r1 = 0;
        }
        // SAFETY: the call hands `r1` to a parameter the kernel takes as a
        // trusted task or null.
        let task = unsafe {
            ptr::with_exposed_provenance::<kernel::TaskStruct>(offset(r1))
                .as_ref()
        };
        subprog_trusted_task_nullable(task);
        0
    }

    pending!(trusted_task_arg_nullable => [LinuxSafe, XDP]);
    breaks!(null_btf_id_arg_global_subprog => [LinuxSafe, XDP]);
};

/// `progs/verifier_global_ptr_args.c:88` to `:118`,
/// `trusted_task_arg_nonnull_fail1`, `trusted_task_arg_nonnull_fail2` and
/// `trusted_task_arg_nonnull`: the global
/// `subprog_trusted_task_nonnull(struct task_struct *task __arg_trusted)`
/// returns `task->pid + task->tgid`; a `kprobe` program hands it null; a
/// `tp_btf/task_newtask` program hands it the answer of `bpf_task_acquire`
/// before its null check and releases it past the check; and a `kprobe`
/// program hands it the running task. `__failure __log_level(2) __msg("R1
/// type=scalar expected=ptr_, trusted_ptr_, rcu_ptr_") __msg("Caller passes
/// invalid args into func#1 ('subprog_trusted_task_nonnull')")`, `__failure
/// __log_level(2) __msg("R1 type=trusted_ptr_or_null_ expected=ptr_,
/// trusted_ptr_, rcu_ptr_")` with the same second line, and `__success
/// __log_level(2) __msg("Validating subprog_trusted_task_nonnull()
/// func#1...") __msg(": R1=trusted_ptr_task_struct(")`: the kernel loads
/// the third program and ends the first two.
const _: () = {
    #[inline(never)]
    fn subprog_trusted_task_nonnull(task: &kernel::TaskStruct) -> i32 {
        global();
        task.pid.wrapping_add(task.tgid)
    }

    #[inline(never)]
    fn trusted_task_arg_nonnull_fail1(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn trusted_task_arg_nonnull_fail2(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let t = bpf_get_current_task_btf();
        let nullable = bpf_task_acquire(t);
        let raw = nullable.map_or(ptr::null_mut(), Referenced::into_raw);
        // SAFETY: the call hands the answer of `bpf_task_acquire`, null or
        // a task, to a parameter the kernel takes as a trusted task.
        let res = subprog_trusted_task_nonnull(unsafe { &*raw });
        if !raw.is_null() {
            bpf_task_release(Referenced::from_raw(raw));
        }
        u64::from(res.cast_unsigned())
    }

    #[inline(never)]
    fn trusted_task_arg_nonnull(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> u64 {
        let t = bpf_get_current_task_btf();
        u64::from(subprog_trusted_task_nonnull(t).cast_unsigned())
    }

    pending!(trusted_task_arg_nonnull => [LinuxSafe, XDP]);
    breaks!(
        trusted_task_arg_nonnull_fail1,
        trusted_task_arg_nonnull_fail2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_global_ptr_args.c:142` and `:160`, `flavor_ptr_nullable`
/// and `flavor_ptr_nonnull`: a sleepable `uprobe.s` program hands the
/// running task, as the local flavor `struct task_struct___local`, to the
/// global `subprog_nullable_task_flavor(... __arg_trusted __arg_nullable)`,
/// which returns 0 for null, or to `subprog_nonnull_task_flavor(...
/// __arg_trusted)`; each copies 16 bytes of user memory at null into its
/// frame array `buf` through `bpf_copy_from_user_task(&buf, sizeof(buf),
/// NULL, task, 0)`. `__success __log_level(2)` with `__msg("Validating
/// subprog_nullable_task_flavor() func#1...") __msg(":
/// R1=trusted_ptr_or_null_task_struct(")` and `__msg("Validating
/// subprog_nonnull_task_flavor() func#1...") __msg(":
/// R1=trusted_ptr_task_struct(")`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn subprog_nullable_task_flavor(task: Option<&kernel::TaskStruct>) -> i32 {
        global();
        let mut buf = MaybeUninit::<[u8; 16]>::uninit();
        let Some(task) = task else {
            return 0;
        };
        let answer = bpf_copy_from_user_task(
            buf.as_mut_ptr().cast(),
            16,
            ptr::null(),
            task,
            0,
        )
        .cast_signed();
        low32(answer.cast_unsigned()).cast_signed()
    }

    #[inline(never)]
    fn flavor_ptr_nullable(_context: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        let t = bpf_get_current_task_btf();
        u64::from(subprog_nullable_task_flavor(Some(t)).cast_unsigned())
    }

    #[inline(never)]
    fn subprog_nonnull_task_flavor(task: &kernel::TaskStruct) -> i32 {
        global();
        let mut buf = MaybeUninit::<[u8; 16]>::uninit();
        let answer = bpf_copy_from_user_task(
            buf.as_mut_ptr().cast(),
            16,
            ptr::null(),
            task,
            0,
        )
        .cast_signed();
        low32(answer.cast_unsigned()).cast_signed()
    }

    #[inline(never)]
    fn flavor_ptr_nonnull(_context: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        let t = bpf_get_current_task_btf();
        u64::from(subprog_nonnull_task_flavor(t).cast_unsigned())
    }

    pending!(flavor_ptr_nullable, flavor_ptr_nonnull => [LinuxSafe, XDP]);
};

/// `progs/verifier_global_ptr_args.c:178` and `:199`, `trusted_destroy_fail`
/// and `trusted_acq_rel`: a `tp_btf/task_newtask` program (`BPF_PROG` with
/// the trusted `task` and `clone_flags`) hands `task` to the global
/// `subprog_trusted_destroy(... __arg_trusted)`, which releases it through
/// `bpf_task_release`, or to `subprog_trusted_acq_rel(... __arg_trusted)`,
/// which acquires its own reference through `bpf_task_acquire` and releases
/// it past the null check. `__failure __log_level(2) __msg("release kfunc
/// bpf_task_release expects referenced PTR_TO_BTF_ID passed to R1")` and
/// `__success __log_level(2)`: the kernel ends the first load and loads the
/// second.
const _: () = {
    #[inline(never)]
    fn subprog_trusted_destroy(task: &kernel::TaskStruct) -> i32 {
        global();
        bpf_task_release(Referenced::from_raw(ptr::from_ref(task).cast_mut()));
        0
    }

    #[inline(never)]
    fn trusted_destroy_fail(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        task: &kernel::TaskStruct,
        _clone_flags: u64,
    ) -> u64 {
        u64::from(subprog_trusted_destroy(task).cast_unsigned())
    }

    #[inline(never)]
    fn subprog_trusted_acq_rel(task: &kernel::TaskStruct) -> i32 {
        global();
        let Some(owned) = bpf_task_acquire(task) else {
            return 0;
        };
        bpf_task_release(owned);
        0
    }

    #[inline(never)]
    fn trusted_acq_rel(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let task = trusted_argument::<kernel::TaskStruct>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        u64::from(subprog_trusted_acq_rel(task.get()).cast_unsigned())
    }

    pending!(trusted_acq_rel => [LinuxSafe, XDP]);
    breaks!(trusted_destroy_fail => [LinuxSafe, XDP]);
};

/// `progs/verifier_global_ptr_args.c:211` and `:226`, `untrusted_bad_tags`
/// and `untrusted_bad_type`: a global function whose parameter combines
/// `__arg_untrusted` with `__arg_nullable`, and one whose `__arg_untrusted`
/// parameter points to the local `struct local_type_wont_be_accepted`, a
/// type outside the kernel BTF. `SEC("tp_btf/sys_enter") __failure` with
/// `__msg("arg#0 untrusted cannot be combined with any other tags")` and
/// `__msg("arg#0 reference type('STRUCT local_type_wont_be_accepted') has
/// no matches")`: the kernel ends both loads from the BTF of the prototype.
const _: () = {
    #[inline(never)]
    fn untrusted_bad_tags(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn untrusted_bad_type(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        ended()
    }

    breaks!(untrusted_bad_tags, untrusted_bad_type => [LinuxSafe, XDP]);
};

/// `progs/verifier_global_ptr_args.c:239` to `:333`, `trusted_to_untrusted`,
/// `anything_to_untrusted`, `untrusted_to_trusted`,
/// `trusted_to_untrusted_mem`, `trusted_btf_field_to_writable_mem` and
/// `anything_to_untrusted_mem`: the global `subprog_untrusted(... task
/// __arg_untrusted)` returns `task->pid`, and `subprog_void_untrusted`,
/// `subprog_char_untrusted` and `subprog_enum_untrusted` return the `int` at
/// their untrusted parameter; a `tp_btf/sys_enter` program hands them the
/// running task, `bpf_core_cast(0, ...)` of `struct task_struct` and of
/// `struct bpf_verifier_env`, the global `char mem[16]`, 0, `mem + offset`
/// for the global `u32 offset`, and the running task moved by `offset`;
/// `subprog_untrusted2(... task __arg_untrusted)` hands its untrusted task
/// to `subprog_trusted_task_nullable`; and a `tp_btf/task_newtask` program
/// hands `&task->prio` of the running task to the global
/// `subprog_write_mem_arg(int *p)`, which stores 42 there past its null
/// check. `__success` (with `__log_level(2)`, `__msg("Func#1
/// ('subprog_untrusted') is global and assumed valid.")` and `__msg(":
/// R1=untrusted_ptr_task_struct")` for the first and `__msg(":
/// R1=rdonly_untrusted_mem(sz=0)")` for the fourth), `__failure __msg("R1
/// type=untrusted_ptr_ expected=ptr_, trusted_ptr_, rcu_ptr_")`, and
/// `__failure __msg("only read is supported")`: the kernel loads the first,
/// second, fourth and sixth programs and ends the third and fifth.
const _: () = {
    #[inline(never)]
    fn subprog_trusted_task_nullable(task: Option<&kernel::TaskStruct>) -> i32 {
        global();
        let Some(task) = task else {
            return 0;
        };
        task.pid.wrapping_add(task.tgid)
    }

    #[inline(never)]
    fn subprog_untrusted(task: *const kernel::TaskStruct) -> i32 {
        global();
        let mut pid: i32 = 0;
        let field = task
            .cast::<u8>()
            .wrapping_add(core::mem::offset_of!(kernel::TaskStruct, pid));
        bpf_probe_read_kernel((&raw mut pid).cast(), 4, field);
        pid
    }

    #[inline(never)]
    fn trusted_to_untrusted(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        u64::from(subprog_untrusted(task).cast_unsigned())
    }

    #[inline(never)]
    fn anything_to_untrusted(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        mem: &[u8; 16],
        offset: &u32,
        task_btf_id: u32,
        env_btf_id: u32,
    ) -> u64 {
        subprog_untrusted(
            bpf_rdonly_cast(ptr::null(), u64::from(task_btf_id)).cast(),
        );
        subprog_untrusted(
            bpf_rdonly_cast(ptr::null(), u64::from(env_btf_id)).cast(),
        );
        subprog_untrusted(mem.as_ptr().cast());
        subprog_untrusted(ptr::null());
        let off = super::offset(u64::from(*offset));
        subprog_untrusted(mem.as_ptr().wrapping_add(off).cast());
        let task = ptr::from_ref(bpf_get_current_task_btf()).cast::<u8>();
        subprog_untrusted(task.wrapping_add(off).cast());
        0
    }

    #[inline(never)]
    fn subprog_untrusted2(task: *const kernel::TaskStruct) -> i32 {
        global();
        // SAFETY: the call hands the untrusted `task` to a parameter the
        // kernel takes as a trusted task or null.
        subprog_trusted_task_nullable(unsafe { task.as_ref() })
    }

    #[inline(never)]
    fn untrusted_to_trusted(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        u64::from(subprog_untrusted2(task).cast_unsigned())
    }

    #[inline(never)]
    fn subprog_void_untrusted(p: *const u8) -> i32 {
        global();
        let mut value: i32 = 0;
        bpf_probe_read_kernel((&raw mut value).cast(), 4, p);
        value
    }

    #[inline(never)]
    fn subprog_char_untrusted(p: *const u8) -> i32 {
        global();
        let mut value: i32 = 0;
        bpf_probe_read_kernel((&raw mut value).cast(), 4, p);
        value
    }

    #[inline(never)]
    fn subprog_enum_untrusted(p: *const u32) -> i32 {
        global();
        let mut value: i32 = 0;
        bpf_probe_read_kernel((&raw mut value).cast(), 4, p.cast());
        value
    }

    #[inline(never)]
    fn trusted_to_untrusted_mem(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let task = ptr::from_ref(bpf_get_current_task_btf());
        u64::from(subprog_void_untrusted(task.cast()).cast_unsigned())
    }

    #[inline(never)]
    fn subprog_write_mem_arg(p: *mut i32) -> i32 {
        global();
        if p.is_null() {
            return 0;
        }
        // SAFETY: `p` names memory of 4 bytes, the argument the kernel
        // checks against the prototype.
        unsafe { p.write(42) };
        0
    }

    #[inline(never)]
    fn trusted_btf_field_to_writable_mem(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        let prio = ptr::from_ref(&task.prio).cast_mut();
        u64::from(subprog_write_mem_arg(prio).cast_unsigned())
    }

    #[inline(never)]
    fn anything_to_untrusted_mem(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        mem: &[u8; 16],
        offset: &u32,
        task_btf_id: u32,
    ) -> u64 {
        subprog_void_untrusted(bpf_rdonly_cast(
            ptr::null(),
            u64::from(task_btf_id),
        ));
        subprog_void_untrusted(mem.as_ptr());
        subprog_void_untrusted(ptr::null());
        let off = super::offset(u64::from(*offset));
        subprog_void_untrusted(mem.as_ptr().wrapping_add(off));
        let task = ptr::from_ref(bpf_get_current_task_btf()).cast::<u8>();
        subprog_void_untrusted(task.wrapping_add(off));
        subprog_char_untrusted(mem.as_ptr().wrapping_add(off));
        subprog_enum_untrusted(mem.as_ptr().wrapping_add(off).cast());
        0
    }

    pending!(
        trusted_to_untrusted,
        anything_to_untrusted,
        trusted_to_untrusted_mem,
        anything_to_untrusted_mem,
        => [LinuxSafe, XDP]
    );
    breaks!(
        untrusted_to_trusted,
        trusted_btf_field_to_writable_mem,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_global_ptr_args.c:366` and `:390`,
/// `pkt_ptr_to_global_mem_arg_no_change` and
/// `pkt_ptr_to_global_mem_arg_changes_data`: a `tc` program hands `data`,
/// past the check that the 64 bytes of `struct pkt_arg` (`u64 x`, `u8
/// pad[56]`) end at or before `data_end`, to the global
/// `subprog_pkt_ptr_no_change(struct pkt_arg *p)`, which returns `p->x`
/// past its null check, or to `subprog_pkt_ptr_changes_data(struct
/// __sk_buff *skb __arg_ctx, struct pkt_arg *p)`, which calls
/// `bpf_skb_pull_data(skb, 0)` before that load. `__success` and `__failure
/// __log_level(2) __msg("R2 is a packet pointer, but func#{{[0-9]+}} may
/// change packet data") __msg("Caller passes invalid args into
/// func#{{[0-9]+}} ('subprog_pkt_ptr_changes_data')")`: the kernel loads
/// the first program and ends the second.
const _: () = {
    #[repr(C)]
    #[allow(dead_code)]
    struct PktArg {
        x: u64,
        pad: [u8; 56],
    }

    #[inline(never)]
    fn subprog_pkt_ptr_no_change(p: *const PktArg) -> i32 {
        global();
        if p.is_null() {
            return 0;
        }
        low32(load64(p.cast(), 0)).cast_signed()
    }

    #[inline(never)]
    fn pkt_ptr_to_global_mem_arg_no_change(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let p = data.cast::<PktArg>();
        if p.wrapping_add(1).cast::<u8>() > data_end {
            return 0;
        }
        u64::from(subprog_pkt_ptr_no_change(p).cast_unsigned())
    }

    #[inline(never)]
    fn subprog_pkt_ptr_changes_data(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        p: *const PktArg,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        global();
        if p.is_null() {
            return 0;
        }
        bpf_skb_pull_data(skb, 0);
        low32(load64(p.cast(), 0)).cast_signed()
    }

    #[inline(never)]
    fn pkt_ptr_to_global_mem_arg_changes_data(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let p = data.cast::<PktArg>();
        if p.wrapping_add(1).cast::<u8>() > data_end {
            return 0;
        }
        u64::from(subprog_pkt_ptr_changes_data(skb.cast(), p).cast_unsigned())
    }

    pending!(pkt_ptr_to_global_mem_arg_no_change => [LinuxSafe, XDP]);
    breaks!(pkt_ptr_to_global_mem_arg_changes_data => [LinuxSafe, XDP]);
};

/// `progs/verifier_btf_unreliable_prog.c:12`, `btf_unreliable_kprobe`: a
/// `kprobe` program whose context parameter names `struct whatever`, a type
/// that differs from the context, returns 0. `__success __log_level(2)`:
/// the kernel loads the program, marking its BTF unreliable for `freplace`.
const _: () = {
    #[inline(never)]
    fn btf_unreliable_kprobe(_ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        0
    }

    holds!(btf_unreliable_kprobe => [LinuxSafe, XDP]);
};

/// `progs/test_global_func1.c:39`, `global_func1`: a `tc` program adds
/// `f0(1, skb)`,
/// `f1(skb)`, `f2(2, skb)` and `f3(3, skb, 4)`; the static `f0` returns
/// `skb->len`, the global `f1` returns `f0(0, skb) + skb->len`, the global
/// `f2` returns `f1(skb) + f3(val, skb, 1)` and the global `f3` returns
/// `skb->ifindex * val * var`; `f1`, `f2` and `f3` each hold the frame
/// array `volatile char buf[MAX_STACK] = {}` of 260 bytes
/// (`__sink(buf[MAX_STACK - 1])`). `__failure __msg("combined stack size of
/// 3 calls is")`: the kernel ends the load.
const _: () = {
    const MAX_STACK: usize = 260;

    #[inline(never)]
    fn f0(_var: i32, skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        skb_field(skb, 0)
    }

    #[inline(never)]
    fn f1(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        let buf = [0_u8; MAX_STACK];
        let _sink = buf[MAX_STACK - 1];
        f0(0, skb).wrapping_add(skb_field(skb, 0))
    }

    #[inline(never)]
    fn f3(
        val: i32,
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        var: i32,
    ) -> i32 {
        global();
        let buf = [0_u8; MAX_STACK];
        let _sink = buf[MAX_STACK - 1];
        skb_field(skb, 40).wrapping_mul(val).wrapping_mul(var)
    }

    #[inline(never)]
    fn f2(val: i32, skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        let buf = [0_u8; MAX_STACK];
        let _sink = buf[MAX_STACK - 1];
        f1(skb).wrapping_add(f3(val, skb, 1))
    }

    #[inline(never)]
    fn global_func1(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(skb);
        let sum = f0(1, skb)
            .wrapping_add(f1(skb))
            .wrapping_add(f2(2, skb))
            .wrapping_add(f3(3, skb, 4));
        u64::from(sum.cast_unsigned())
    }

    breaks!(global_func1 => [LinuxSafe, XDP]);
};

/// `progs/test_global_func2.c:39`, `global_func2`: the program of
/// `global_func1` whose `f1` and `f3` hold the frame array at `MAX_STACK` of
/// `512 - 3 * 32` bytes and whose `f2` holds none. `__success`: the kernel
/// loads the program.
const _: () = {
    const MAX_STACK: usize = 512 - 3 * 32;

    #[inline(never)]
    fn f0(_var: i32, skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        skb_field(skb, 0)
    }

    #[inline(never)]
    fn f1(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        let buf = [0_u8; MAX_STACK];
        let _sink = buf[MAX_STACK - 1];
        f0(0, skb).wrapping_add(skb_field(skb, 0))
    }

    #[inline(never)]
    fn f3(
        val: i32,
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        var: i32,
    ) -> i32 {
        global();
        let buf = [0_u8; MAX_STACK];
        let _sink = buf[MAX_STACK - 1];
        skb_field(skb, 40).wrapping_mul(val).wrapping_mul(var)
    }

    #[inline(never)]
    fn f2(val: i32, skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        f1(skb).wrapping_add(f3(val, skb, 1))
    }

    #[inline(never)]
    fn global_func2(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(skb);
        let sum = f0(1, skb)
            .wrapping_add(f1(skb))
            .wrapping_add(f2(2, skb))
            .wrapping_add(f3(3, skb, 4));
        u64::from(sum.cast_unsigned())
    }

    holds!(global_func2 => [LinuxSafe, XDP]);
};

/// `progs/test_global_func3.c:83`, `global_func3`: a `tc` program calls
/// `f16`, each of the static `f16` to `f4` calls the one below it, `f3(val,
/// skb, var)` returns `f2(var, skb) + val`, `f2(val, skb)` returns `f1(skb) +
/// val` and the static `f1` returns `skb->len`, so the chain holds 17
/// frames. `__failure __msg("the call stack of 17 frames")`: the kernel ends
/// the load.
const _: () = {
    #[inline(never)]
    fn f1(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        skb_field(ptr::from_ref(skb), 0)
    }

    #[inline(never)]
    fn f2(val: i32, skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f1(skb).wrapping_add(val)
    }

    #[inline(never)]
    fn f3(val: i32, skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>, var: i32) -> i32 {
        f2(var, skb).wrapping_add(val)
    }

    #[inline(never)]
    fn f4(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f3(1, skb, 2)
    }

    #[inline(never)]
    fn f5(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f4(skb)
    }

    #[inline(never)]
    fn f6(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f5(skb)
    }

    #[inline(never)]
    fn f7(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f6(skb)
    }

    #[inline(never)]
    fn f8(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f7(skb)
    }

    #[inline(never)]
    fn f9(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f8(skb)
    }

    #[inline(never)]
    fn f10(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f9(skb)
    }

    #[inline(never)]
    fn f11(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f10(skb)
    }

    #[inline(never)]
    fn f12(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f11(skb)
    }

    #[inline(never)]
    fn f13(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f12(skb)
    }

    #[inline(never)]
    fn f14(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f13(skb)
    }

    #[inline(never)]
    fn f15(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f14(skb)
    }

    #[inline(never)]
    fn f16(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        f15(skb)
    }

    #[inline(never)]
    fn global_func3(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        u64::from(f16(skb).cast_unsigned())
    }

    breaks!(global_func3 => [LinuxSafe, XDP]);
};

/// `progs/test_global_func4.c:53`, `global_func4`: a `tc` program calls
/// `f7`, the same chain of seven functions as `global_func3` with each
/// function global. `__success`: the kernel loads the program, each global
/// function starting a call chain of its own.
const _: () = {
    #[inline(never)]
    fn f1(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        skb_field(skb, 0)
    }

    #[inline(never)]
    fn f2(val: i32, skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        f1(skb).wrapping_add(val)
    }

    #[inline(never)]
    fn f3(
        val: i32,
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        var: i32,
    ) -> i32 {
        global();
        f2(var, skb).wrapping_add(val)
    }

    #[inline(never)]
    fn f4(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        f3(1, skb, 2)
    }

    #[inline(never)]
    fn f5(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        f4(skb)
    }

    #[inline(never)]
    fn f6(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        f5(skb)
    }

    #[inline(never)]
    fn f7(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        f6(skb)
    }

    #[inline(never)]
    fn global_func4(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        u64::from(f7(ptr::from_ref(skb)).cast_unsigned())
    }

    holds!(global_func4 => [LinuxSafe, XDP]);
};

/// `progs/test_global_func5.c:28` and `progs/test_global_func6.c:28`,
/// `global_func5` and `global_func6`: a `tc` program adds `f1(skb)`, `f2(2,
/// skb)` and `f3(3, skb)`, where the global `f3(val, skb)` returns
/// `skb->ifindex * val` and the global `f2` returns `f1(skb) + f3(val, ...)`
/// with the frame address of `val` or with `skb + 1` in place of the
/// context. The global `f3` takes the context the way a global function of
/// `__arg_ctx` takes it, as the typed pointer of the context of its caller
/// (`*const SkBuff<BPF_PROG_TYPE_SCHED_CLS>`), which it reads as bytes
/// (`skb->ifindex` the 4-byte load at 40), so `f2` hands it the frame
/// address of `val` (`ptr::from_ref(&val).cast()`) or the context moved by
/// its 192 bytes (`ptr::from_ref(skb).wrapping_add(1)`) as that pointer.
/// `__failure __msg("expects pointer to ctx")` and `__failure
/// __msg("modified ctx ptr R2")`: the kernel ends both loads.
const _: () = {
    #[inline(never)]
    fn f1(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        skb_field(skb, 0)
    }

    #[inline(never)]
    fn f3(val: i32, skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        low32(load32(skb.cast::<u8>(), 40))
            .cast_signed()
            .wrapping_mul(val)
    }

    #[inline(never)]
    fn f2_frame(val: i32, skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        let context = ptr::from_ref(&val).cast();
        f1(skb).wrapping_add(f3(val, context))
    }

    #[inline(never)]
    fn global_func5(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(skb);
        let sum = f1(skb)
            .wrapping_add(f2_frame(2, skb))
            .wrapping_add(f3(3, skb));
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn f2_moved(val: i32, skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        let context = skb.wrapping_add(1);
        f1(skb).wrapping_add(f3(val, context))
    }

    #[inline(never)]
    fn global_func6(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(skb);
        let sum = f1(skb)
            .wrapping_add(f2_moved(2, skb))
            .wrapping_add(f3(3, skb));
        u64::from(sum.cast_unsigned())
    }

    breaks!(global_func5, global_func6 => [LinuxSafe, XDP]);
};

/// `progs/test_global_func7.c:13` and `progs/test_global_func8.c:13`,
/// `global_func7` and `global_func8`: a `tc` program calls the `void` global
/// `foo`, which stores 0 into `skb->tc_index` (44), and returns 0; a
/// `cgroup_skb/ingress` program returns 0 where the global `foo` answers 0
/// for `bpf_get_prandom_u32` and 1 otherwise. `__success` (twice): the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn foo_tc_index(skb: *mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>) {
        global();
        store32(skb.cast::<u8>(), 44, 0);
    }

    #[inline(never)]
    fn global_func7(skb: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        foo_tc_index(ptr::from_mut(skb));
        0
    }

    #[inline(never)]
    fn foo_random(
        _skb: *const SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
    ) -> i32 {
        global();
        low32(bpf_get_prandom_u32()).cast_signed()
    }

    #[inline(never)]
    fn global_func8(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
    ) -> u64 {
        if foo_random(ptr::from_ref(skb)) == 0 {
            return bounded(0, 0, 1);
        }
        bounded(1, 0, 1)
    }

    holds!(global_func7, global_func8 => [LinuxSafe, XDP]);
};

/// `progs/test_global_func9.c:79`, `global_func9`: a `cgroup_skb/ingress`
/// program hands global functions memory or null of each kind: `foo(const
/// struct S *s)`, which returns `bpf_get_prandom_u32() < s->x` past its null
/// check, takes the frame local `s = {.x = skb->len}`, the value of the
/// 1-entry array `map` for the key 1 or null, the 8-byte local `struct C c
/// = {.x = skb->len, .y = skb->family}` and null; `bar(int *x)`, which ands
/// `*x` with `bpf_get_prandom_u32()` past its null check, takes `&result`
/// and the global `global_data_x`; `baz(volatile int *x)` takes the global
/// `global_data_y`; `qux(enum E *e)` takes `&e`, `quux(int (*arr)[10])` the
/// zeroed `array[10]`, and `quuz(int **p)`, which stores null through `p`,
/// the unwritten local `p`; the program returns `result ? 1 : 0`.
/// `__success`: the kernel loads the program.
const _: () = {
    #[repr(C)]
    struct S {
        x: i32,
    }

    #[repr(C)]
    struct C {
        x: i32,
        y: i32,
    }

    #[inline(never)]
    fn foo(s: *const S) -> i32 {
        global();
        if !s.is_null() {
            // SAFETY: `s` names memory of 4 bytes, the argument the kernel
            // checks against the prototype.
            let x = unsafe { (*s).x };
            return i32::from(low32(bpf_get_prandom_u32()) < x.cast_unsigned());
        }
        0
    }

    #[inline(never)]
    fn bar(x: *mut i32) -> i32 {
        global();
        if !x.is_null() {
            // SAFETY: `x` names memory of 4 bytes, the argument the kernel
            // checks against the prototype.
            unsafe { *x &= low32(bpf_get_prandom_u32()).cast_signed() };
        }
        0
    }

    #[inline(never)]
    fn baz(x: *mut i32) -> i32 {
        global();
        if !x.is_null() {
            // SAFETY: `x` names memory of 4 bytes, the argument the kernel
            // checks against the prototype.
            unsafe {
                let value = x.read_volatile();
                x.write_volatile(
                    value & low32(bpf_get_prandom_u32()).cast_signed(),
                );
            }
        }
        0
    }

    #[inline(never)]
    fn qux(e: *const u32) -> i32 {
        global();
        if !e.is_null() {
            // SAFETY: `e` names memory of 4 bytes, the argument the kernel
            // checks against the prototype.
            return unsafe { *e }.cast_signed();
        }
        0
    }

    #[inline(never)]
    fn quux(arr: *const [i32; 10]) -> i32 {
        global();
        if !arr.is_null() {
            // SAFETY: `arr` names memory of 40 bytes, the argument the
            // kernel checks against the prototype.
            return unsafe { (*arr)[9] };
        }
        0
    }

    #[inline(never)]
    fn quuz(p: *mut *mut i32) -> i32 {
        global();
        if !p.is_null() {
            // SAFETY: `p` names memory of a pointer, the argument the kernel
            // checks against the prototype.
            unsafe { p.write(ptr::null_mut()) };
        }
        0
    }

    #[inline(never)]
    fn global_func9(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
        value: Option<&[u8; 4]>,
        global_data_x: &mut i32,
        global_data_y: &mut i32,
    ) -> u64 {
        let mut result: i32 = 0;
        {
            let s = S {
                x: skb_field(ptr::from_ref(skb), 0),
            };
            result |= foo(&s);
        }
        {
            let _key: u32 = 1;
            let s = value.map_or(ptr::null(), |value| value.as_ptr().cast());
            result |= foo(s);
        }
        {
            let c = C {
                x: skb_field(ptr::from_ref(skb), 0),
                y: skb_field(ptr::from_ref(skb), 140),
            };
            result |= foo(ptr::from_ref(&c).cast());
        }
        {
            result |= foo(ptr::null());
        }
        {
            bar(&mut result);
            bar(global_data_x);
        }
        {
            result |= baz(global_data_y);
        }
        {
            let e: u32 = 0;
            result |= qux(&e);
        }
        {
            let array = [0_i32; 10];
            result |= quux(&array);
        }
        {
            let mut p = MaybeUninit::<*mut i32>::uninit();
            result |= quuz(p.as_mut_ptr());
        }
        bounded(if result != 0 { 1 } else { 0 }, 0, 1)
    }

    pending!(global_func9 => [LinuxSafe, XDP]);
};

/// `progs/test_global_func10.c:24` to `progs/test_global_func14.c:17`,
/// `global_func10` to `global_func14`: a `cgroup_skb/ingress` program hands
/// the global `foo` the 8-byte local `struct Small` as the 16-byte `struct
/// Big`, whose `y` (8) `foo` loads; the context as `const struct S *`; the
/// local `s = {.x = skb->len}` to a `foo` that loads `s->x` ahead of any
/// null check; the scalar `0xbedabeda` as `const struct S *`; and null to a
/// `foo` whose parameter points to the forward-declared `struct S`.
/// `__failure` with `__msg("invalid read from stack")`, `__msg("Caller
/// passes invalid args into func#1")`, `__msg("invalid mem access
/// 'mem_or_null'")`, `__msg("Caller passes invalid args into func#1")` and
/// `__msg("reference type('FWD S') size cannot be determined")`: the kernel
/// ends the five loads.
const _: () = {
    #[repr(C)]
    struct Small {
        x: i64,
    }

    #[repr(C)]
    struct Big {
        x: i64,
        y: i64,
    }

    #[repr(C)]
    struct S {
        x: i32,
    }

    #[inline(never)]
    fn foo_big(big: *const Big) -> i32 {
        global();
        if big.is_null() {
            return 0;
        }
        // SAFETY: `big` names memory of 16 bytes, the argument the kernel
        // checks against the prototype.
        let y = unsafe { (*big).y };
        i32::from(i64::from(low32(bpf_get_prandom_u32())) < y)
    }

    #[inline(never)]
    fn global_func10(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
    ) -> u64 {
        let small = Small {
            x: i64::from(skb_field(ptr::from_ref(skb), 0)),
        };
        let answer = foo_big(ptr::from_ref(&small).cast());
        bounded(if answer != 0 { 1 } else { 0 }, 0, 1)
    }

    #[inline(never)]
    fn foo_checked(s: *const S) -> i32 {
        global();
        if s.is_null() {
            return 0;
        }
        // SAFETY: `s` names memory of 4 bytes, the argument the kernel
        // checks against the prototype.
        let x = unsafe { (*s).x };
        i32::from(low32(bpf_get_prandom_u32()) < x.cast_unsigned())
    }

    #[inline(never)]
    fn global_func11(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
    ) -> u64 {
        let answer = foo_checked(ptr::from_ref(skb).cast::<u8>().cast());
        bounded(u64::from(answer.cast_unsigned()), 0, 1)
    }

    #[inline(never)]
    fn foo_unchecked(s: *const S) -> i32 {
        global();
        // SAFETY: `s` names null or memory of 4 bytes, the argument the
        // kernel checks against the prototype.
        let x = unsafe { (*s).x };
        i32::from(low32(bpf_get_prandom_u32()) < x.cast_unsigned())
    }

    #[inline(never)]
    fn global_func12(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
    ) -> u64 {
        let s = S {
            x: skb_field(ptr::from_ref(skb), 0),
        };
        foo_unchecked(&s);
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn global_func13(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
    ) -> u64 {
        let s = ptr::with_exposed_provenance::<S>(0xbedabeda);
        let answer = foo_checked(s);
        bounded(u64::from(answer.cast_unsigned()), 0, 1)
    }

    #[inline(never)]
    fn global_func14(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
    ) -> u64 {
        ended()
    }

    breaks!(
        global_func10,
        global_func11,
        global_func12,
        global_func13,
        global_func14,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_global_func15.c:17` and `:28`, `global_func15` and
/// `global_func15_tricky_pruning`: a `cgroup_skb/ingress` program returns
/// the local `v = 1` past the global `foo(unsigned int *v)`, which stores
/// `bpf_get_prandom_u32()` through `v` past its null check; and a program
/// takes `r0 = bpf_get_prandom_u32()`, sets `r0 = 1` where `r0 s> 1000`
/// fails, and exits past `goto +0`. `__failure __msg("At program exit the
/// register R0 has ")` and `__log_level(2) __flag(BPF_F_TEST_STATE_FREQ)
/// __failure __msg("mark_precise: frame0: regs=r0 stack= before 2: (b7) r0 =
/// 1") __msg("mark_precise: frame0: regs=r0 stack= before 0: (85) call
/// bpf_get_prandom_u32#7") __msg("At program exit the register R0 has ")`:
/// the kernel ends both loads, the program returning 0 or 1.
const _: () = {
    #[inline(never)]
    fn foo(v: *mut u32) -> i32 {
        global();
        if !v.is_null() {
            // SAFETY: `v` names memory of 4 bytes, the argument the kernel
            // checks against the prototype.
            unsafe { v.write(low32(bpf_get_prandom_u32())) };
        }
        0
    }

    #[inline(never)]
    fn global_func15(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
    ) -> u64 {
        let mut v: u32 = 1;
        foo(&mut v);
        bounded(u64::from(v), 0, 1)
    }

    #[inline(never)]
    fn global_func15_tricky_pruning(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        'l1: {
            if r0.cast_signed() > 1000 {
                break 'l1;
            }
            r0 = 1;
        }
        'goto0: {
            break 'goto0;
        }
        bounded(r0, 0, 1)
    }

    breaks!(global_func15, global_func15_tricky_pruning => [LinuxSafe, XDP]);
};

/// `progs/test_global_func16.c:16` and `progs/test_global_func17.c:13`,
/// `global_func16` and `global_func17`: a `cgroup_skb/ingress` program hands
/// its unwritten local `int array[10]` to the global `foo(int (*arr)[10])`,
/// which returns `(*arr)[9]` past its null check, and returns `rv ? 1 : 0`;
/// and a `tc` program hands the address of the frozen `const volatile int i`
/// to the global `foo(int *p)`, which stores 42 through it past its null
/// check. `__success` and `__failure __msg("Caller passes invalid args into
/// func#1")`: the kernel loads the first program, the privileged loader
/// reading unwritten frame bytes, and ends the second.
const _: () = {
    #[inline(never)]
    fn foo_array(arr: *const [i32; 10]) -> i32 {
        global();
        if !arr.is_null() {
            // SAFETY: `arr` names memory of 40 bytes, the argument the
            // kernel checks against the prototype.
            return unsafe { arr.cast::<i32>().wrapping_add(9).read() };
        }
        0
    }

    #[inline(never)]
    fn global_func16(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
    ) -> u64 {
        let array = MaybeUninit::<[i32; 10]>::uninit();
        let rv = foo_array(array.as_ptr());
        bounded(if rv != 0 { 1 } else { 0 }, 0, 1)
    }

    #[inline(never)]
    fn foo_store(p: *mut i32) -> i32 {
        global();
        if p.is_null() {
            return 0;
        }
        // SAFETY: `p` names memory of 4 bytes, the argument the kernel
        // checks against the prototype.
        unsafe { p.write(42) };
        42
    }

    #[inline(never)]
    fn global_func17(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        i: &i32,
    ) -> u64 {
        u64::from(foo_store(ptr::from_ref(i).cast_mut()).cast_unsigned())
    }

    pending!(global_func16 => [LinuxSafe, XDP]);
    breaks!(global_func17 => [LinuxSafe, XDP]);
};

/// `progs/test_global_func_ctx_args.c:14` to `:84`, `kprobe_typedef_ctx`,
/// `kprobe_resolved_ctx`, `kprobe_workaround_ctx`, `raw_tp_ctx`,
/// `raw_tp_writable_ctx` and `perf_event_ctx`: a `kprobe`, `raw_tp` or
/// `perf_event` program hands its context to a global function whose
/// parameter names the context type of the program (`bpf_user_pt_regs_t`,
/// the resolved `struct pt_regs`, the empty `struct bpf_user_pt_regs_t`,
/// `struct bpf_raw_tracepoint_args`, `struct bpf_perf_event_data`) and
/// which answers `bpf_get_stack(ctx, &stack, sizeof(stack), 0)` for the
/// global `long stack[256]`. `__success` (six times): the kernel loads the
/// six programs.
const _: () = {
    static mut STACK: [i64; 256] = [0; 256];

    #[inline(never)]
    fn ctx_subprog<C>(ctx: *const C) -> i32 {
        global();
        let stack = (&raw mut STACK).cast::<u8>();
        low32(bpf_get_stack(ctx.cast(), stack, 2048, 0)).cast_signed()
    }

    #[inline(never)]
    fn kprobe_typedef_ctx(ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        let ctx = ptr::from_ref(ctx);
        u64::from(ctx_subprog(ctx).cast_unsigned())
    }

    #[inline(never)]
    fn kprobe_resolved_ctx(ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        let ctx = ptr::from_ref(ctx);
        u64::from(ctx_subprog(ctx).cast_unsigned())
    }

    #[inline(never)]
    fn kprobe_workaround_ctx(ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        let ctx = ptr::from_ref(ctx);
        u64::from(ctx_subprog(ctx).cast_unsigned())
    }

    #[inline(never)]
    fn raw_tp_ctx(
        ctx: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        u64::from(ctx_subprog(ctx).cast_unsigned())
    }

    #[inline(never)]
    fn raw_tp_writable_ctx(
        ctx: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        u64::from(ctx_subprog(ctx).cast_unsigned())
    }

    #[inline(never)]
    fn perf_event_ctx(ctx: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>) -> u64 {
        let ctx = ptr::from_ref(ctx);
        u64::from(ctx_subprog(ctx).cast_unsigned())
    }

    holds!(
        kprobe_typedef_ctx,
        kprobe_resolved_ctx,
        kprobe_workaround_ctx,
        raw_tp_ctx,
        raw_tp_writable_ctx,
        perf_event_ctx,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_global_func_ctx_args.c:114` to `:136`, `arg_tag_ctx_raw_tp`,
/// `arg_tag_ctx_perf` and `arg_tag_ctx_kprobe`: a `raw_tp`, `perf_event` or
/// `kprobe` program adds `subprog_ctx_tag(ctx)` and
/// `subprog_multi_ctx_tags(ctx, &x, ctx)` for the local `struct my_struct x
/// = { .x = 123 }`; the first answers `bpf_get_stack(ctx, stack,
/// sizeof(stack), 0)` for its `__arg_ctx` parameter, and the second returns
/// 0 for a null `mem` and otherwise adds `mem->x` to the stacks of both
/// `__arg_ctx` parameters. `__success __log_level(2)` (three times): the
/// kernel loads the three programs.
const _: () = {
    static mut STACK: [i64; 256] = [0; 256];

    #[repr(C)]
    struct MyStruct {
        x: i32,
    }

    #[inline(never)]
    fn subprog_ctx_tag<C>(ctx: *const C) -> i32 {
        global();
        let stack = (&raw mut STACK).cast::<u8>();
        low32(bpf_get_stack(ctx.cast(), stack, 2048, 0)).cast_signed()
    }

    #[inline(never)]
    fn subprog_multi_ctx_tags<C>(
        ctx1: *const C,
        mem: *const MyStruct,
        ctx2: *const C,
    ) -> i32 {
        global();
        if mem.is_null() {
            return 0;
        }
        let stack = (&raw mut STACK).cast::<u8>();
        let first = low32(bpf_get_stack(ctx1.cast(), stack, 2048, 0));
        // SAFETY: `mem` names memory of 4 bytes, the argument the kernel
        // checks against the prototype.
        let x = unsafe { (*mem).x };
        let second = low32(bpf_get_stack(ctx2.cast(), stack, 2048, 0));
        first
            .cast_signed()
            .wrapping_add(x)
            .wrapping_add(second.cast_signed())
    }

    #[inline(never)]
    fn arg_tag_ctx_raw_tp(
        ctx: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        let x = MyStruct { x: 123 };
        let sum = subprog_ctx_tag(ctx)
            .wrapping_add(subprog_multi_ctx_tags(ctx, &x, ctx));
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_ctx_perf(
        ctx: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx);
        let x = MyStruct { x: 123 };
        let sum = subprog_ctx_tag(ctx)
            .wrapping_add(subprog_multi_ctx_tags(ctx, &x, ctx));
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_ctx_kprobe(ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        let ctx = ptr::from_ref(ctx);
        let x = MyStruct { x: 123 };
        let sum = subprog_ctx_tag(ctx)
            .wrapping_add(subprog_multi_ctx_tags(ctx, &x, ctx));
        u64::from(sum.cast_unsigned())
    }

    holds!(arg_tag_ctx_raw_tp, arg_tag_ctx_perf, arg_tag_ctx_kprobe => [LinuxSafe, XDP]);
};

/// `progs/test_global_func_deep_stack.c:82` and `:93`,
/// `global_func_deep_stack_success` and `global_func_deep_stack_fail`: a
/// chain of global functions `f0` to `f32`, where `f0(a)` keeps `volatile
/// long b = a + 16` and returns 0 for `a == 0` and `b` otherwise, and `fN(a)`
/// keeps `volatile long b = f(N-1)(a - 1)` and returns 0 for `b == 0` and `b
/// + 1` otherwise; a `syscall` program returns `f31(55)`, 32 levels deep, or
/// `f32(123)`, 33 levels deep, each frame rounded to 16 bytes. `__success`
/// and `__failure __msg("combined stack size of 34 calls")`: the kernel
/// loads the first program and ends the second, 33 frames of 16 bytes
/// passing the 512 of one call chain.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro chain($($name:ident => $prev:ident;)+) {
        $(
            #[inline(never)]
            fn $name(a: u64) -> i32 {
                let b = i64::from($prev(a.wrapping_sub(1)));
                if b == 0 {
                    return 0;
                }
                low32(b.wrapping_add(1).cast_unsigned()).cast_signed()
            }
        )+
    }

    #[inline(never)]
    fn f0(a: u64) -> i32 {
        global();
        let b = a.wrapping_add(16).cast_signed();
        if a == 0 {
            return 0;
        }
        low32(b.cast_unsigned()).cast_signed()
    }

    chain! {
        f1 => f0;
        f2 => f1;
        f3 => f2;
        f4 => f3;
        f5 => f4;
        f6 => f5;
        f7 => f6;
        f8 => f7;
        f9 => f8;
        f10 => f9;
        f11 => f10;
        f12 => f11;
        f13 => f12;
        f14 => f13;
        f15 => f14;
        f16 => f15;
        f17 => f16;
        f18 => f17;
        f19 => f18;
        f20 => f19;
        f21 => f20;
        f22 => f21;
        f23 => f22;
        f24 => f23;
        f25 => f24;
        f26 => f25;
        f27 => f26;
        f28 => f27;
        f29 => f28;
        f30 => f29;
        f31 => f30;
        f32 => f31;
    }

    #[inline(never)]
    fn global_func_deep_stack_success(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        u64::from(f31(55).cast_unsigned())
    }

    #[inline(never)]
    fn global_func_deep_stack_fail(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        u64::from(f32(123).cast_unsigned())
    }

    pending!(global_func_deep_stack_success => [LinuxSafe, XDP]);
    breaks!(global_func_deep_stack_fail => [LinuxSafe, XDP]);
};

/// `progs/test_global_func_args.c:20` to `:89`, `test_cls`: a
/// `cgroup_skb/ingress` program hands the global functions `foo(__u32
/// index, struct S *s)` and `bar(__u32 index, volatile struct S *s)`, which
/// save `s->v` into the 7-entry array `values` at `index` through
/// `bpf_map_update_elem` and return `++s->v` past the null check of `s`, or
/// save 0 and return 1 for null, null and the frame local `s = { .v = 100 }`
/// (`foo`) and the global `global_variable` with `v = 42` (`bar`), saving
/// each answer or field after the call; `baz(struct S **s)` stores null
/// through `s` past its null check, and the program hands it `&p` for `p =
/// &v`, saving `!p`; the program returns 0. `prog_tests/global_func_args.c`
/// loads the program through `bpf_prog_test_load(file,
/// BPF_PROG_TYPE_CGROUP_SKB)` and states `CHECK(err, "load program")` with
/// the saved values 0, 1, 100, 101, 42, 43 and 1: the kernel loads the
/// program. `save_value` names `values` through the `ld_imm64` it loads
/// itself, so each function keeps the prototype of its source.
const _: () = {
    static VALUES: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 7, 0);

    #[repr(C)]
    struct S {
        v: i32,
    }

    #[inline(always)]
    fn save_value(index: u32, value: i32) {
        bpf_map_update_elem(
            &raw const VALUES,
            (&raw const index).cast(),
            (&raw const value).cast(),
            0,
        );
    }

    #[inline(never)]
    fn foo(index: u32, s: *mut S) -> i32 {
        global();
        if !s.is_null() {
            // SAFETY: `s` names memory of 4 bytes, the argument the kernel
            // checks against the prototype.
            unsafe {
                save_value(index, (*s).v);
                (*s).v = (*s).v.wrapping_add(1);
                return (*s).v;
            }
        }
        save_value(index, 0);
        1
    }

    #[inline(never)]
    fn bar(index: u32, s: *mut S) -> i32 {
        global();
        if !s.is_null() {
            // SAFETY: `s` names memory of 4 bytes, the argument the kernel
            // checks against the prototype.
            unsafe {
                let v = (&raw mut (*s).v).read_volatile();
                save_value(index, v);
                let v = (&raw mut (*s).v).read_volatile().wrapping_add(1);
                (&raw mut (*s).v).write_volatile(v);
                return v;
            }
        }
        save_value(index, 0);
        1
    }

    #[inline(never)]
    fn baz(s: *mut *mut S) -> i32 {
        global();
        if !s.is_null() {
            // SAFETY: `s` names memory of 8 bytes, the argument the kernel
            // checks against the prototype.
            unsafe { *s = ptr::null_mut() };
        }
        0
    }

    #[inline(never)]
    fn test_cls(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
        global_variable: &mut S,
    ) -> u64 {
        let mut index: u32 = 0;
        let v = foo(index, ptr::null_mut());
        index = index.wrapping_add(1);
        save_value(index, v);
        index = index.wrapping_add(1);
        let mut s = S { v: 100 };
        foo(index, &raw mut s);
        index = index.wrapping_add(1);
        save_value(index, s.v);
        index = index.wrapping_add(1);
        global_variable.v = 42;
        bar(index, ptr::from_mut(global_variable));
        index = index.wrapping_add(1);
        save_value(index, global_variable.v);
        index = index.wrapping_add(1);
        let mut v = MaybeUninit::<S>::uninit();
        let mut p = v.as_mut_ptr();
        baz(&raw mut p);
        save_value(index, i32::from(p.is_null()));
        0
    }

    pending!(test_cls => [LinuxSafe, XDP]);
};
