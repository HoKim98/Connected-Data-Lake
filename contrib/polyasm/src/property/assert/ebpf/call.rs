//! Calls: local functions and the order the kernel walks them in, the
//! instructions each function holds, the caller-saved registers a helper
//! call leaves unwritten and the spills and fills around a `bpf_fastcall`
//! helper, the frames of a call chain and their combined depth, the
//! arguments a local function takes in registers and on the frame, the
//! pointers it takes from its caller and hands back, the references and
//! packet pointers that cross a call, and the encodings of the call
//! instruction.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_subprog_topo.c`: `topo_linear` with `linear_a` and
//!   `linear_b`, `topo_diamond` with `diamond_a`, `diamond_b` and `diamond_c`,
//!   `topo_mixed` with `global_a` and `static_leaf`, `topo_shared` with
//!   `global_b` and `shared_leaf`, `topo_dup_calls` with `dup_leaf`,
//!   `topo_loop_cb` with `loop_cb`, `topo_loop_cb_chain` with `loop_cb2` and
//!   `loop_cb2_leaf`, `topo_no_calls`.
//! - `progs/verifier_subprog_insn_stats.c`: `stats_main_only`,
//!   `stats_static_chain` with `stats_chain_parent` and `stats_chain_leaf`,
//!   `stats_shared_roots` with `stats_shared_leaf` and `stats_global_root`,
//!   `stats_async_direct` with `stats_async_schedule` and `stats_async_leaf`,
//!   `stats_async_nested` with `stats_async_nested_schedule`,
//!   `stats_async_outer` and `stats_async_nested_leaf`.
//! - `progs/verifier_bpf_fastcall.c`: `simple`, `canary_arm64_riscv64`,
//!   `canary_zero_spills`, `wrong_reg_in_pattern1`, `wrong_reg_in_pattern2`,
//!   `wrong_reg_in_pattern3`, `wrong_base_in_pattern`, `wrong_insn_in_pattern`,
//!   `wrong_off_in_pattern1`, `wrong_off_in_pattern2`, `wrong_size_in_pattern`,
//!   `partial_pattern`, `min_stack_offset`, `bad_fixed_read`,
//!   `bad_fixed_write`, `bad_varying_read`, `bad_varying_write`,
//!   `bad_write_in_subprog`, `bad_helper_write`, `invalidate_one_subprog`,
//!   `subprogs_use_independent_offsets`,
//!   `helper_call_does_not_prevent_bpf_fastcall`, `jump_to_first_spill`,
//!   `jump_to_call`, `jump_to_fill`, `unconditional_jump_to_fill`,
//!   `may_goto_interaction_x86_64`, `may_goto_interaction`,
//!   `bpf_loop_interaction1`, `bpf_loop_interaction2`,
//!   `cumulative_stack_depth`, `kfunc_bpf_cast_to_kern_ctx`,
//!   `kfunc_bpf_rdonly_cast`.
//! - `progs/verifier_stack_arg.c`: `stack_arg_6args`, `stack_arg_two_subprogs`,
//!   `stack_arg_read_uninitialized`, `stack_arg_gap_at_minus8`,
//!   `stack_arg_pruning_type_mismatch`, `stack_arg_release_ref`,
//!   `stack_arg_stale_pkt_ptr`, `stack_arg_null_propagation_fail`,
//!   `stack_arg_missing_store_one_branch`, `stack_arg_shared_store`,
//!   `stack_arg_write_beyond_max`, `stack_arg_write_unused_slot`,
//!   `stack_arg_sequential_calls`, with `subprog_6args`, `subprog_7args` and
//!   `subprog_deref_arg6`; the `dummy_test` the file holds without
//!   `__BPF_FEATURE_STACK_ARGUMENT`.
//! - `progs/verifier_stack_arg_order.c`: `stack_arg_load_after_store`,
//!   `stack_arg_load_after_call`, `stack_arg_pruning_load_after_call`,
//!   `stack_arg_read_without_write_1`, `stack_arg_read_without_write_2`; the
//!   `dummy_test` the file holds without `__BPF_FEATURE_STACK_ARGUMENT`.
//! - `progs/stack_arg_fail.c`: `test_stack_arg_big`, `r11_alu_reject`,
//!   `r11_store_non_dw`, `r11_store_unaligned`, `r11_store_positive_off`,
//!   `r11_load_negative_off`, `r11_load_non_dw`, `r11_store_zero_off`; the
//!   `test_stack_arg_big` the file holds without
//!   `__BPF_FEATURE_STACK_ARGUMENT`.
//! - `verifier/basic_call.c`: "invalid call insn1", "invalid call insn2",
//!   "invalid function call", "invalid argument register", "non-invalid
//!   argument register".
//! - `verifier/pseudo_func.c`: "BPF_PSEUDO_FUNC reference to the main program".
//! - `verifier/calls.c`: all 95 programs, "calls: invalid kfunc call not
//!   eliminated", "calls: invalid kfunc call unreachable", the eight "calls:
//!   invalid kfunc call: ..." programs and "calls: trigger
//!   reg2btf_ids[reg->type] for reg->type > __BPF_REG_TYPE_MAX", "calls: valid
//!   kfunc call: referenced arg needs refcounted PTR_TO_BTF_ID", "calls: basic
//!   sanity", "calls: not on unprivileged", "calls: div by 0 in subprog",
//!   "calls: multiple ret types in subprog 1" and "... 2", "calls: overlapping
//!   caller/callee", "calls: wrong recursive calls", "calls: wrong src reg",
//!   "calls: wrong off value", "calls: jump back loop", "calls: conditional
//!   call" to "... 6", "calls: using r0 returned by callee", "calls: using
//!   uninit r0 from callee", "calls: callee is using r1", "calls: callee using
//!   args1", "calls: callee using wrong args2", "calls: callee using two args",
//!   "calls: callee changing pkt pointers", "calls: ptr null check in subprog",
//!   "calls: two calls with args", "calls: calls with stack arith", "calls:
//!   calls with misaligned stack access", "calls: calls control flow, jump
//!   test" and "... 2", "calls: two calls with bad jump", "calls: recursive
//!   call. test1" and "... test2", "calls: unreachable code", "calls: invalid
//!   call" and "... 2", "calls: jumping across function bodies. test1" and "...
//!   test2", "calls: call without exit", "calls: call into middle of ld_imm64",
//!   "calls: call into middle of other call", "calls: subprog call with ld_abs
//!   in main prog", "calls: two calls with bad fallthrough", "calls: two calls
//!   with stack read", "calls: two calls with stack write", "calls: stack
//!   overflow using two frames (pre-call access)" and "... (post-call access)",
//!   "calls: stack depth check using three frames. test1" to "... test5",
//!   "calls: stack depth check in dead code", "calls: spill into caller stack
//!   frame", "calls: write into caller stack frame", "calls: write into callee
//!   stack frame", "calls: two calls with stack write and void return", "calls:
//!   ambiguous return value", "calls: two calls that return map_value", "...
//!   with bool condition", "... with incorrect bool check", "calls: two calls
//!   that receive map_value via arg=ptr_stack_of_caller. test1" and "...
//!   test2", "calls: two jumps that receive map_value via
//!   arg=ptr_stack_of_jumper. test3", "calls: two calls that receive
//!   map_value_ptr_or_null via arg. test1" and "... test2", "calls: pkt_ptr
//!   spill into caller stack" and "... 2" to "... 9", "calls: caller stack init
//!   to zero or map_value_or_null", "calls: stack init to zero and pruning",
//!   "calls: ctx read at start of subprog", "calls: cross frame pruning",
//!   "calls: cross frame pruning - liveness propagation", "calls: check_ids()
//!   across call boundary".
//! - `progs/stack_arg.c` and `progs/stack_arg_kfunc.c`, with the verdicts
//!   `prog_tests/stack_arg.c` states on `stack_arg__load` and
//!   `stack_arg_kfunc__load`: `test_global_many_args`,
//!   `test_bpf2bpf_ptr_stack_arg`, `test_bpf2bpf_mix_stack_args`,
//!   `test_bpf2bpf_nesting_stack_arg`, `test_bpf2bpf_dynptr_stack_arg`,
//!   `test_two_callees`, `test_async_cb_many_args`; `test_stack_arg_scalar`,
//!   `test_stack_arg_ptr`, `test_stack_arg_mix`, `test_stack_arg_dynptr`,
//!   `test_stack_arg_mem`, `test_stack_arg_iter`, `test_stack_arg_const_str`,
//!   `test_stack_arg_timer`; each with the programs of the same names the files
//!   hold without `__BPF_FEATURE_STACK_ARGUMENT`.
//! - `progs/test_subprogs.c` and `progs/test_subprogs_unused.c`, with the
//!   verdicts `prog_tests/subprogs.c` states on their `__open_and_load`:
//!   `prog1` to `prog4` with the global functions `sub1`, `sub2` and
//!   `get_task_tgid`; `main_prog`.
//! - `progs/linked_funcs1.c` and `progs/linked_funcs2.c`, linked into one
//!   object, with the verdict `prog_tests/linked_funcs.c` states on
//!   `linked_funcs__load`: `handler1`, `handler2`, with the global functions
//!   `set_output_val1`, `set_output_val2` and `set_output_weak`.
//!
//! A local function of a `verifier/*.c` program takes the name `subprog_N`,
//! `N` the instruction it starts at, with a suffix where one block holds two
//! functions at the same instruction; the functions the source comments
//! name (`A` to `P`, `foo`) keep those names.
//!
//! A `raw_tp` program takes the 96 bytes of 12 raw tracepoint arguments as
//! its context and returns any value, and a `cgroup/getsockname_unix`
//! program returns 1.
//!
//! The family gathers, below `3rd/ubpf`, the local calls of the uBPF suite:
//! `tests/call-local-tail-jump.data`, `tests/factorial.data`,
//! `tests/extensions/call_local_use_stack.data`,
//! `tests/errors/err-call0.data`, `tests/errors/err-call-invalid-jump.data`,
//! `tests/errors/err-call-tail-conditional.data`,
//! `tests/errors/err-call-unreg.data`, `tests/errors/err-call-bad-imm.data`,
//! and the programs of `custom_tests/srcs/ubpf_test_frame_pointer.cc`,
//! `ubpf_test_default_local_function_stack_size.cc`,
//! `ubpf_test_custom_local_function_stack_size.cc` and
//! `ubpf_test_custom_local_function_stack_size_zero.cc`.
//!
//! A program of the suite the kernel judges too reads twice, as the module
//! doc of the eBPF checks states: the uBPF reading under the name of the
//! program carries the eBPF verdict, and the kernel reading under the same
//! name plus `_kernel` opens with the `struct __sk_buff` of
//! `BPF_PROG_TYPE_SOCKET_FILTER`, holds the same instructions and carries the
//! Kernel Safe and Express Data Path verdicts.

use core::{mem::MaybeUninit, ptr};

use super::*;

/// `*(u64 *)(slot + 0) = pointer`: a spill of a pointer into a frame slot,
/// often the slot of a caller the program addresses through an argument,
/// which keeps the pointer for the fill.
#[inline(always)]
fn spill(slot: *mut u8, pointer: *mut u8) {
    // SAFETY: the store writes the slot at `slot`, the frame access the
    // kernel checks against the frame `slot` points into.
    unsafe { slot.cast::<*mut u8>().write_unaligned(pointer) };
}

/// `pointer = *(u64 *)(slot + 0)`: a fill of the pointer a [`spill`]
/// writes, or of the bytes the slot holds otherwise.
#[inline(always)]
fn fill(slot: *const u8) -> *mut u8 {
    // SAFETY: the load reads the slot at `slot`, the frame access the
    // kernel checks against the frame `slot` points into.
    unsafe { slot.cast::<*mut u8>().read_unaligned() }
}

/// `progs/verifier_subprog_topo.c:27` to `:215`, `topo_linear`,
/// `topo_diamond`, `topo_mixed`, `topo_shared`, `topo_dup_calls`,
/// `topo_loop_cb`, `topo_loop_cb_chain` and `topo_no_calls`: the main
/// program calls `linear_a`, which calls `linear_b` (`r0 = 42`); calls
/// `diamond_a` and `diamond_b`, which both call `diamond_c` (`r0 = 1`);
/// calls the global `global_a(0)`, which returns the static `static_leaf`
/// (`r0 = 7`); calls `shared_leaf` (`r0 = 99`) and the global
/// `global_b(0)`, which returns `shared_leaf`; calls `dup_leaf` (`r0 = 0`)
/// twice; hands `loop_cb`, which returns 0, to `bpf_loop(1, loop_cb, NULL,
/// 0)`; hands `loop_cb2`, which returns `loop_cb2_leaf` (`r0 = 0`), to
/// `bpf_loop`; and returns `r0 = 0` straight away. `SEC("?raw_tp") __success
/// __log_level(2)` with the order of the walk, callees first
/// (`__msg("topo_order[0] = linear_b")`, `__msg("topo_order[1] =
/// linear_a")`, `__msg("topo_order[2] = topo_linear")`, `__msg("topo_order[0]
/// = diamond_c")`, `__msg("topo_order[3] = topo_diamond")`,
/// `__msg("topo_order[0] = static_leaf")`, `__msg("topo_order[1] =
/// global_a")`, `__msg("topo_order[0] = shared_leaf")`,
/// `__msg("topo_order[1] = global_b")`, `__msg("topo_order[0] =
/// dup_leaf")`, `__msg("topo_order[0] = loop_cb")`, `__msg("topo_order[0] =
/// loop_cb2_leaf")`, `__msg("topo_order[1] = loop_cb2")`,
/// `__msg("topo_order[0] = topo_no_calls")`): the kernel loads the eight
/// programs.
const _: () = {
    #[inline(never)]
    fn linear_b() -> u64 {
        42
    }

    #[inline(never)]
    fn linear_a() -> u64 {
        linear_b()
    }

    #[inline(never)]
    fn topo_linear(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        linear_a()
    }

    #[inline(never)]
    fn diamond_c() -> u64 {
        1
    }

    #[inline(never)]
    fn diamond_b() -> u64 {
        diamond_c()
    }

    #[inline(never)]
    fn diamond_a() -> u64 {
        diamond_c()
    }

    #[inline(never)]
    fn topo_diamond(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        diamond_a();
        diamond_b()
    }

    #[inline(never)]
    fn static_leaf() -> u64 {
        7
    }

    #[inline(never)]
    fn global_a(_x: i32) -> i32 {
        global();
        low32(static_leaf()).cast_signed()
    }

    #[inline(never)]
    fn topo_mixed(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let r1: i32 = 0;
        u64::from(global_a(r1).cast_unsigned())
    }

    #[inline(never)]
    fn shared_leaf() -> u64 {
        99
    }

    #[inline(never)]
    fn global_b(_x: i32) -> i32 {
        global();
        low32(shared_leaf()).cast_signed()
    }

    #[inline(never)]
    fn topo_shared(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        shared_leaf();
        let r1: i32 = 0;
        u64::from(global_b(r1).cast_unsigned())
    }

    #[inline(never)]
    fn dup_leaf() -> u64 {
        0
    }

    #[inline(never)]
    fn topo_dup_calls(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        dup_leaf();
        dup_leaf()
    }

    #[inline(never)]
    extern "C" fn loop_cb(_idx: u64, _ctx: *mut u8) -> i64 {
        0
    }

    #[inline(never)]
    fn topo_loop_cb(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        bpf_loop(1, loop_cb, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn loop_cb2_leaf() -> u64 {
        0
    }

    #[inline(never)]
    extern "C" fn loop_cb2(_idx: u64, _ctx: *mut u8) -> i64 {
        loop_cb2_leaf().cast_signed()
    }

    #[inline(never)]
    fn topo_loop_cb_chain(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        bpf_loop(1, loop_cb2, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn topo_no_calls(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        0
    }

    holds!(
        topo_linear,
        topo_diamond,
        topo_mixed,
        topo_shared,
        topo_dup_calls,
        topo_no_calls,
        => [LinuxSafe, XDP]
    );
    pending!(topo_loop_cb, topo_loop_cb_chain => [LinuxSafe, XDP]);
};

/// `progs/verifier_subprog_insn_stats.c:18` to `:84`, `stats_main_only`,
/// `stats_static_chain` and `stats_shared_roots`: `r0 = 0; exit`; a call of
/// `stats_chain_parent`, which calls `stats_chain_leaf` (`r0 = 0`); and
/// calls of `stats_shared_leaf` (`r0 = 0`) and of the global
/// `stats_global_root`, which calls `stats_shared_leaf`. `SEC("?raw_tp")
/// __success __log_level(4)` with the instruction counts per function
/// (`__msg("subprog 0 (stats_main_only) main insns_self 2 insns_total 2
/// stack 0") __msg("processed 2 insns")`, `__msg("subprog 0
/// (stats_static_chain) main insns_self 2 insns_total 6 stack 0")`,
/// `__msg("subprog {{[0-9]+}} (stats_chain_parent) static insns_self 2
/// insns_total 4 stack 0")`, `__msg("subprog {{[0-9]+}} (stats_chain_leaf)
/// static insns_self 2 insns_total 2 stack 0") __msg("processed 6 insns")`,
/// `__msg("subprog 0 (stats_shared_roots) main insns_self 3 insns_total 5
/// stack 0")`, `__msg("subprog {{[0-9]+}} (stats_shared_leaf) static
/// insns_self 4 insns_total 4 stack 0")`, `__msg("subprog {{[0-9]+}}
/// (stats_global_root) global insns_self 2 insns_total 4 stack 0")
/// __msg("processed 9 insns")`): the kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn stats_main_only(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn stats_chain_leaf() -> u64 {
        0
    }

    #[inline(never)]
    fn stats_chain_parent() -> u64 {
        stats_chain_leaf()
    }

    #[inline(never)]
    fn stats_static_chain(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        stats_chain_parent()
    }

    #[inline(never)]
    fn stats_shared_leaf() -> u64 {
        0
    }

    #[inline(never)]
    fn stats_global_root() -> i32 {
        global();
        low32(stats_shared_leaf()).cast_signed()
    }

    #[inline(never)]
    fn stats_shared_roots(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        stats_shared_leaf();
        u64::from(stats_global_root().cast_unsigned())
    }

    holds!(
        stats_main_only,
        stats_static_chain,
        stats_shared_roots,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_subprog_insn_stats.c:127` and `:194`,
/// `stats_async_direct` and `stats_async_nested`: `bpf_for_each_map_elem`
/// walks the one element of the array `timer_map` (`struct timer_value`,
/// one `struct bpf_timer`) with `stats_async_schedule`, which sets
/// `stats_async_leaf` as the callback of the timer of the value, or with
/// `stats_async_nested_schedule`, which sets `stats_async_outer`, itself
/// setting `stats_async_nested_leaf` as the callback of the timer it
/// receives; each callback returns 0 and each program returns 0.
/// `SEC("?raw_tp") __success __log_level(4)` with `__msg("subprog 0
/// (stats_async_direct) main insns_self 9 insns_total 18 stack 0")`,
/// `__msg("subprog {{[0-9]+}} (stats_async_schedule) static insns_self 7
/// insns_total 7 stack 0")`, `__msg("subprog {{[0-9]+}} (stats_async_leaf)
/// static insns_self 2 insns_total 2 stack 0") __msg("processed 18
/// insns")` and `__msg("subprog 0 (stats_async_nested) main insns_self 9
/// insns_total 25 stack 0")`, `__msg("subprog {{[0-9]+}}
/// (stats_async_nested_schedule) static insns_self 7 insns_total 7 stack
/// 0")`, `__msg("subprog {{[0-9]+}} (stats_async_outer) static insns_self 7
/// insns_total 7 stack 0")`, `__msg("subprog {{[0-9]+}}
/// (stats_async_nested_leaf) static insns_self 2 insns_total 2 stack 0")
/// __msg("processed 25 insns")`: the kernel loads both programs.
const _: () = {
    /// `struct timer_value` (`progs/verifier_subprog_insn_stats.c`, 16 bytes):
    /// `timer` 0.
    #[repr(C)]
    struct TimerValue {
        timer: BpfTimer,
    }

    static TIMER_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<TimerValue>();

    #[inline(never)]
    extern "C" fn stats_async_leaf(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        0
    }

    #[inline(never)]
    extern "C" fn stats_async_schedule(
        _map: *const BpfMap,
        _key: *const u8,
        value: *mut u8,
        _ctx: *mut u8,
    ) -> i64 {
        let r1 = value;
        bpf_timer_set_callback(r1, stats_async_leaf);
        0
    }

    #[inline(never)]
    fn stats_async_direct(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let timer_map = &raw const TIMER_MAP;
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_for_each_map_elem(timer_map, stats_async_schedule, r3, r4);
        0
    }

    #[inline(never)]
    extern "C" fn stats_async_nested_leaf(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        0
    }

    #[inline(never)]
    extern "C" fn stats_async_outer(
        _map: *const BpfMap,
        _key: *mut i32,
        timer: *mut u8,
    ) -> i32 {
        let r1 = timer;
        bpf_timer_set_callback(r1, stats_async_nested_leaf);
        0
    }

    #[inline(never)]
    extern "C" fn stats_async_nested_schedule(
        _map: *const BpfMap,
        _key: *const u8,
        value: *mut u8,
        _ctx: *mut u8,
    ) -> i64 {
        let r1 = value;
        bpf_timer_set_callback(r1, stats_async_outer);
        0
    }

    #[inline(never)]
    fn stats_async_nested(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let timer_map = &raw const TIMER_MAP;
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_for_each_map_elem(timer_map, stats_async_nested_schedule, r3, r4);
        0
    }

    pending!(stats_async_direct, stats_async_nested => [LinuxSafe, XDP]);
};

/// `progs/verifier_bpf_fastcall.c:11` to `:271`, `simple`,
/// `canary_arm64_riscv64`, `canary_zero_spills`, `wrong_reg_in_pattern1` to
/// `wrong_reg_in_pattern3`, `wrong_base_in_pattern`, `wrong_insn_in_pattern`,
/// `wrong_off_in_pattern1`, `wrong_off_in_pattern2`, `wrong_size_in_pattern`
/// and `partial_pattern`: spills of `r1` to `r5` around a call of the
/// `bpf_fastcall` helper `bpf_get_smp_processor_id` and fills after it,
/// whole (`r1` to `r5` at `r10 - 16` to `r10 - 48`, `r1` at `r10 - 16`, no
/// spill at all) or broken: the fill into another register (`r2`), a
/// callee-saved register (`r6`), `r0`, the spill through `r2 = r10`, an
/// instruction between call and fill (`r2 = 1`), a fill from another slot
/// (`r10 - 8` of the spills at `- 8` and `- 16`), a 4-byte slot at `r10 - 4`
/// or `r10 - 16`, and a 4-byte spill of `r1` at `r10 - 8` beside an 8-byte
/// spill of `r2` at `r10 - 16`. `SEC("raw_tp") __success`, with
/// `__log_level(4) __msg("subprog 0 (simple) main insns_self {{[0-9]+}}
/// insns_total {{[0-9]+}} stack 8")` and `__msg("subprog 0
/// (wrong_reg_in_pattern1) main {{.*}} stack 16")` and the `__xlated` forms
/// that drop the whole patterns and keep the broken ones: the kernel loads
/// the thirteen programs.
const _: () = {
    #[inline(never)]
    fn simple(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        store64(r10, -16, r1);
        store64(r10, -24, r2);
        store64(r10, -32, r3);
        store64(r10, -40, r4);
        store64(r10, -48, r5);
        let r0 = bpf_get_smp_processor_id();
        let _r5 = load64(r10, -48);
        let _r4 = load64(r10, -40);
        let _r3 = load64(r10, -32);
        let _r2 = load64(r10, -24);
        let _r1 = load64(r10, -16);
        r0
    }

    #[inline(never)]
    fn canary_arm64_riscv64(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -16, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r1 = load64(r10, -16);
        r0
    }

    #[inline(never)]
    fn canary_zero_spills(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        bpf_get_smp_processor_id()
    }

    #[inline(never)]
    fn wrong_reg_in_pattern1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -16, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r2 = load64(r10, -16);
        r0
    }

    #[inline(never)]
    fn wrong_reg_in_pattern2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r6: u64 = 1;
        store64(r10, -16, r6);
        let r0 = bpf_get_smp_processor_id();
        let _r6 = load64(r10, -16);
        r0
    }

    #[inline(never)]
    fn wrong_reg_in_pattern3(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r0: u64 = 1;
        store64(r10, -16, r0);
        let _r0 = low32(bpf_get_smp_processor_id());
        load64(r10, -16)
    }

    #[inline(never)]
    fn wrong_base_in_pattern(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        let r2 = r10;
        store64(r2, -16, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r1 = load64(r10, -16);
        r0
    }

    #[inline(never)]
    fn wrong_insn_in_pattern(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -16, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r2: u64 = 1;
        let _r1 = load64(r10, -16);
        r0
    }

    #[inline(never)]
    fn wrong_off_in_pattern1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn wrong_off_in_pattern2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r1: u64 = 1;
        store32(r10, -4, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r1 = load32(r10, -4);
        r0
    }

    #[inline(never)]
    fn wrong_size_in_pattern(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store32(r10, -16, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r1 = load32(r10, -16);
        r0
    }

    #[inline(never)]
    fn partial_pattern(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        let r2: u64 = 2;
        store32(r10, -8, r1);
        store64(r10, -16, r2);
        let r0 = bpf_get_smp_processor_id();
        let _r2 = load64(r10, -16);
        let _r1 = load32(r10, -8);
        r0
    }

    holds!(
        simple,
        canary_arm64_riscv64,
        canary_zero_spills,
        wrong_reg_in_pattern1,
        wrong_reg_in_pattern2,
        wrong_reg_in_pattern3,
        wrong_base_in_pattern,
        wrong_insn_in_pattern,
        wrong_off_in_pattern1,
        wrong_off_in_pattern2,
        wrong_size_in_pattern,
        partial_pattern,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bpf_fastcall.c:295` to `:555`, `min_stack_offset`,
/// `bad_fixed_read`, `bad_fixed_write`, `bad_varying_read`,
/// `bad_varying_write`, `bad_write_in_subprog`, `bad_helper_write`,
/// `invalidate_one_subprog` and `subprogs_use_independent_offsets`: a
/// `bpf_fastcall` pattern of `bpf_get_smp_processor_id` whose slots the
/// program also reaches outside the pattern: a second pattern below the
/// first (`r10 - 24`, `r10 - 32`); an 8-byte load or store at `r10 - 8`
/// through `r1 = r10 - 8`; a 1-byte load or store at `r10 + r7`, `r7` in
/// `[-9, -2]` from `-((args[0] & 7) + 2)`; the local function
/// `bad_write_in_subprog_aux` storing `r0 = 1` through `r1 = r10 - 8`;
/// `bpf_probe_read_kernel(r10 - 8, 1, 42)`; the local function
/// `invalidate_one_subprog_aux` with its own pattern at `r10 - 8` past a load
/// at `r10 - 8`; and `subprogs_use_independent_offsets_aux` with a pattern at
/// `r10 - 24` and a store at its own `r10 - 16`. `SEC("raw_tp") __success`
/// with the `__xlated` forms that keep the reached patterns: the kernel
/// loads the nine programs.
const _: () = {
    #[inline(never)]
    fn min_stack_offset(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        let r1: u64 = 1;
        let r2: u64 = 2;
        store64(r10, -8, r1);
        store64(r10, -16, r2);
        let _r0 = low32(bpf_get_smp_processor_id());
        let r2 = load64(r10, -16);
        let r1 = load64(r10, -8);
        store64(r10, -24, r1);
        store64(r10, -32, r2);
        let r0 = bpf_get_smp_processor_id();
        let _r2 = load64(r10, -32);
        let _r1 = load64(r10, -24);
        r0
    }

    #[inline(never)]
    fn bad_fixed_read(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r1 = load64(r10, -8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let _r1 = load64(r1, 0);
        r0
    }

    #[inline(never)]
    fn bad_fixed_write(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r1 = load64(r10, -8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, address(r1));
        r0
    }

    #[inline(never)]
    fn bad_varying_read(
        context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10: u64 = 16;
        let mut r6 = load64(ptr::from_ref(context).cast::<u8>(), 0);
        r6 &= 0x7;
        r6 = r6.wrapping_add(0x2);
        let mut r7: u64 = 0;
        r7 = r7.wrapping_sub(r6);
        let r1: u64 = 1;
        store64(frame.as_mut_ptr(), 0, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r1 = load64(frame.as_ptr(), 0);
        let mut r1 = r10;
        r1 = r1.wrapping_add(r7);
        let _r1 = u64::from(frame[offset(r1)]);
        r0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn bad_varying_write(
        context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10: u64 = 16;
        let mut r6 = load64(ptr::from_ref(context).cast::<u8>(), 0);
        r6 &= 0x7;
        r6 = r6.wrapping_add(0x2);
        let mut r7: u64 = 0;
        r7 = r7.wrapping_sub(r6);
        let r1: u64 = 1;
        store64(frame.as_mut_ptr(), 0, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r1 = load64(frame.as_ptr(), 0);
        let mut r1 = r10;
        r1 = r1.wrapping_add(r7);
        frame[offset(r1)] = low8(r7);
        r0
    }

    #[inline(never)]
    fn bad_write_in_subprog_aux(r1: *mut u8) -> u64 {
        let r0: u64 = 1;
        store64(r1, 0, r0);
        r0
    }

    #[inline(never)]
    fn bad_write_in_subprog(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        let _r0 = low32(bpf_get_smp_processor_id());
        let _r1 = load64(r10, -8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        bad_write_in_subprog_aux(r1)
    }

    #[inline(never)]
    fn bad_helper_write(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        let _r0 = low32(bpf_get_smp_processor_id());
        let _r1 = load64(r10, -8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let r2: u32 = 1;
        let r3: u64 = 42;
        bpf_probe_read_kernel(
            r1,
            u64::from(r2),
            ptr::with_exposed_provenance(offset(r3)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn invalidate_one_subprog_aux() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn invalidate_one_subprog(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        let _r0 = low32(bpf_get_smp_processor_id());
        let _r1 = load64(r10, -8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let _r1 = load64(r1, 0);
        invalidate_one_subprog_aux()
    }

    #[inline(never)]
    fn subprogs_use_independent_offsets_aux() -> u64 {
        let mut frame = [0_u8; 24];
        let r10 = frame.as_mut_ptr().wrapping_add(24);
        let r1: u64 = 1;
        store64(r10, -24, r1);
        let r0 = bpf_get_smp_processor_id();
        let r1 = load64(r10, -24);
        store64(r10, -16, r1);
        r0
    }

    #[inline(never)]
    fn subprogs_use_independent_offsets(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -16, r1);
        let _r0 = low32(bpf_get_smp_processor_id());
        let _r1 = load64(r10, -16);
        subprogs_use_independent_offsets_aux()
    }

    holds!(
        min_stack_offset,
        bad_fixed_read,
        bad_varying_read,
        bad_varying_write,
        bad_write_in_subprog,
        bad_helper_write,
        invalidate_one_subprog,
        subprogs_use_independent_offsets,
        => [LinuxSafe, XDP]
    );
    pending!(bad_fixed_write => [LinuxSafe, XDP]);
};

/// `progs/verifier_bpf_fastcall.c:601` to `:705`,
/// `helper_call_does_not_prevent_bpf_fastcall`, `jump_to_first_spill`,
/// `jump_to_call`, `jump_to_fill` and `unconditional_jump_to_fill`: the
/// pattern of `bpf_get_smp_processor_id` at `r10 - 8` followed by a second
/// spill, a call of `bpf_get_prandom_u32` and a fill of the same slot; and
/// `if r0 == 42` on `bpf_get_prandom_u32` jumping to the spill, to the call
/// past the spill, to the fill past spill and call, and to a `goto` back to
/// the fill. `SEC("raw_tp") __success __log_level(4)` with `__msg("subprog 0
/// (helper_call_does_not_prevent_bpf_fastcall) main {{.*}} stack 8")`,
/// `__msg("subprog 0 (jump_to_first_spill) main {{.*}} stack 0")`,
/// `__msg("subprog 0 (jump_to_call) main {{.*}} stack 8")`,
/// `__msg("subprog 0 (jump_to_fill) main {{.*}} stack 8")` and
/// `__msg("subprog 0 (unconditional_jump_to_fill) main {{.*}} stack 8")`:
/// the kernel loads the five programs, the frame holding the 8 bytes the
/// privileged loader reads unwritten on the jumping paths.
const _: () = {
    #[inline(never)]
    fn helper_call_does_not_prevent_bpf_fastcall(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        let _r0 = low32(bpf_get_smp_processor_id());
        let r1 = load64(r10, -8);
        store64(r10, -8, r1);
        let r0 = bpf_get_prandom_u32();
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn jump_to_first_spill(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0 = random;
        let r1: u64 = 1;
        'l0: {
            if r0 == 42 {
                break 'l0;
            }
        }
        store64(r10, -8, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn jump_to_call(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        random: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r0 = random;
        let r1: u64 = 1;
        'l0: {
            if r0 == 42 {
                break 'l0;
            }
            store64(r10, -8, r1);
        }
        let r0 = bpf_get_smp_processor_id();
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn jump_to_fill(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        random: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = random;
        let r1: u64 = 1;
        'l0: {
            if r0 == 42 {
                break 'l0;
            }
            store64(r10, -8, r1);
            r0 = bpf_get_smp_processor_id();
        }
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn unconditional_jump_to_fill(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        random: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = random;
        let r1: u64 = 1;
        'l1: {
            if r0 == 42 {
                break 'l1;
            }
            store64(r10, -8, r1);
            r0 = bpf_get_smp_processor_id();
        }
        let _r1 = load64(r10, -8);
        r0
    }

    holds!(
        helper_call_does_not_prevent_bpf_fastcall,
        jump_to_first_spill,
        jump_to_call,
        jump_to_fill,
        unconditional_jump_to_fill,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bpf_fastcall.c:734` and `:775`,
/// `may_goto_interaction_x86_64` and `may_goto_interaction`: the pattern of
/// `bpf_get_smp_processor_id` at `r10 - 16`, then `may_goto` with offset +1
/// over an 8-byte store of `r1` at `r10 - 8`. `SEC("raw_tp") __success
/// __log_level(4)` with `__msg("subprog 0 (may_goto_interaction_x86_64)
/// main {{.*}} stack 24")` and `__msg("subprog 0 (may_goto_interaction)
/// main {{.*}} stack 24")`, the `may_goto` counter at `r10 - 24` and its
/// timestamp at `r10 - 16` in the `__xlated` forms: the kernel loads both
/// programs.
const _: () = {
    #[inline(never)]
    fn may_goto_interaction_x86_64(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        exhausted: bool,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -16, r1);
        let r0 = bpf_get_smp_processor_id();
        let r1 = load64(r10, -16);
        if !exhausted {
            store64(r10, -8, r1);
        }
        r0
    }

    #[inline(never)]
    fn may_goto_interaction(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        exhausted: bool,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -16, r1);
        let r0 = bpf_get_smp_processor_id();
        let r1 = load64(r10, -16);
        if !exhausted {
            store64(r10, -8, r1);
        }
        r0
    }

    holds!(
        may_goto_interaction_x86_64,
        may_goto_interaction,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bpf_fastcall.c:825` and `:875`, `bpf_loop_interaction1`
/// and `bpf_loop_interaction2`: the pattern of `bpf_get_smp_processor_id`
/// at `r10 - 16` on `r1 = 1`, or on `r1 = 42` followed by a second spill
/// around `bpf_get_prandom_u32`, then `bpf_loop(r1, dummy_loop_callback, 0,
/// 0)` with the local function `dummy_loop_callback`, which returns 0.
/// `SEC("raw_tp") __success __log_level(4)` with `__msg("subprog 0
/// (bpf_loop_interaction1) main {{.*}} stack 32")`, `__msg("subprog 0
/// (bpf_loop_interaction2) main {{.*}} stack 40")` and `__msg("subprog 1
/// (dummy_loop_callback) static {{.*}} stack 0")`, the inlined `bpf_loop`
/// spilling `r6` to `r8` below the pattern: the kernel loads both
/// programs.
const _: () = {
    #[inline(never)]
    extern "C" fn dummy_loop_callback(_index: u64, _ctx: *mut u8) -> i64 {
        0
    }

    #[inline(never)]
    fn bpf_loop_interaction1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -16, r1);
        let _r0 = low32(bpf_get_smp_processor_id());
        let r1 = load64(r10, -16);
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), dummy_loop_callback, r3, r4);
        0
    }

    #[inline(never)]
    fn bpf_loop_interaction2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 42;
        store64(r10, -16, r1);
        let _r0 = low32(bpf_get_smp_processor_id());
        let r1 = load64(r10, -16);
        store64(r10, -16, r1);
        let _r0 = bpf_get_prandom_u32();
        let r1 = load64(r10, -16);
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), dummy_loop_callback, r3, r4);
        0
    }

    pending!(bpf_loop_interaction1, bpf_loop_interaction2 => [LinuxSafe, XDP]);
};

/// `progs/verifier_bpf_fastcall.c:921`, `cumulative_stack_depth`: an 8-byte
/// store of `r1 = 42` at `r10 - 512` (`MAX_BPF_STACK`), then a call of the
/// local function `cumulative_stack_depth_subprog`, whose only frame use is
/// the pattern of `bpf_get_smp_processor_id` at `r10 - 8`, which the kernel
/// drops. `SEC("raw_tp") __success __log_level(4) __msg("stack depth max
/// 512") __msg("subprog 0 (cumulative_stack_depth) main {{.*}} stack 512")
/// __msg("subprog 1 (cumulative_stack_depth_subprog) static {{.*}} stack
/// 0")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn cumulative_stack_depth_subprog(r1: u64) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, r1);
        let r0 = bpf_get_smp_processor_id();
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn cumulative_stack_depth(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r1: u64 = 42;
        store64(r10, -512, r1);
        cumulative_stack_depth_subprog(r1)
    }

    pending!(cumulative_stack_depth => [LinuxSafe, XDP]);
};

/// `progs/verifier_bpf_fastcall.c:959` and `:980`,
/// `kfunc_bpf_cast_to_kern_ctx` and `kfunc_bpf_rdonly_cast`: the pattern of
/// the `bpf_fastcall` kfunc `bpf_cast_to_kern_ctx` at `r10 - 32` on `r2 =
/// 1`, then `r0 = r2`, in a `cgroup/getsockname_unix` program; and the
/// pattern of `bpf_rdonly_cast(ctx, btf_id)` at `r10 - 32` on `r3 = 1`,
/// `btf_id` the kernel BTF id of `union bpf_attr`, then `r0 = r3`, in a
/// `raw_tp` program. `__success` with `__xlated("1: r0 = r1")`, and the success
/// the loader takes by default with `__xlated("4: r0 = r1")`: the kernel loads
/// both programs, each returning 1.
const _: () = {
    #[inline(never)]
    fn kfunc_bpf_cast_to_kern_ctx(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UNIX_GETSOCKNAME,
        >,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        let r2: u64 = 1;
        store64(r10, -32, r2);
        let _r0 = bpf_cast_to_kern_ctx(context);
        let r2 = load64(r10, -32);
        let r0 = r2;
        bounded(r0, 1, 1)
    }

    #[inline(never)]
    fn kfunc_bpf_rdonly_cast(
        context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        btf_id: u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        let r2 = btf_id;
        let r3: u64 = 1;
        store64(r10, -32, r3);
        let _r0 = bpf_rdonly_cast(context, u64::from(r2));
        let r3 = load64(r10, -32);
        r3
    }

    pending!(
        kfunc_bpf_cast_to_kern_ctx,
        kfunc_bpf_rdonly_cast,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/basic_call.c:2` to `:35`, "invalid call insn1", "invalid call
/// insn2", "invalid function call" and "invalid argument register": a call
/// through a register (`BPF_JMP | BPF_CALL | BPF_X`), a call whose reserved
/// `src_reg` field holds 1, a call of the helper number 1234567, and a
/// second call of `bpf_get_cgroup_classid` that reads `r1` past the first.
/// `.errstr = "unknown opcode 8d"`, `.errstr = "BPF_CALL uses reserved"`,
/// `.errstr = "invalid func unknown#1234567"` and `.errstr = "R1
/// !read_ok"`, each `.result = REJECT`: the kernel ends the four loads.
const _: () = {
    #[inline(never)]
    fn invalid_call_insn1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_call_insn2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_function_call(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_argument_register(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        classid: u64,
    ) -> u64 {
        let _r0 = classid;
        ended()
    }

    breaks!(
        invalid_call_insn1,
        invalid_call_insn2,
        invalid_function_call,
        invalid_argument_register,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/basic_call.c:37`, "non-invalid argument register": `r6 = r1`
/// keeps the context across the first call of `bpf_get_cgroup_classid`,
/// and `r1 = r6` hands it to the second, whose answer the program returns.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn non_invalid_argument_register(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        first: u64,
        second: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let _r0 = first;
        let _r1 = r6;
        second
    }

    holds!(non_invalid_argument_register => [LinuxSafe, XDP]);
};

/// `verifier/pseudo_func.c:6`, "BPF_PSEUDO_FUNC reference to the main
/// program": a `tracepoint` program initializes the timer of the 16-byte
/// value (`struct bpf_timer`) that `bpf_map_lookup_elem` answers for the
/// zero key of the timer array (`.fixup_map_timer`), past its null check,
/// then loads `r2` through the `ld_imm64` of `BPF_PSEUDO_FUNC` at -15, the
/// main program `main_prog` itself, for `bpf_timer_set_callback`.
/// `.result = REJECT`, `.errstr = "callback function cannot be the main
/// program"`: the kernel ends the load at that `ld_imm64`.
const _: () = {
    /// `struct timer` of `create_map_timer` (`test_verifier.c:716` to
    /// `:718`, 16 bytes): the timer `t` 0, the value BTF of `map_timer`.
    #[repr(C)]
    struct Timer {
        t: BpfTimer,
    }

    static MAP_TIMER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<Timer>();

    #[inline(never)]
    fn bpf_pseudo_func_reference_to_the_main_program(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&mut Timer>,
    ) -> u64 {
        let timer_map = &raw const MAP_TIMER;
        let _key: u32 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(value).cast::<u8>();
        let r1 = r6;
        let r3: u64 = 0;
        bpf_timer_init(r1, timer_map, r3);
        let _r1 = r6;
        ended()
    }

    breaks!(bpf_pseudo_func_reference_to_the_main_program => [LinuxSafe, XDP]);
};

/// `progs/verifier_stack_arg.c:36` and `:54`, `stack_arg_6args` ("stack_arg:
/// subprog with 6 args") and `stack_arg_two_subprogs` ("stack_arg: two
/// subprogs with >5 args"): `subprog_6args(1, 2, 3, 4, 5, 6)`, the sixth
/// argument in the outgoing slot `r11 - 8`; and `subprog_6args(1, 2, 3, 4,
/// 5, 10)` kept in `r6`, then `subprog_7args(1, 2, 3, 4, 5, 20, 30)` with
/// `r11 - 8` and `r11 - 16`, whose answer `r0 += r6` adds to it; each local
/// function returns the sum of its arguments. `__success __retval(21)` and
/// `__success __retval(90)`: the kernel loads both `tc` programs.
const _: () = {
    #[inline(never)]
    fn subprog_6args(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32) -> i32 {
        a.wrapping_add(b)
            .wrapping_add(c)
            .wrapping_add(d)
            .wrapping_add(e)
            .wrapping_add(f)
    }

    #[inline(never)]
    fn subprog_7args(
        a: i32,
        b: i32,
        c: i32,
        d: i32,
        e: i32,
        f: i32,
        g: i32,
    ) -> i32 {
        a.wrapping_add(b)
            .wrapping_add(c)
            .wrapping_add(d)
            .wrapping_add(e)
            .wrapping_add(f)
            .wrapping_add(g)
    }

    #[inline(never)]
    fn stack_arg_6args(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        u64::from(subprog_6args(1, 2, 3, 4, 5, 6).cast_unsigned())
    }

    #[inline(never)]
    fn stack_arg_two_subprogs(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let r0 = u64::from(subprog_6args(1, 2, 3, 4, 5, 10).cast_unsigned());
        let r6 = r0;
        let r0 =
            u64::from(subprog_7args(1, 2, 3, 4, 5, 20, 30).cast_unsigned());
        r0.wrapping_add(r6)
    }

    holds!(stack_arg_6args, stack_arg_two_subprogs => [LinuxSafe, XDP]);
};

/// `progs/verifier_stack_arg.c:82` and `:96`, `stack_arg_read_uninitialized`
/// ("stack_arg: read from uninitialized stack arg slot") and
/// `stack_arg_gap_at_minus8` ("stack_arg: gap at offset -8, only wrote
/// -16"): the main program loads its incoming slot `r11 + 8`, which a main
/// program lacks, and a call of `subprog_7args` with `r11 - 16` written and
/// `r11 - 8` unwritten. `__failure __msg("invalid read from stack arg off 8
/// depth 0")` and `__failure __msg("callee expects 7 args, stack arg1 is not
/// initialized")`: the kernel ends both loads.
const _: () = {
    #[inline(never)]
    fn stack_arg_read_uninitialized(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn stack_arg_gap_at_minus8(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let _r1: u64 = 1;
        let _r2: u64 = 2;
        let _r3: u64 = 3;
        let _r4: u64 = 4;
        let _r5: u64 = 5;
        let _arg7: u64 = 30;
        ended()
    }

    breaks!(
        stack_arg_read_uninitialized,
        stack_arg_gap_at_minus8,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_stack_arg.c:115` and `:241`,
/// `stack_arg_pruning_type_mismatch` ("stack_arg: pruning with different
/// stack arg types") and `stack_arg_null_propagation_fail` ("stack_arg: null
/// propagation rejects deref on null branch"): `subprog_deref_arg6`, which
/// loads 8 bytes through its sixth argument, takes in `r11 - 8` the frame
/// pointer `r10 - 8` where `bpf_get_prandom_u32() s> 3` fails and the scalar
/// 42 where it holds; and takes the value of `map_hash_8b` that
/// `bpf_map_lookup_elem` answers for the zero key, on the path where that
/// answer stands null. `__failure __log_level(2)
/// __flag(BPF_F_TEST_STATE_FREQ) __msg("arg JOIN insn 9 -> 10 r1: fp0-8 + _
/// => fp0-8|fp0+0") __msg("arg JOIN insn 9 -> 10 sa0: fp0-8 + _ =>
/// fp0-8|fp0+0") __msg("R{{[0-9]}} invalid mem access 'scalar'")` and
/// `__failure __msg("R{{[0-9]}} invalid mem access 'scalar'")`: the kernel
/// ends both loads.
const _: () = {
    #[inline(never)]
    fn subprog_deref_arg6(
        _a: i64,
        _b: i64,
        _c: i64,
        _d: i64,
        _e: i64,
        f: *const i64,
    ) -> i64 {
        // SAFETY: `f` names the sixth argument, the access the kernel checks
        // against the region it points into.
        unsafe { f.read_unaligned() }
    }

    #[inline(never)]
    fn stack_arg_pruning_type_mismatch(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r6 = random;
        let r7: u64 = 0;
        store64(r10, -8, r7);
        let arg6: *const i64;
        if r6.cast_signed() > 3 {
            arg6 = ptr::with_exposed_provenance(42);
        } else {
            let mut r1 = r10;
            r1 = r1.wrapping_offset(-8);
            arg6 = r1.cast();
        }
        let r1 = r6;
        subprog_deref_arg6(r1.cast_signed(), 0, 0, 0, 0, arg6).cast_unsigned()
    }

    #[inline(never)]
    fn stack_arg_null_propagation_fail(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let _key: u64 = 0;
        let arg6: *const i64 =
            value.map_or(ptr::null(), |value| value.as_ptr().cast());
        'l0: {
            if !arg6.is_null() {
                break 'l0;
            }
            subprog_deref_arg6(0, 0, 0, 0, 0, arg6);
        }
        0
    }

    breaks!(
        stack_arg_pruning_type_mismatch,
        stack_arg_null_propagation_fail,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_stack_arg.c:154` and `:203`, `stack_arg_release_ref`
/// ("stack_arg: release_reference invalidates stack arg slot") and
/// `stack_arg_stale_pkt_ptr` ("stack_arg: pkt pointer in stack arg slot
/// invalidated after pull_data"): the socket of `bpf_sk_lookup_tcp` stored
/// in `r11 - 8` past its null check and released through `bpf_sk_release`,
/// and the packet pointer `data` stored in `r11 - 8` past the check `data
/// + 8 > data_end` and ended by `bpf_skb_pull_data(skb, 0)`, each before a
/// call of `subprog_deref_arg6(1, 2, 3, 4, 5)`, whose sixth argument the
/// kernel then holds unwritten. `__failure __msg("callee expects 6 args,
/// stack arg1 is not initialized")` (twice): the kernel ends both loads.
const _: () = {
    #[inline(never)]
    fn stack_arg_release_ref(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r6 = context;
        let r2: u64 = 0;
        store32(r10, -8, r2);
        store64(r10, -16, r2);
        store64(r10, -24, r2);
        store64(r10, -32, r2);
        store64(r10, -40, r2);
        store64(r10, -48, r2);
        let r1 = r6;
        let r2 = r10.wrapping_offset(-48);
        let r0 = bpf_sk_lookup_tcp(r1, r2, 36, 0, 0);
        if r0.is_null() {
            return 0;
        }
        let _arg6 = r0;
        bpf_sk_release(r0.cast());
        ended()
    }

    #[inline(never)]
    fn stack_arg_stale_pkt_ptr(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let range = packet.as_ptr_range();
        let r7 = range.start;
        let r8 = range.end;
        let mut r0 = r7;
        r0 = r0.wrapping_add(8);
        if r0 > r8 {
            return 0;
        }
        let _arg6 = r7;
        bpf_skb_pull_data(r6, 0);
        ended()
    }

    breaks!(stack_arg_release_ref, stack_arg_stale_pkt_ptr => [LinuxSafe, XDP]);
};

/// `progs/verifier_stack_arg.c:279`, `:320` and `:407`,
/// `stack_arg_missing_store_one_branch` ("stack_arg: missing store on one
/// branch"), `stack_arg_shared_store` ("stack_arg: share a store for both
/// branches") and `stack_arg_sequential_calls` ("stack_arg: sequential calls
/// reuse slots"): `r11 - 16 = 20` before `if bpf_get_prandom_u32() > 0`,
/// then `subprog_7args(1, 2, 3, 4, 5, arg6, 20)` on both paths with `arg6`
/// written (10) on one path alone or on both (10 and 30); and two calls of
/// `subprog_7args` with `r11 - 8 = 6` and `r11 - 16 = 7` written before the
/// first alone, the call consuming its slots. `__failure __msg("callee
/// expects 7 args, stack arg1 is not initialized")`, `__success
/// __retval(0)` and `__failure __msg("callee expects 7 args, stack arg1 is
/// not initialized")`: the kernel loads the second program and ends the
/// first and the third.
const _: () = {
    #[inline(never)]
    fn subprog_7args(
        a: i32,
        b: i32,
        c: i32,
        d: i32,
        e: i32,
        f: i32,
        g: i32,
    ) -> i32 {
        a.wrapping_add(b)
            .wrapping_add(c)
            .wrapping_add(d)
            .wrapping_add(e)
            .wrapping_add(f)
            .wrapping_add(g)
    }

    #[inline(never)]
    fn stack_arg_missing_store_one_branch(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        random: u64,
    ) -> u64 {
        let r0 = random;
        let arg7: i32 = 20;
        'l1: {
            if r0 > 0 {
                return ended();
            }
            let arg6: i32 = 10;
            subprog_7args(1, 2, 3, 4, 5, arg6, arg7);
            break 'l1;
        }
        0
    }

    #[inline(never)]
    fn stack_arg_shared_store(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        random: u64,
    ) -> u64 {
        let r0 = random;
        let arg7: i32 = 20;
        'l1: {
            if r0 > 0 {
                let arg6: i32 = 30;
                subprog_7args(1, 2, 3, 4, 5, arg6, arg7);
                break 'l1;
            }
            let arg6: i32 = 10;
            subprog_7args(1, 2, 3, 4, 5, arg6, arg7);
        }
        0
    }

    #[inline(never)]
    fn stack_arg_sequential_calls(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let r0 = u64::from(subprog_7args(1, 2, 3, 4, 5, 6, 7).cast_unsigned());
        let _r6 = r0;
        ended()
    }

    holds!(stack_arg_shared_store => [LinuxSafe, XDP]);
    breaks!(
        stack_arg_missing_store_one_branch,
        stack_arg_sequential_calls,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_stack_arg.c:361` and `:384`, `stack_arg_write_beyond_max`
/// ("stack_arg: write beyond max outgoing depth") and
/// `stack_arg_write_unused_slot` ("stack_arg: write unused stack arg slot"):
/// `subprog_7args(1, 2, 3, 4, 5, 10, 20)` past a store of 99 at `r11 - 80`,
/// past the seventh slot, or at `r11 - 40`, a slot the call leaves aside.
/// `__failure __msg("stack arg write offset -80 exceeds max 7 stack args")`
/// and `__failure __msg("func#0 writes 5 stack arg slots, but calls only
/// require 2")`: the kernel ends both loads wherever the store stands.
const _: () = {
    #[inline(never)]
    fn stack_arg_write_beyond_max(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn stack_arg_write_unused_slot(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        ended()
    }

    breaks!(
        stack_arg_write_beyond_max,
        stack_arg_write_unused_slot,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_stack_arg.c:437`, `dummy_test` ("stack_arg is not
/// supported by compiler or jit, use a dummy test"): the `socket` program
/// the file holds where the compiler lacks `__BPF_FEATURE_STACK_ARGUMENT`
/// returns 0. `__success`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn dummy_test(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        0
    }

    holds!(dummy_test => [LinuxSafe, XDP]);
};

/// `progs/verifier_stack_arg_order.c:22`, `:56` and `:93`,
/// `stack_arg_load_after_store` ("stack_arg: r11 load after r11 store"),
/// `stack_arg_load_after_call` ("stack_arg: r11 load after a call") and
/// `stack_arg_pruning_load_after_call` ("stack_arg: pruning keeps r11 load
/// ordering"): a call with the sixth argument 6 of
/// `subprog_bad_order_6args`, which stores `r1` into its outgoing slot `r11
/// - 8` before it loads its incoming slot `r11 + 8`; of
/// `subprog_call_before_load_6args`, which calls `bpf_get_prandom_u32`
/// before that load; and of `subprog_pruning_call_before_load_6args`, which
/// calls `bpf_get_prandom_u32` where its first argument `s> 0` holds, on
/// the first argument `bpf_get_prandom_u32` answers. `__failure
/// __msg("r11 load must be before any r11 store or call insn")` (three
/// times, the third with `__flag(BPF_F_TEST_STATE_FREQ)`): the kernel ends
/// the three loads wherever the load stands.
const _: () = {
    #[inline(never)]
    fn subprog_bad_order_6args(
        _a: i32,
        _b: i32,
        _c: i32,
        _d: i32,
        _e: i32,
        _f: i32,
    ) -> i32 {
        low32(ended()).cast_signed()
    }

    #[inline(never)]
    fn stack_arg_load_after_store(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        u64::from(subprog_bad_order_6args(1, 2, 3, 4, 5, 6).cast_unsigned())
    }

    #[inline(never)]
    fn subprog_call_before_load_6args(
        _a: i32,
        _b: i32,
        _c: i32,
        _d: i32,
        _e: i32,
        _f: i32,
    ) -> i32 {
        let _r0 = bpf_get_prandom_u32();
        low32(ended()).cast_signed()
    }

    #[inline(never)]
    fn stack_arg_load_after_call(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        u64::from(
            subprog_call_before_load_6args(1, 2, 3, 4, 5, 6).cast_unsigned(),
        )
    }

    #[inline(never)]
    fn subprog_pruning_call_before_load_6args(
        a: i64,
        _b: i32,
        _c: i32,
        _d: i32,
        _e: i32,
        _f: i32,
    ) -> i32 {
        let r1 = a;
        'l1: {
            if r1 <= 0 {
                break 'l1;
            }
            let _r0 = bpf_get_prandom_u32();
        }
        low32(ended()).cast_signed()
    }

    #[inline(never)]
    fn stack_arg_pruning_load_after_call(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        random: u64,
    ) -> u64 {
        let r0 = random;
        let r1 = r0;
        u64::from(
            subprog_pruning_call_before_load_6args(
                r1.cast_signed(),
                2,
                3,
                4,
                5,
                6,
            )
            .cast_unsigned(),
        )
    }

    breaks!(
        stack_arg_load_after_store,
        stack_arg_load_after_call,
        stack_arg_pruning_load_after_call,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_stack_arg_order.c:136` and `:155`,
/// `stack_arg_read_without_write_1` ("stack_arg: read without caller
/// write") and `stack_arg_read_without_write_2` ("stack_arg: read with
/// not-initialized caller write"): `subprog_bad_ptr_7args(0, 0, 0, 0, 0)`,
/// a `void` local function of seven arguments that loads its slots `r11 +
/// 8` and `r11 + 16`, called with both slots unwritten; and called twice
/// past `r11 - 8 = 0` and `r11 - 16 = 0`, the first call consuming the
/// slots, so the second loads unwritten arguments into `r0` and the exit
/// reads it. `__failure __msg("callee expects 7 args, stack arg1 is not
/// initialized")` and `__failure __msg("R0 !read_ok")`: the kernel ends both
/// loads.
const _: () = {
    #[inline(never)]
    fn subprog_bad_ptr_7args(
        _a: *mut i64,
        _b: i32,
        _c: i32,
        _d: i32,
        _e: i32,
        f: i32,
        g: i32,
    ) {
        let _r0 = f;
        let _r1 = g;
    }

    #[inline(never)]
    fn stack_arg_read_without_write_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn stack_arg_read_without_write_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        subprog_bad_ptr_7args(ptr::null_mut(), 0, 0, 0, 0, 0, 0);
        ended()
    }

    breaks!(
        stack_arg_read_without_write_1,
        stack_arg_read_without_write_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_stack_arg_order.c:170`, `dummy_test` ("stack_arg order is
/// not supported by compiler or jit, use a dummy test"): the `socket`
/// program the file holds where the compiler lacks
/// `__BPF_FEATURE_STACK_ARGUMENT` returns 0. `__success`: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    fn dummy_test(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        0
    }

    holds!(dummy_test => [LinuxSafe, XDP]);
};

/// `progs/stack_arg_fail.c:11` to `:103`, `test_stack_arg_big`,
/// `r11_alu_reject` ("r11 in ALU instruction"), `r11_store_non_dw` ("r11
/// store with non-DW size"), `r11_store_unaligned` ("r11 store with
/// unaligned offset"), `r11_store_positive_off` ("r11 store with positive
/// offset"), `r11_load_negative_off` ("r11 load with negative offset"),
/// `r11_load_non_dw` ("r11 load with non-DW size") and `r11_store_zero_off`
/// ("r11 store with zero offset"): the kfunc
/// `bpf_kfunc_call_stack_arg_big(1, 2, 3, 4, 5, s)` with the 16-byte
/// `struct prog_test_big_arg s = { .a = 1, .b = 2 }` as its sixth argument;
/// `r11 += 1`, `*(u32 *)(r11 - 8) = r1`, `*(u64 *)(r11 - 4) = r1`, `*(u64
/// *)(r11 + 8) = r1`, `r0 = *(u64 *)(r11 - 8)`, `r0 = *(u32 *)(r11 + 8)` and
/// `*(u64 *)(r11 + 0) = r1`. `__failure __msg("Unrecognized *(R11-8) type
/// STRUCT")` and `__failure __msg("R11 is invalid")` (seven times): the
/// kernel ends the eight loads wherever the instruction stands.
const _: () = {
    #[inline(never)]
    fn test_stack_arg_big(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn r11_alu_reject(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn r11_store_non_dw(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn r11_store_unaligned(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn r11_store_positive_off(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn r11_load_negative_off(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn r11_load_non_dw(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn r11_store_zero_off(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    breaks!(
        test_stack_arg_big,
        r11_alu_reject,
        r11_store_non_dw,
        r11_store_unaligned,
        r11_store_positive_off,
        r11_load_negative_off,
        r11_load_non_dw,
        r11_store_zero_off,
        => [LinuxSafe, XDP]
    );
};

/// `progs/stack_arg_fail.c:107`, `test_stack_arg_big` ("stack_arg_fail: not
/// supported, dummy test"): the `tc` program the file holds where the
/// compiler lacks `__BPF_FEATURE_STACK_ARGUMENT` returns 0. `__success`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn test_stack_arg_big(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        0
    }

    holds!(test_stack_arg_big => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:2` and `:13`, "calls: invalid kfunc call not
/// eliminated" and "calls: invalid kfunc call unreachable": a `tracepoint`
/// program calls a kfunc of BTF id 0 (`BPF_PSEUDO_KFUNC_CALL` with imm 0)
/// first, or past `r0 = 1; if r0 > 0 goto +2`, which jumps over it to the
/// exit. `.result = REJECT`, `.errstr = "invalid kernel function call not
/// eliminated in verifier pass"` and `.result = ACCEPT`: the kernel ends the
/// first load and loads the second.
const _: () = {
    #[inline(never)]
    fn calls_invalid_kfunc_call_not_eliminated(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_invalid_kfunc_call_unreachable(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let r0: u64 = 1;
        if r0 > 0 {
            return r0;
        }
        ended()
    }

    holds!(calls_invalid_kfunc_call_unreachable => [LinuxSafe, XDP]);
    breaks!(calls_invalid_kfunc_call_not_eliminated => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:25` to `:85`, "calls: invalid kfunc call: ptr_to_mem to
/// struct with non-scalar", "... with nesting depth > 4", "... with FAM",
/// "calls: invalid kfunc call: reg->type != PTR_TO_CTX" and "calls: invalid
/// kfunc call: void * not allowed in func proto without mem size arg": a
/// `tc` program hands the frame pointer `r10 - 8` to
/// `bpf_kfunc_call_test_fail1`, `bpf_kfunc_call_test_fail2`,
/// `bpf_kfunc_call_test_fail3`, `bpf_kfunc_call_test_pass_ctx` and
/// `bpf_kfunc_call_test_mem_len_fail1` (`.fixup_kfunc_btf_id`), the last
/// with `r2` unwritten. `.result = REJECT` with `.errstr = "R1 is fp
/// expected STRUCT prog_test_fail1"`, `"max struct nesting depth
/// exceeded\nR1 is fp expected STRUCT prog_test_fail2"`, `"R1 is fp expected
/// STRUCT prog_test_fail3"`, `"R1 expected pointer to ctx, but got fp"` and
/// `"R1 pointer type UNKNOWN  must point to scalar"`: the kernel ends the
/// five loads.
const _: () = {
    #[inline(never)]
    fn calls_invalid_kfunc_call_ptr_to_mem_to_struct_with_non_scalar(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        bpf_kfunc_call_test_fail1(r1);
        ended()
    }

    #[inline(never)]
    fn calls_invalid_kfunc_call_ptr_to_mem_to_struct_with_nesting_depth_4(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        bpf_kfunc_call_test_fail2(r1);
        ended()
    }

    #[inline(never)]
    fn calls_invalid_kfunc_call_ptr_to_mem_to_struct_with_fam(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        bpf_kfunc_call_test_fail3(r1);
        ended()
    }

    #[inline(never)]
    fn calls_invalid_kfunc_call_reg_type_ptr_to_ctx(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        bpf_kfunc_call_test_pass_ctx(r1);
        ended()
    }

    #[inline(never)]
    fn calls_invalid_kfunc_call_void_not_allowed_in_func_proto_without_mem_size_arg(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        bpf_kfunc_call_test_mem_len_fail1(
            r1,
            i64::from(low32(ended()).cast_signed()).cast_unsigned(),
        );
        ended()
    }

    breaks!(
        calls_invalid_kfunc_call_ptr_to_mem_to_struct_with_non_scalar,
        calls_invalid_kfunc_call_ptr_to_mem_to_struct_with_nesting_depth_4,
        calls_invalid_kfunc_call_ptr_to_mem_to_struct_with_fam,
        calls_invalid_kfunc_call_reg_type_ptr_to_ctx,
        calls_invalid_kfunc_call_void_not_allowed_in_func_proto_without_mem_size_arg,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:100` to `:162`, "calls: trigger reg2btf_ids[reg->type]
/// for reg->type > __BPF_REG_TYPE_MAX", "calls: invalid kfunc call:
/// reg->off must be zero when passed to release kfunc", "calls: invalid
/// kfunc call: don't match first member type when passed to release kfunc"
/// and "calls: invalid kfunc call: PTR_TO_BTF_ID with negative offset": a
/// `tc` program takes the reference `bpf_kfunc_call_test_acquire` answers
/// for the zeroed 8 bytes at `r10 - 8` and releases it before its null
/// check; releases it through `bpf_kfunc_call_memb_release` moved by 8; takes
/// the reference of `bpf_kfunc_call_memb_acquire` and releases it through
/// `bpf_kfunc_call_memb1_release`; and hands the reference moved by -4 to
/// `bpf_kfunc_call_test_offset` before its release. `.result = REJECT` with
/// `.errstr = "Possibly NULL pointer passed to trusted R1"`, `"R1 must have
/// zero offset when passed to release func"`, `"kernel function
/// bpf_kfunc_call_memb1_release R1 expected pointer"` and `"ptr R1 off=-4
/// disallowed"`: the kernel ends the four loads.
///
/// The unprivileged loader reads as
/// `calls_invalid_kfunc_call_ptr_to_btf_id_with_negative_offset_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn calls_trigger_reg2btf_ids_reg_type_for_reg_type_bpf_reg_type_max(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 0);
        let r0 = bpf_kfunc_call_test_acquire(r1.cast())
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        let r1 = r0;
        bpf_kfunc_call_test_release(Referenced::from_raw(r1.cast()));
        ended()
    }

    #[inline(never)]
    fn calls_invalid_kfunc_call_reg_off_must_be_zero_when_passed_to_release_kfunc(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 0);
        let mut r0 = bpf_kfunc_call_test_acquire(r1.cast())
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if r0.is_null() {
            return address(r0);
        }
        r0 = r0.wrapping_add(8);
        let r1 = r0;
        bpf_kfunc_call_memb_release(Referenced::from_raw(r1.cast()));
        0
    }

    #[inline(never)]
    fn calls_invalid_kfunc_call_don_t_match_first_member_type_when_passed_to_release_kfunc(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let _r0: u64 = 0;
        let r0 = bpf_kfunc_call_memb_acquire()
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if r0.is_null() {
            return address(r0);
        }
        let r1 = r0;
        bpf_kfunc_call_memb1_release(Referenced::from_raw(r1.cast()));
        0
    }

    #[inline(never)]
    fn calls_invalid_kfunc_call_ptr_to_btf_id_with_negative_offset(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 0);
        let r0 = bpf_kfunc_call_test_acquire(r1.cast())
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        let r2 = r0;
        if r0.is_null() {
            return address(r0);
        }
        let mut r1 = r0;
        r1 = r1.wrapping_offset(-4);
        bpf_kfunc_call_test_offset(r1);
        let r1 = r2;
        bpf_kfunc_call_test_release(Referenced::from_raw(r1.cast()));
        0
    }

    #[inline(never)]
    fn calls_invalid_kfunc_call_ptr_to_btf_id_with_negative_offset_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 0);
        let r0 = bpf_kfunc_call_test_acquire(r1.cast())
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        let r2 = r0;
        if r0.is_null() {
            return address(r0);
        }
        let mut r1 = r0;
        r1 = r1.wrapping_offset(-4);
        bpf_kfunc_call_test_offset(r1);
        let r1 = r2;
        bpf_kfunc_call_test_release(Referenced::from_raw(r1.cast()));
        0
    }

    breaks!(
        calls_trigger_reg2btf_ids_reg_type_for_reg_type_bpf_reg_type_max,
        calls_invalid_kfunc_call_reg_off_must_be_zero_when_passed_to_release_kfunc,
        calls_invalid_kfunc_call_don_t_match_first_member_type_when_passed_to_release_kfunc,
        calls_invalid_kfunc_call_ptr_to_btf_id_with_negative_offset,
        calls_invalid_kfunc_call_ptr_to_btf_id_with_negative_offset_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:191`, "calls: invalid kfunc call: PTR_TO_BTF_ID with
/// variable offset": past the null check of the reference
/// `bpf_kfunc_call_test_acquire` answers, `r2` loads the 4-byte `b` (4);
/// the program releases the reference where `r2 > 4` and otherwise, past
/// `r2 >= 0`, releases it moved by `r2`. `.result = REJECT`, `.errstr = "R1
/// must have zero offset when passed to release func or trusted arg to
/// kfunc"`: the kernel ends the load.
///
/// The unprivileged loader reads as
/// `calls_invalid_kfunc_call_ptr_to_btf_id_with_variable_offset_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    #[allow(unused_comparisons)]
    fn calls_invalid_kfunc_call_ptr_to_btf_id_with_variable_offset(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 0);
        let r0 = bpf_kfunc_call_test_acquire(r1.cast())
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if r0.is_null() {
            return address(r0);
        }
        let mut r1 = r0;
        let r2 = load32(r0, 4);
        'insn12: {
            if r2 <= 4 {
                break 'insn12;
            }
            bpf_kfunc_call_test_release(Referenced::from_raw(r1.cast()));
            return 0;
        }
        'insn16: {
            if r2 >= 0 {
                break 'insn16;
            }
            bpf_kfunc_call_test_release(Referenced::from_raw(r1.cast()));
            return 0;
        }
        r1 = r1.wrapping_add(offset(r2));
        bpf_kfunc_call_test_release(Referenced::from_raw(r1.cast()));
        0
    }

    #[inline(never)]
    #[allow(unused_comparisons)]
    fn calls_invalid_kfunc_call_ptr_to_btf_id_with_variable_offset_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 0);
        let r0 = bpf_kfunc_call_test_acquire(r1.cast())
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if r0.is_null() {
            return address(r0);
        }
        let mut r1 = r0;
        let r2 = load32(r0, 4);
        'insn12: {
            if r2 <= 4 {
                break 'insn12;
            }
            bpf_kfunc_call_test_release(Referenced::from_raw(r1.cast()));
            return 0;
        }
        'insn16: {
            if r2 >= 0 {
                break 'insn16;
            }
            bpf_kfunc_call_test_release(Referenced::from_raw(r1.cast()));
            return 0;
        }
        r1 = r1.wrapping_add(offset(r2));
        bpf_kfunc_call_test_release(Referenced::from_raw(r1.cast()));
        0
    }

    breaks!(
        calls_invalid_kfunc_call_ptr_to_btf_id_with_variable_offset,
        calls_invalid_kfunc_call_ptr_to_btf_id_with_variable_offset_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:226` and `:253`, "calls: invalid kfunc call: referenced
/// arg needs refcounted PTR_TO_BTF_ID" and "calls: valid kfunc call:
/// referenced arg needs refcounted PTR_TO_BTF_ID": past the null check of
/// the reference `bpf_kfunc_call_test_acquire` answers, a `tc` program hands
/// it to `bpf_kfunc_call_test_ref`, then hands its 8-byte field `next` (16)
/// to `bpf_kfunc_call_test_ref`, or releases it. `.result = REJECT`,
/// `.errstr = "R1 must be"` and `.result = ACCEPT`, each with
/// `.result_unpriv = REJECT` for a `tc` program the unprivileged loader
/// leaves aside: the kernel ends the first load and loads the second.
///
/// The unprivileged loader reads as
/// `calls_invalid_kfunc_call_referenced_arg_needs_refcounted_ptr_to_btf_id_unprivileged`
/// and
/// `calls_valid_kfunc_call_referenced_arg_needs_refcounted_ptr_to_btf_id_unprivileged`:
/// the kernel ends both loads for it.
const _: () = {
    #[inline(never)]
    fn calls_invalid_kfunc_call_referenced_arg_needs_refcounted_ptr_to_btf_id(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 0);
        let r0 = bpf_kfunc_call_test_acquire(r1.cast())
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if r0.is_null() {
            return address(r0);
        }
        let r6 = r0;
        let r1 = r0;
        bpf_kfunc_call_test_ref(kernel_object(r1.cast()));
        let r1: *mut u8 =
            ptr::with_exposed_provenance_mut(offset(load64(r6, 16)));
        bpf_kfunc_call_test_ref(kernel_object(r1.cast()));
        0
    }

    #[inline(never)]
    fn calls_invalid_kfunc_call_referenced_arg_needs_refcounted_ptr_to_btf_id_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 0);
        let r0 = bpf_kfunc_call_test_acquire(r1.cast())
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if r0.is_null() {
            return address(r0);
        }
        let r6 = r0;
        let r1 = r0;
        bpf_kfunc_call_test_ref(kernel_object(r1.cast()));
        let r1: *mut u8 =
            ptr::with_exposed_provenance_mut(offset(load64(r6, 16)));
        bpf_kfunc_call_test_ref(kernel_object(r1.cast()));
        0
    }

    #[inline(never)]
    fn calls_valid_kfunc_call_referenced_arg_needs_refcounted_ptr_to_btf_id(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 0);
        let r0 = bpf_kfunc_call_test_acquire(r1.cast())
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if r0.is_null() {
            return address(r0);
        }
        let r6 = r0;
        let r1 = r0;
        bpf_kfunc_call_test_ref(kernel_object(r1.cast()));
        let r1 = r6;
        bpf_kfunc_call_test_release(Referenced::from_raw(r1.cast()));
        0
    }

    #[inline(never)]
    fn calls_valid_kfunc_call_referenced_arg_needs_refcounted_ptr_to_btf_id_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 0);
        let r0 = bpf_kfunc_call_test_acquire(r1.cast())
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if r0.is_null() {
            return address(r0);
        }
        let r6 = r0;
        let r1 = r0;
        bpf_kfunc_call_test_ref(kernel_object(r1.cast()));
        let r1 = r6;
        bpf_kfunc_call_test_release(Referenced::from_raw(r1.cast()));
        0
    }

    pending!(
        calls_valid_kfunc_call_referenced_arg_needs_refcounted_ptr_to_btf_id,
        => [LinuxSafe, XDP]
    );
    breaks!(
        calls_valid_kfunc_call_referenced_arg_needs_refcounted_ptr_to_btf_id_unprivileged,
        calls_invalid_kfunc_call_referenced_arg_needs_refcounted_ptr_to_btf_id,
        calls_invalid_kfunc_call_referenced_arg_needs_refcounted_ptr_to_btf_id_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:279`, "calls: invalid kfunc call: must provide
/// (attach_prog_fd, btf_id) pair when freplace": a `BPF_PROG_TYPE_EXT`
/// program, loaded with its attach target at 0, calls
/// `bpf_dynptr_from_skb`. `.result =
/// REJECT`, `.errstr = "Tracing programs must provide btf_id"`: the kernel
/// ends the load before it walks a path.
const _: () = {
    #[inline(never)]
    fn calls_invalid_kfunc_call_must_provide_attach_prog_fd_btf_id_pair_when_freplace(
        _context: &SkBuff<BPF_PROG_TYPE_EXT>,
    ) -> u64 {
        ended()
    }

    breaks!(
        calls_invalid_kfunc_call_must_provide_attach_prog_fd_btf_id_pair_when_freplace => [
            LinuxSafe, XDP,
        ]
    );
};

/// `verifier/calls.c:292` and `:304`, "calls: basic sanity" and "calls: not
/// on unprivileged": the main program calls the local function at insn 3,
/// which returns 2, and returns 1, as a `tracepoint` program and as a
/// `socket` program. `.result = ACCEPT` and `.result = ACCEPT, .retval = 1`
/// with `.errstr_unpriv = "loading/calling other bpf or kernel functions are
/// allowed for"`, `.result_unpriv = REJECT`: the kernel loads the first
/// program and ends the second for the unprivileged loader.
///
/// The unprivileged loader reads as `calls_not_on_unprivileged_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn subprog_3() -> u64 {
        2
    }

    #[inline(never)]
    fn calls_basic_sanity(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        subprog_3();
        1
    }

    #[inline(never)]
    fn calls_not_on_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        subprog_3();
        1
    }

    #[inline(never)]
    fn calls_not_on_unprivileged_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        subprog_3();
        1
    }

    holds!(calls_basic_sanity, calls_not_on_unprivileged => [LinuxSafe, XDP]);
    breaks!(calls_not_on_unprivileged_unprivileged => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:318`, `:343` and `:367`, "calls: div by 0 in subprog",
/// "calls: multiple ret types in subprog 1" and "calls: multiple ret types
/// in subprog 2": a `tc` program calls the local function at insn 10 with
/// the context and compares its answer plus 8 with `data_end` (80) before a
/// 1-byte load through it, then returns 1. The local function divides `w3 =
/// 1` by `w2 = 0` and returns `data` (76); returns `data`, or 42 where
/// `data` stands 0; or returns `data`, or where `data` stands 0, the value
/// of `map_hash_8b` for the zero key (`data` where the lookup answers null)
/// moved by 64. `.result = ACCEPT, .retval = 1`, `.result = REJECT, .errstr
/// = "R0 invalid mem access 'scalar'"` and `.result = REJECT, .errstr = "R0
/// min value is outside of the allowed memory range"`: the kernel loads the
/// first program and ends the other two.
const _: () = {
    #[inline(never)]
    fn subprog_10_div(packet: &[u8]) -> *const u8 {
        let w2: u32 = 0;
        let mut w3: u32 = 1;
        w3 = div32(w3, w2);
        let _ = w3;
        packet.as_ptr()
    }

    #[inline(never)]
    fn calls_div_by_0_in_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r0 = subprog_10_div(packet);
        let r1 = packet.as_ptr_range().end;
        let mut r2 = r0;
        r2 = r2.wrapping_add(8);
        'insn8: {
            if r2 > r1 {
                break 'insn8;
            }
            let _r0 = load8(r0, 0);
        }
        1
    }

    #[inline(never)]
    fn subprog_10_scalar(packet: &[u8]) -> *const u8 {
        let r0 = packet.as_ptr();
        if !r0.is_null() {
            return r0;
        }
        ptr::with_exposed_provenance(42)
    }

    #[inline(never)]
    fn calls_multiple_ret_types_in_subprog_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r0 = subprog_10_scalar(packet);
        let r1 = packet.as_ptr_range().end;
        let mut r2 = r0;
        r2 = r2.wrapping_add(8);
        'insn8: {
            if r2 > r1 {
                break 'insn8;
            }
            let _r0 = load8(r0, 0);
        }
        1
    }

    #[inline(never)]
    fn subprog_10_value(packet: &[u8], value: Option<&[u8; 8]>) -> *const u8 {
        let mut r0 = packet.as_ptr();
        if !r0.is_null() {
            return r0;
        }
        let _key: u64 = 0;
        'insn21: {
            if let Some(value) = value {
                r0 = value.as_ptr();
                break 'insn21;
            }
            r0 = packet.as_ptr();
        }
        r0.wrapping_add(64)
    }

    #[inline(never)]
    fn calls_multiple_ret_types_in_subprog_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let r0 = subprog_10_value(packet, value);
        let r1 = packet.as_ptr_range().end;
        let mut r2 = r0;
        r2 = r2.wrapping_add(8);
        'insn8: {
            if r2 > r1 {
                break 'insn8;
            }
            let _r0 = load8(r0, 0);
        }
        1
    }

    pending!(calls_div_by_0_in_subprog => [LinuxSafe, XDP]);
    breaks!(
        calls_multiple_ret_types_in_subprog_1,
        calls_multiple_ret_types_in_subprog_2,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:401` to `:451`, "calls: overlapping caller/callee",
/// "calls: wrong recursive calls", "calls: wrong src reg", "calls: wrong off
/// value" and "calls: jump back loop": a call of the next instruction, so
/// the main program ends in a call; calls whose targets leave the program;
/// a call with `src_reg` 3; a call with `off` -1; and a call of itself.
/// `.result = REJECT` with `.errstr = "last insn is not an exit or jmp"`,
/// `"jump out of range"`, `"BPF_CALL uses reserved fields"` (twice) and
/// `"recursive call"`: the kernel ends the five loads before it walks a
/// path.
const _: () = {
    #[inline(never)]
    fn calls_overlapping_caller_callee(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_wrong_recursive_calls(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_wrong_src_reg(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_wrong_off_value(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_jump_back_loop(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    breaks!(
        calls_overlapping_caller_callee,
        calls_wrong_recursive_calls,
        calls_wrong_src_reg,
        calls_wrong_off_value,
        calls_jump_back_loop,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:462` to `:550`, "calls: conditional call" to "calls:
/// conditional call 6": a `tracepoint`, `socket` or `tc` program loads the
/// 4-byte field at 8 (`mark`) of its context. The first jumps from the main
/// program into the local function at insn 5; the second jumps over the
/// call of the function at insn 7 (`r0 = 3`) to `r0 = 2; exit`; the third
/// loops back to the comparison with `r0 = 1` where `mark` stands 0 and
/// then runs `r0 = 3` and `r0 = 1; exit` through two jumps; the fourth and
/// fifth jump back to the call or to the comparison with `r0 = 1` where
/// `mark` stands 0, then call the function at insn 7 and return 1; the
/// sixth calls the function at insn 5, which returns `mark`, and calls it
/// again while it answers 0. `.result = REJECT, .errstr = "jump out of
/// range"`; `.result = ACCEPT`; `.result = ACCEPT, .retval = 1` with
/// `.errstr_unpriv = "back-edge from insn"`, `.result_unpriv = REJECT`;
/// `.result = ACCEPT`; `.result = ACCEPT, .retval = 1`; and `.result =
/// REJECT, .errstr = "infinite loop detected"`: the kernel loads the
/// second, fourth and fifth programs, ends the third for the unprivileged
/// loader and ends the first and sixth.
///
/// The unprivileged loader reads as `calls_conditional_call_3_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn calls_conditional_call(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn subprog_7() -> u64 {
        3
    }

    #[inline(never)]
    fn calls_conditional_call_2(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let r0 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        if r0 == 0 {
            return 2;
        }
        subprog_7();
        1
    }

    #[inline(never)]
    fn calls_conditional_call_3(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        loop {
            if r0 == 0 {
                r0 = 1;
                continue;
            }
            break;
        }
        let _r0: u64 = 3;
        1
    }

    #[inline(never)]
    fn calls_conditional_call_3_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        loop {
            if r0 == 0 {
                r0 = 1;
                continue;
            }
            break;
        }
        let _r0: u64 = 3;
        1
    }

    #[inline(never)]
    fn calls_conditional_call_4(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let r0 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        if r0 == 0 {
            let _r0: u64 = 1;
        }
        subprog_7();
        1
    }

    #[inline(never)]
    fn calls_conditional_call_5(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut r0 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        loop {
            if r0 == 0 {
                r0 = 1;
                continue;
            }
            break;
        }
        subprog_7();
        1
    }

    #[inline(never)]
    fn subprog_5(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 8)
    }

    #[inline(never)]
    fn calls_conditional_call_6(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let r6 = context;
        loop {
            let r1 = r6;
            let r0 = subprog_5(r1);
            if r0 != 0 {
                return r0;
            }
        }
    }

    holds!(
        calls_conditional_call_2,
        calls_conditional_call_4,
        => [LinuxSafe, XDP]
    );
    pending!(
        calls_conditional_call_5,
        calls_conditional_call_3,
        => [LinuxSafe, XDP]
    );
    breaks!(
        calls_conditional_call,
        calls_conditional_call_3_unprivileged,
        calls_conditional_call_6,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:566` to `:626`, "calls: using r0 returned by callee",
/// "calls: using uninit r0 from callee", "calls: callee is using r1",
/// "calls: callee using args1", "calls: callee using wrong args2" and
/// "calls: callee using two args": the main program returns the answer of
/// the local function at insn 2, which returns 2, exits with `r0`
/// unwritten, returns `len` (0) of its context, returns its argument `r1`
/// (the context pointer), returns `r2`, which the main program leaves
/// unwritten, or returns the sum of its arguments `r1` and `r2`, both
/// `len`. `.result = ACCEPT`; `.result = REJECT, .errstr = "!read_ok"`;
/// `.result = ACCEPT, .retval = TEST_DATA_LEN` (`sched_act`); `.result =
/// ACCEPT, .retval = POINTER_VALUE` with `.errstr_unpriv = "allowed for"`,
/// `.result_unpriv = REJECT`; `.result = REJECT, .errstr = "R2 !read_ok"`;
/// and `.result = ACCEPT` with `.errstr_unpriv = "allowed for"`,
/// `.result_unpriv = REJECT`: the kernel loads the first and third, ends
/// the fourth and sixth for the unprivileged loader, and ends the second and
/// fifth.
///
/// The unprivileged loader reads as `calls_callee_using_args1_unprivileged` and
/// `calls_callee_using_two_args_unprivileged`: the kernel ends both loads for
/// it.
const _: () = {
    #[inline(never)]
    fn subprog_2_two() -> u64 {
        2
    }

    #[inline(never)]
    fn calls_using_r0_returned_by_callee(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        subprog_2_two()
    }

    #[inline(never)]
    fn subprog_2_uninit() {}

    #[inline(never)]
    fn calls_using_uninit_r0_from_callee(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        subprog_2_uninit();
        ended()
    }

    #[inline(never)]
    fn subprog_2_len(context: &SkBuff<BPF_PROG_TYPE_SCHED_ACT>) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 0)
    }

    #[inline(never)]
    fn calls_callee_is_using_r1(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_ACT>,
    ) -> u64 {
        subprog_2_len(context)
    }

    #[inline(never)]
    fn subprog_2_args1(r1: *const u8) -> u64 {
        let r0 = r1;
        address(r0)
    }

    #[inline(never)]
    fn calls_callee_using_args1(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        subprog_2_args1(context)
    }

    #[inline(never)]
    fn calls_callee_using_args1_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = ptr::from_ref(context).cast::<u8>();
        subprog_2_args1(context)
    }

    #[inline(never)]
    fn subprog_2_args2() -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_callee_using_wrong_args2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        subprog_2_args2()
    }

    #[inline(never)]
    fn subprog_6_two_args(r1: u64, r2: u64) -> u64 {
        let mut r0 = r1;
        r0 = r0.wrapping_add(r2);
        r0
    }

    #[inline(never)]
    fn calls_callee_using_two_args(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r6 = ptr::from_ref(context).cast::<u8>();
        let r1 = load32(r6, 0);
        let r2 = load32(r6, 0);
        subprog_6_two_args(r1, r2)
    }

    #[inline(never)]
    fn calls_callee_using_two_args_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r6 = ptr::from_ref(context).cast::<u8>();
        let r1 = load32(r6, 0);
        let r2 = load32(r6, 0);
        subprog_6_two_args(r1, r2)
    }

    holds!(
        calls_using_r0_returned_by_callee,
        calls_callee_is_using_r1,
        calls_callee_using_two_args,
        => [LinuxSafe, XDP]
    );
    pending!(calls_callee_using_args1 => [LinuxSafe, XDP]);
    breaks!(
        calls_using_uninit_r0_from_callee,
        calls_callee_using_args1_unprivileged,
        calls_callee_using_wrong_args2,
        calls_callee_using_two_args_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:645`, "calls: callee changing pkt pointers": an XDP
/// program holds `data` in `r6`, and past the check `data + 8 > data_end`
/// calls the local function at insn 9, which calls
/// `bpf_xdp_adjust_head(ctx, 0)`, then loads 8 bytes at `r6`. `.result =
/// REJECT`, `.errstr = "R6 invalid mem access 'scalar'"`,
/// `F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`: the kernel ends the load, the helper
/// ending the packet pointers of the caller's frame.
const _: () = {
    #[inline(never)]
    fn subprog_9(context: *const XdpMd<BPF_PROG_TYPE_XDP>) -> u64 {
        let context = context.cast::<u8>();
        let r2: i32 = 0;
        bpf_xdp_adjust_head(context, i64::from(r2).cast_unsigned())
    }

    #[inline(never)]
    fn calls_callee_changing_pkt_pointers(
        context: &XdpMd<BPF_PROG_TYPE_XDP>,
        packet: &[u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let r6 = range.start;
        let r7 = range.end;
        let mut r8 = r6;
        r8 = r8.wrapping_add(8);
        'insn7: {
            if r8 > r7 {
                break 'insn7;
            }
            subprog_9(context.cast());
            let _r0 = load64(r6, 0);
        }
        0
    }

    breaks!(calls_callee_changing_pkt_pointers => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:672`, "calls: ptr null check in subprog": the value of
/// `map_hash_48b` that `bpf_map_lookup_elem` answers for the zero key goes
/// unchecked to the local function at insn 12, which returns 1 where it
/// stands non-null and 0 where it stands null, and the main program loads
/// its byte where that answer stands non-zero. `.result = ACCEPT, .retval =
/// 0` with `.errstr_unpriv = "loading/calling other bpf or kernel functions
/// are allowed for"`, `.result_unpriv = REJECT`: the kernel carries the
/// null check of the callee into the caller and ends the load for the
/// unprivileged loader.
///
/// The unprivileged loader reads as
/// `calls_ptr_null_check_in_subprog_unprivileged`: the kernel ends the load for
/// it.
const _: () = {
    #[inline(never)]
    fn subprog_12(r1: *const u8) -> u64 {
        let mut r0: u64 = 0;
        'insn15: {
            if r1.is_null() {
                break 'insn15;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn calls_ptr_null_check_in_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let r0 = value.map_or(ptr::null(), |value| value.as_ptr());
        let r1 = r0;
        let r6 = r0;
        let mut r0 = subprog_12(r1);
        'insn11: {
            if r0 == 0 {
                break 'insn11;
            }
            r0 = load8(r6, 0);
        }
        r0
    }

    #[inline(never)]
    fn calls_ptr_null_check_in_subprog_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let r0 = value.map_or(ptr::null(), |value| value.as_ptr());
        let r1 = r0;
        let r6 = r0;
        let mut r0 = subprog_12(r1);
        'insn11: {
            if r0 == 0 {
                break 'insn11;
            }
            r0 = load8(r6, 0);
        }
        r0
    }

    pending!(calls_ptr_null_check_in_subprog => [LinuxSafe, XDP]);
    breaks!(calls_ptr_null_check_in_subprog_unprivileged => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:697`, "calls: two calls with args": the main program
/// calls the local function at insn 2, which keeps the context in `r6`,
/// calls the function at insn 10 (`len`, 0) twice and returns the sum.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT, .retval = TEST_DATA_LEN +
/// TEST_DATA_LEN`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn subprog_10(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 0)
    }

    #[inline(never)]
    fn subprog_2(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r6 = context;
        let r0 = subprog_10(context);
        let mut r7 = r0;
        let r1 = r6;
        let r0 = subprog_10(r1);
        r7 = r7.wrapping_add(r0);
        r7
    }

    #[inline(never)]
    fn calls_two_calls_with_args(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        subprog_2(context)
    }

    holds!(calls_two_calls_with_args => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:718` and `:737`, "calls: calls with stack arith" and
/// "calls: calls with misaligned stack access": `r2 = r10 - 64` goes down
/// two calls, each moving it by -64 again, and the innermost function
/// stores `r0 = 42` as 8 bytes at `r2`, `r10 - 192` of the main frame; the
/// second program moves by -63, -61 and -63 to `r10 - 187` under
/// `F_LOAD_WITH_STRICT_ALIGNMENT`. `.result = ACCEPT, .retval = 42` and
/// `.result = REJECT, .errstr = "misaligned stack access"`: the kernel loads
/// the first program and ends the second.
const _: () = {
    #[inline(never)]
    fn subprog_6_arith(mut r2: *mut u8) -> u64 {
        r2 = r2.wrapping_offset(-64);
        let r0: u64 = 42;
        store64(r2, 0, r0);
        r0
    }

    #[inline(never)]
    fn subprog_3_arith(mut r2: *mut u8) -> u64 {
        r2 = r2.wrapping_offset(-64);
        subprog_6_arith(r2)
    }

    #[inline(never)]
    fn calls_calls_with_stack_arith(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 192];
        let r10 = frame.as_mut_ptr().wrapping_add(192);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-64);
        subprog_3_arith(r2)
    }

    #[inline(never)]
    fn subprog_6_misaligned(mut r2: *mut u8) -> u64 {
        r2 = r2.wrapping_offset(-63);
        let _ = r2;
        let _r0: u64 = 42;
        ended()
    }

    #[inline(never)]
    fn subprog_3_misaligned(mut r2: *mut u8) -> u64 {
        r2 = r2.wrapping_offset(-61);
        subprog_6_misaligned(r2)
    }

    #[inline(never)]
    fn calls_calls_with_misaligned_stack_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 187];
        let r10 = frame.as_mut_ptr().wrapping_add(187);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-63);
        subprog_3_misaligned(r2)
    }

    holds!(calls_calls_with_stack_arith => [LinuxSafe, XDP]);
    breaks!(calls_calls_with_misaligned_stack_access => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:757` and `:771`, "calls: calls control flow, jump
/// test" and "calls: calls control flow, jump test 2": `r0 = 42; goto +2`
/// lands on `goto -3`, which lands on `r0 = 43; goto +1` and the exit; the
/// second program holds a call of insn 2 in place of `goto -3`, so the
/// first jump crosses into that local function. `.result = ACCEPT, .retval
/// = 43` and `.result = REJECT, .errstr = "jump out of range from insn 1 to
/// 4"`: the kernel loads the first program and ends the second.
const _: () = {
    #[inline(never)]
    fn calls_calls_control_flow_jump_test(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let _r0: u64 = 42;
        let r0: u64 = 43;
        r0
    }

    #[inline(never)]
    fn calls_calls_control_flow_jump_test_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let _r0: u64 = 42;
        ended()
    }

    holds!(calls_calls_control_flow_jump_test => [LinuxSafe, XDP]);
    breaks!(calls_calls_control_flow_jump_test_2 => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:785` to `:925`, "calls: two calls with bad jump",
/// "calls: recursive call. test1", "calls: recursive call. test2", "calls:
/// unreachable code", "calls: invalid call", "calls: invalid call 2",
/// "calls: jumping across function bodies. test1", "... test2", "calls: call
/// without exit", "calls: call into middle of ld_imm64" and "calls: call
/// into middle of other call": a jump from insn 11 back into the caller
/// (insn 9), a function that calls itself or its caller, two functions past
/// a call chain that leaves insn 6 unreached, calls of insn -4 and of
/// `0x7fffffff` past the program, jumps from a function into the main
/// program and from the main program into a function, a function whose last
/// instruction jumps back, and calls into the second half of an `ld_imm64`
/// and into the instruction past another call, so the function before ends
/// without an exit. `.result = REJECT` with `.errstr = "jump out of range
/// from insn 11 to 9"`, `"recursive call"` (twice), `"unreachable insn 6"`,
/// `"invalid destination"` (twice), `"jump out of range"` (twice), `"not an
/// exit"` and `"last insn"` (twice): the kernel ends the eleven loads before
/// it walks a path.
///
/// "calls: unreachable code" reads as its three functions: the program
/// calls `subprog_2`, which calls `subprog_4`, whose `r0 = 0; exit` past its
/// own `exit` (insns 6 and 7) reads as the block [`unreachable_instruction`]
/// guards.
const _: () = {
    #[inline(never)]
    fn calls_two_calls_with_bad_jump(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_recursive_call_test1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_recursive_call_test2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn subprog_4() -> u64 {
        let r0: u64 = 0;
        if unreachable_instruction() {
            let r0: u64 = 0;
            return r0;
        }
        r0
    }

    #[inline(never)]
    fn subprog_2() -> u64 {
        subprog_4()
    }

    #[inline(never)]
    fn calls_unreachable_code(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        subprog_2()
    }

    #[inline(never)]
    fn calls_invalid_call(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_invalid_call_2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_jumping_across_function_bodies_test1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_jumping_across_function_bodies_test2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_call_without_exit(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_call_into_middle_of_ld_imm64(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn calls_call_into_middle_of_other_call(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    breaks!(
        calls_two_calls_with_bad_jump,
        calls_recursive_call_test1,
        calls_recursive_call_test2,
        calls_unreachable_code,
        calls_invalid_call,
        calls_invalid_call_2,
        calls_jumping_across_function_bodies_test1,
        calls_jumping_across_function_bodies_test2,
        calls_call_without_exit,
        calls_call_into_middle_of_ld_imm64,
        calls_call_into_middle_of_other_call,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:940`, "calls: subprog call with ld_abs in main prog":
/// a `tc` program loads 1, 2 and 4 bytes at 0 (`LD_ABS`), calls the local
/// function at insn 12, which calls `bpf_skb_vlan_push(ctx, 1, 2)`, then
/// loads the three again with the context back in `r6`. `.result =
/// ACCEPT`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn subprog_12(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r2: u64 = 1;
        let r3: u64 = 2;
        bpf_skb_vlan_push(
            skb.cast(),
            u64::from(low16(r2)),
            u64::from(low16(r3)),
        )
    }

    #[inline(never)]
    fn calls_subprog_call_with_ld_abs_in_main_prog(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = ptr::from_ref(context);
        let r6 = context;
        let Some(_r0) = legacy_load::<1>(packet, 0) else {
            return 0;
        };
        let Some(_r0) = legacy_load::<2>(packet, 0) else {
            return 0;
        };
        let Some(_r0) = legacy_load::<4>(packet, 0) else {
            return 0;
        };
        let r7 = r6;
        let r1 = r6;
        subprog_12(r1);
        let _r6 = r7;
        let Some(_r0) = legacy_load::<1>(packet, 0) else {
            return 0;
        };
        let Some(_r0) = legacy_load::<2>(packet, 0) else {
            return 0;
        };
        let Some(r0) = legacy_load::<4>(packet, 0) else {
            return 0;
        };
        r0
    }

    pending!(calls_subprog_call_with_ld_abs_in_main_prog => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:963`, "calls: two calls with bad fallthrough": the
/// function at insn 2 ends in a load past `r0 = r0` and runs straight into
/// the function at insn 10. `.result = REJECT`, `.errstr = "not an exit"`:
/// the kernel ends the load before it walks a path.
const _: () = {
    #[inline(never)]
    fn calls_two_calls_with_bad_fallthrough(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    breaks!(calls_two_calls_with_bad_fallthrough => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:984` and `:1006`, "calls: two calls with stack read"
/// and "calls: two calls with stack write": an XDP program writes 8 zero
/// bytes at `r10 - 8` and hands `r10 - 8` to a local function, which hands
/// it twice to a function that loads 4 bytes through it and returns the
/// sum; the second program also hands `r10 - 16`, into which the middle
/// function stores the sum, and the main program returns the 8 bytes at
/// `r10 - 16`. `.result = ACCEPT` (twice): the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn subprog_13(r1: *const u8) -> u64 {
        load32(r1, 0)
    }

    #[inline(never)]
    fn subprog_5(r1: *const u8) -> u64 {
        let r6 = r1;
        let r0 = subprog_13(r1);
        let mut r7 = r0;
        let r1 = r6;
        let r0 = subprog_13(r1);
        r7 = r7.wrapping_add(r0);
        r7
    }

    #[inline(never)]
    fn calls_two_calls_with_stack_read(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        subprog_5(r1)
    }

    #[inline(never)]
    fn subprog_17(r1: *const u8) -> u64 {
        load32(r1, 0)
    }

    #[inline(never)]
    fn subprog_8(r1: *const u8, r2: *mut u8) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let r0 = subprog_17(r1);
        let mut r8 = r0;
        let r1 = r6;
        let r0 = subprog_17(r1);
        r8 = r8.wrapping_add(r0);
        let r0 = r8;
        store64(r7, 0, r0);
        r0
    }

    #[inline(never)]
    fn calls_two_calls_with_stack_write(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_8(r1, r2);
        load64(r10, -16)
    }

    holds!(
        calls_two_calls_with_stack_read,
        calls_two_calls_with_stack_write,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:1040` and `:1057`, "calls: stack overflow using two
/// frames (pre-call access)" and "... (post-call access)": an XDP program
/// stores a zero byte at `r10 - 300` before or after a call of a local
/// function that stores a zero byte at its own `r10 - 300` and returns 0.
/// `.result = REJECT`, `.errstr = "combined stack size"` (twice): the kernel
/// ends both loads, the two frames holding 600 bytes past the 512 of one
/// call chain.
const _: () = {
    #[inline(never)]
    fn subprog_3() -> u64 {
        let mut frame = [0_u8; 300];
        let r10 = frame.as_mut_ptr().wrapping_add(300);
        store8(r10, -300, 0);
        0
    }

    #[inline(never)]
    fn calls_stack_overflow_using_two_frames_pre_call_access(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let mut frame = [0_u8; 300];
        let r10 = frame.as_mut_ptr().wrapping_add(300);
        store8(r10, -300, 0);
        subprog_3()
    }

    #[inline(never)]
    fn calls_stack_overflow_using_two_frames_post_call_access(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let mut frame = [0_u8; 300];
        let r10 = frame.as_mut_ptr().wrapping_add(300);
        let r0 = subprog_3();
        store8(r10, -300, 0);
        r0
    }

    breaks!(
        calls_stack_overflow_using_two_frames_pre_call_access,
        calls_stack_overflow_using_two_frames_post_call_access,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:1074` and `:1107`, "calls: stack depth check using
/// three frames. test1" and "... test2": the main program calls A and B,
/// B calls A, and each function stores a zero byte at the bottom of its
/// frame: main 32, A 256 and B 64 bytes, or main 32, A 64 and B 256 bytes,
/// so the deepest chain (main, B, A) holds 352 bytes. `.result =
/// VERBOSE_ACCEPT, .errstr = "stack depth max 352\tsubprog 0 (<unknown>)
/// main insns_self \t insns_total \t stack 32\tsubprog 1 (<unknown>) static
/// insns_self \t insns_total \t stack 256\tsubprog 2 (<unknown>) static
/// insns_self \t insns_total \t stack 64"` and `.result = ACCEPT`: the
/// kernel loads both XDP programs.
const _: () = {
    #[inline(never)]
    fn a_256() {
        let mut frame = [0_u8; 256];
        let r10 = frame.as_mut_ptr().wrapping_add(256);
        store8(r10, -256, 0);
    }

    #[inline(never)]
    fn b_64() {
        a_256();
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        store8(r10, -64, 0);
    }

    #[inline(never)]
    fn calls_stack_depth_check_using_three_frames_test1(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        a_256();
        b_64();
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store8(r10, -32, 0);
        0
    }

    #[inline(never)]
    fn a_64() {
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        store8(r10, -64, 0);
    }

    #[inline(never)]
    fn b_256() {
        a_64();
        let mut frame = [0_u8; 256];
        let r10 = frame.as_mut_ptr().wrapping_add(256);
        store8(r10, -256, 0);
    }

    #[inline(never)]
    fn calls_stack_depth_check_using_three_frames_test2(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        a_64();
        b_256();
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store8(r10, -32, 0);
        0
    }

    holds!(
        calls_stack_depth_check_using_three_frames_test1,
        calls_stack_depth_check_using_three_frames_test2,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:1130`, "calls: stack depth check using three frames.
/// test3": the main program (64 bytes) calls A and B with the context
/// pointer, then stores a zero byte at `r10 - 64` past `if r6 >= 0`; A stores
/// a zero byte at `r10 - 224` where `r1 < 10` before its exit; B calls A
/// where `r1 <= 2` and stores a zero byte at `r10 - 256`. `.result =
/// REJECT`, `.errstr = "combined stack"`: the kernel ends the load, the
/// chain main, B, A holding 544 bytes.
const _: () = {
    #[inline(never)]
    fn a(r1: *const u8) {
        let mut frame = [0_u8; 224];
        let r10 = frame.as_mut_ptr().wrapping_add(224);
        if address(r1) < 10 {
            store8(r10, -224, 0);
        }
    }

    #[inline(never)]
    fn b(r1: *const u8) {
        let mut frame = [0_u8; 256];
        let r10 = frame.as_mut_ptr().wrapping_add(256);
        if address(r1) <= 2 {
            a(r1);
        }
        store8(r10, -256, 0);
    }

    #[inline(never)]
    #[allow(unused_comparisons)]
    fn calls_stack_depth_check_using_three_frames_test3(
        context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        let r6 = context;
        a(context);
        let r1 = r6;
        b(r1);
        'insn6: {
            if address(r6) >= 0 {
                break 'insn6;
            }
            store8(r10, -64, 0);
        }
        0
    }

    breaks!(calls_stack_depth_check_using_three_frames_test3 => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:1160`, "calls: stack depth check using three frames.
/// test4": `func1(0); func1(1); func2(1)`, where `func1` (A) stores a zero
/// byte at `r10 - 300` for a non-zero argument and calls `func2` (B) for
/// zero, and `func2` stores a zero byte at `r10 - 300` for a non-zero
/// argument. `.result = REJECT`, `.errstr = "combined stack"`: the kernel
/// ends the load, the chain main, A, B holding 600 bytes.
const _: () = {
    #[inline(never)]
    fn b(r1: u64) {
        let mut frame = [0_u8; 300];
        let r10 = frame.as_mut_ptr().wrapping_add(300);
        if r1 != 0 {
            store8(r10, -300, 0);
        }
    }

    #[inline(never)]
    fn a(r1: u64) {
        let mut frame = [0_u8; 300];
        let r10 = frame.as_mut_ptr().wrapping_add(300);
        if r1 == 0 {
            b(r1);
            return;
        }
        store8(r10, -300, 0);
    }

    #[inline(never)]
    fn calls_stack_depth_check_using_three_frames_test4(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        a(0);
        a(1);
        b(1);
        0
    }

    breaks!(calls_stack_depth_check_using_three_frames_test4 => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:1205`, "calls: stack depth check using three frames.
/// test5": the main program calls A, and each of A to O calls the next
/// function, so P, which returns 0, runs in the 17th frame. `.result =
/// REJECT`, `.errstr = "call stack"`: the kernel ends the load, a call chain
/// holding at most 8 frames.
const _: () = {
    #[inline(never)]
    fn p() -> u64 {
        0
    }

    #[inline(never)]
    fn o() -> u64 {
        p()
    }

    #[inline(never)]
    fn n() -> u64 {
        o()
    }

    #[inline(never)]
    fn m() -> u64 {
        n()
    }

    #[inline(never)]
    fn l() -> u64 {
        m()
    }

    #[inline(never)]
    fn k() -> u64 {
        l()
    }

    #[inline(never)]
    fn j() -> u64 {
        k()
    }

    #[inline(never)]
    fn i() -> u64 {
        j()
    }

    #[inline(never)]
    fn h() -> u64 {
        i()
    }

    #[inline(never)]
    fn g() -> u64 {
        h()
    }

    #[inline(never)]
    fn f() -> u64 {
        g()
    }

    #[inline(never)]
    fn e() -> u64 {
        f()
    }

    #[inline(never)]
    fn d() -> u64 {
        e()
    }

    #[inline(never)]
    fn c() -> u64 {
        d()
    }

    #[inline(never)]
    fn b() -> u64 {
        c()
    }

    #[inline(never)]
    fn a() -> u64 {
        b()
    }

    #[inline(never)]
    fn calls_stack_depth_check_using_three_frames_test5(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        a()
    }

    breaks!(calls_stack_depth_check_using_three_frames_test5 => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:1264`, "calls: stack depth check in dead code": the
/// main program calls A with `r1 = 0`, and A calls B only where `r1` stands
/// non-zero; B to O each call the next function, and P returns 0. `.result
/// = REJECT`, `.errstr = "call stack"`: the kernel ends the load, the call
/// chain on the dead path holding 17 frames.
const _: () = {
    #[inline(never)]
    fn p() -> u64 {
        0
    }

    #[inline(never)]
    fn o() -> u64 {
        p()
    }

    #[inline(never)]
    fn n() -> u64 {
        o()
    }

    #[inline(never)]
    fn m() -> u64 {
        n()
    }

    #[inline(never)]
    fn l() -> u64 {
        m()
    }

    #[inline(never)]
    fn k() -> u64 {
        l()
    }

    #[inline(never)]
    fn j() -> u64 {
        k()
    }

    #[inline(never)]
    fn i() -> u64 {
        j()
    }

    #[inline(never)]
    fn h() -> u64 {
        i()
    }

    #[inline(never)]
    fn g() -> u64 {
        h()
    }

    #[inline(never)]
    fn f() -> u64 {
        g()
    }

    #[inline(never)]
    fn e() -> u64 {
        f()
    }

    #[inline(never)]
    fn d() -> u64 {
        e()
    }

    #[inline(never)]
    fn c() -> u64 {
        d()
    }

    #[inline(never)]
    fn b() -> u64 {
        c()
    }

    #[inline(never)]
    fn a(r1: u64) -> u64 {
        'insn5: {
            if r1 == 0 {
                break 'insn5;
            }
            b();
        }
        0
    }

    #[inline(never)]
    fn calls_stack_depth_check_in_dead_code(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let r1: u64 = 0;
        a(r1)
    }

    breaks!(calls_stack_depth_check_in_dead_code => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:1326`, `:1342` and `:1359`, "calls: spill into caller
/// stack frame", "calls: write into caller stack frame" and "calls: write
/// into callee stack frame": a local function spills its argument `r1 = r10
/// - 8` of the caller into that slot; stores 42 as 8 bytes there, which the
/// caller loads and returns; and returns its own `r10 - 8`, into which the
/// caller stores 42. `.result = REJECT, .errstr = "cannot spill"`, `.result
/// = ACCEPT, .retval = 42` and `.result = REJECT, .errstr = "cannot return
/// stack pointer"`: the kernel loads the second XDP program and ends the
/// other two.
const _: () = {
    #[inline(never)]
    fn subprog_5(r1: *mut u8) -> u64 {
        spill(r1, r1);
        0
    }

    #[inline(never)]
    fn calls_spill_into_caller_stack_frame(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        subprog_5(r1)
    }

    #[inline(never)]
    fn subprog_6(r1: *mut u8) -> u64 {
        store64(r1, 0, 42);
        0
    }

    #[inline(never)]
    fn calls_write_into_caller_stack_frame(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let r6 = r1;
        subprog_6(r1);
        load64(r6, 0)
    }

    #[inline(never)]
    fn subprog_3() -> *mut u8 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = r10;
        r0 = r0.wrapping_offset(-8);
        r0
    }

    #[inline(never)]
    fn calls_write_into_callee_stack_frame(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let r0 = subprog_3();
        store64(r0, 0, 42);
        address(r0)
    }

    holds!(calls_write_into_caller_stack_frame => [LinuxSafe, XDP]);
    breaks!(
        calls_spill_into_caller_stack_frame,
        calls_write_into_callee_stack_frame,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:1373`, "calls: two calls with stack write and void
/// return": the main program hands `r10 - 8` (zeroed) and `r10 - 16` to a
/// local function, which hands each to a `void` function that stores 8 zero
/// bytes through it, and returns the 8 bytes at `r10 - 16`. `.result =
/// ACCEPT`: the kernel loads the XDP program.
const _: () = {
    #[inline(never)]
    fn subprog_14(r1: *mut u8) {
        store64(r1, 0, 0);
    }

    #[inline(never)]
    fn subprog_8(r1: *mut u8, r2: *mut u8) {
        let _r6 = r1;
        let r7 = r2;
        subprog_14(r1);
        let r1 = r7;
        subprog_14(r1);
    }

    #[inline(never)]
    fn calls_two_calls_with_stack_write_and_void_return(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_8(r1, r2);
        load64(r10, -16)
    }

    holds!(calls_two_calls_with_stack_write_and_void_return => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:1402`, "calls: ambiguous return value": the local
/// function at insn 7 exits with `r0` unwritten where its argument, the
/// context pointer, stands null and returns 0 otherwise, and the caller
/// reads its `r0` right after the call. `.result = REJECT`, `.errstr = "R0
/// !read_ok"`, with `.errstr_unpriv = "allowed for"`, `.result_unpriv =
/// REJECT`: the kernel ends the load for both loaders.
///
/// The unprivileged loader reads as
/// `calls_ambiguous_return_value_unprivileged`: the kernel ends the load for
/// it.
const _: () = {
    #[inline(never)]
    fn subprog_7(r1: *const u8) -> u64 {
        if r1.is_null() {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn calls_ambiguous_return_value(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let r0 = subprog_7(context);
        let _r1 = r0;
        let r1 = r6;
        let r0 = subprog_7(r1);
        let _r1 = r0;
        r0
    }

    #[inline(never)]
    fn calls_ambiguous_return_value_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let r0 = subprog_7(context);
        let _r1 = r0;
        let r1 = r6;
        let r0 = subprog_7(r1);
        let _r1 = r0;
        r0
    }

    breaks!(
        calls_ambiguous_return_value,
        calls_ambiguous_return_value_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:1421`, "calls: two calls that return map_value": the
/// main program hands `r10 - 8` and `r10 - 16` to a local function, which
/// hands each to a function that spills there the value or null that
/// `bpf_map_lookup_elem` answers for the zero key of `map_hash_8b` and
/// returns 0; the main program fills each slot and stores 8 zero bytes
/// through it past its null check. `.result = ACCEPT`: the kernel loads the
/// XDP program.
const _: () = {
    #[inline(never)]
    fn subprog_18(r1: *mut u8, value: Option<&mut [u8; 8]>) -> u64 {
        let r6 = r1;
        let _key: u64 = 0;
        let r0 = value.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r6, r0);
        0
    }

    #[inline(never)]
    fn subprog_13(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _r6 = r1;
        let r7 = r2;
        subprog_18(r1, first);
        let r1 = r7;
        subprog_18(r1, second)
    }

    #[inline(never)]
    fn calls_two_calls_that_return_map_value(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_13(r1, r2, first, second);
        let r0 = fill(r10.wrapping_offset(-8));
        'insn8: {
            if r0.is_null() {
                break 'insn8;
            }
            store64(r0, 0, 0);
        }
        let r0 = fill(r10.wrapping_offset(-16));
        'insn11: {
            if r0.is_null() {
                break 'insn11;
            }
            store64(r0, 0, 0);
        }
        0
    }

    pending!(calls_two_calls_that_return_map_value => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:1473` and `:1527`, "calls: two calls that return
/// map_value with bool condition" and "... with incorrect bool check": the
/// main program hands `r10 - 8` and `r10 - 16` to a local function, which
/// hands each to a function that spills there the value `map_hash_8b`
/// holds for the zero key and returns 1, or returns 0 where the lookup
/// answers null; the middle function fills the first slot and stores 8 zero
/// bytes through it where the answer stands 1, and fills the second where it
/// stands 1, or in the second program where it stands 0. `.result = ACCEPT`
/// and `.result = REJECT, .errstr = "R0 invalid mem access 'scalar'"`: the
/// kernel loads the first XDP program and ends the second, whose fill reads
/// the slot the callee leaves unwritten.
///
/// The unprivileged loader reads as
/// `calls_two_calls_that_return_map_value_with_incorrect_bool_check_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn subprog_19(r1: *mut u8, value: Option<&mut [u8; 8]>) -> u64 {
        let r6 = r1;
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        spill(r6, value.as_mut_ptr());
        1
    }

    #[inline(never)]
    fn subprog_7_bool(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let mut r0 = subprog_19(r1, first);
        'insn13: {
            if r0 != 1 {
                break 'insn13;
            }
            let pointer = fill(r6);
            store64(pointer, 0, 0);
        }
        let r1 = r7;
        r0 = subprog_19(r1, second);
        'insn18: {
            if r0 != 1 {
                break 'insn18;
            }
            let pointer = fill(r7);
            store64(pointer, 0, 0);
            r0 = address(pointer);
        }
        r0
    }

    #[inline(never)]
    fn calls_two_calls_that_return_map_value_with_bool_condition(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_7_bool(r1, r2, first, second);
        0
    }

    #[inline(never)]
    fn subprog_7_incorrect(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let mut r0 = subprog_19(r1, first);
        'insn13: {
            if r0 != 1 {
                break 'insn13;
            }
            let pointer = fill(r6);
            store64(pointer, 0, 0);
        }
        let r1 = r7;
        r0 = subprog_19(r1, second);
        'insn18: {
            if r0 != 0 {
                break 'insn18;
            }
            let pointer = fill(r7);
            store64(pointer, 0, 0);
            r0 = address(pointer);
        }
        r0
    }

    #[inline(never)]
    fn calls_two_calls_that_return_map_value_with_incorrect_bool_check(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_7_incorrect(r1, r2, first, second);
        0
    }

    #[inline(never)]
    fn calls_two_calls_that_return_map_value_with_incorrect_bool_check_unprivileged(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        unprivileged();
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_7_incorrect(r1, r2, first, second);
        0
    }

    pending!(
        calls_two_calls_that_return_map_value_with_bool_condition,
        => [LinuxSafe, XDP]
    );
    breaks!(
        calls_two_calls_that_return_map_value_with_incorrect_bool_check,
        calls_two_calls_that_return_map_value_with_incorrect_bool_check_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:1585` and `:1657`, "calls: two calls that receive
/// map_value via arg=ptr_stack_of_caller. test1" and "... test2": a `tc`
/// program hands `r10 - 8` and `r10 - 16` to a local function, which spills
/// there the values `map_hash_8b` holds for its own zero key at `r10 - 8`
/// where each lookup answers non-null, with `r8` and `r9` at 1 for a spill
/// and 0 otherwise, and calls a function with `(r10 - 8, r8, r10 - 16, r9)`
/// that fills each slot whose flag stands 1 and stores 8 zero bytes through
/// it, at offset 0 and at offset 2 (test1) or at offset 0 (test2) of the
/// 8-byte value. `.result = REJECT, .errstr = "invalid access to map value,
/// value_size=8 off=2 size=8"` with `F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`,
/// and `.result = ACCEPT`: the kernel ends the first load and loads the
/// second.
const _: () = {
    #[inline(never)]
    fn subprog_35_off2(r1: *mut u8, r2: u64, r3: *mut u8, r4: u64) -> u64 {
        'insn39: {
            if r2 != 1 {
                break 'insn39;
            }
            let r0 = fill(r1);
            store64(r0, 0, 0);
        }
        'insn42: {
            if r4 != 1 {
                break 'insn42;
            }
            let r0 = fill(r3);
            store64(r0, 2, 0);
        }
        0
    }

    #[inline(never)]
    fn subprog_7_off2(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let _key: u64 = 0;
        let r8: u64 = match first {
            Some(value) => {
                spill(r6, value.as_mut_ptr());
                1
            }
            None => 0,
        };
        let r9: u64 = match second {
            Some(value) => {
                spill(r7, value.as_mut_ptr());
                1
            }
            None => 0,
        };
        subprog_35_off2(r6, r8, r7, r9)
    }

    #[inline(never)]
    fn calls_two_calls_that_receive_map_value_via_arg_ptr_stack_of_caller_test1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_7_off2(r1, r2, first, second);
        0
    }

    #[inline(never)]
    fn subprog_35(r1: *mut u8, r2: u64, r3: *mut u8, r4: u64) -> u64 {
        'insn39: {
            if r2 != 1 {
                break 'insn39;
            }
            let r0 = fill(r1);
            store64(r0, 0, 0);
        }
        'insn42: {
            if r4 != 1 {
                break 'insn42;
            }
            let r0 = fill(r3);
            store64(r0, 0, 0);
        }
        0
    }

    #[inline(never)]
    fn subprog_7(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let _key: u64 = 0;
        let r8: u64 = match first {
            Some(value) => {
                spill(r6, value.as_mut_ptr());
                1
            }
            None => 0,
        };
        let r9: u64 = match second {
            Some(value) => {
                spill(r7, value.as_mut_ptr());
                1
            }
            None => 0,
        };
        subprog_35(r6, r8, r7, r9)
    }

    #[inline(never)]
    fn calls_two_calls_that_receive_map_value_via_arg_ptr_stack_of_caller_test2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_7(r1, r2, first, second);
        0
    }

    pending!(
        calls_two_calls_that_receive_map_value_via_arg_ptr_stack_of_caller_test2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        calls_two_calls_that_receive_map_value_via_arg_ptr_stack_of_caller_test1 => [
            LinuxSafe, XDP,
        ]
    );
};

/// `verifier/calls.c:1727`, "calls: two jumps that receive map_value via
/// arg=ptr_stack_of_jumper. test3": the program of "... test1" in one
/// function: jumps take the place of both calls, the spills land at `r10 -
/// 8` and `r10 - 16` of the same frame, the key at `r10 - 24`, and the
/// store at offset 2 of the 8-byte value past the second flag. `.result =
/// REJECT`, `.errstr = "invalid access to map value, value_size=8 off=2
/// size=8"`, `F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn calls_two_jumps_that_receive_map_value_via_arg_ptr_stack_of_jumper_test3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        if r1.is_null() {
            return 0;
        }
        let r6 = r1;
        let r7 = r2;
        store64(r10, -24, 0);
        let r8: u64 = match first {
            Some(value) => {
                spill(r6, value.as_mut_ptr());
                1
            }
            None => 0,
        };
        let mut r0 = ptr::null_mut();
        let r9: u64 = match second {
            Some(value) => {
                r0 = value.as_mut_ptr();
                spill(r7, r0);
                1
            }
            None => 0,
        };
        let r1 = r6;
        let r2 = r8;
        let r3 = r7;
        let r4 = r9;
        if r1.is_null() {
            return address(r0);
        }
        'insn39: {
            if r2 != 1 {
                break 'insn39;
            }
            r0 = fill(r1);
            store64(r0, 0, 0);
        }
        'insn42: {
            if r4 != 1 {
                break 'insn42;
            }
            r0 = fill(r3);
            store64(r0, 2, 0);
        }
        address(r0)
    }

    breaks!(
        calls_two_jumps_that_receive_map_value_via_arg_ptr_stack_of_jumper_test3 => [
            LinuxSafe, XDP,
        ]
    );
};

/// `verifier/calls.c:1798` and `:1867`, "calls: two calls that receive
/// map_value_ptr_or_null via arg. test1" and "... test2": the local function
/// spills each answer of the two lookups into `r10 - 8` and `r10 - 16` of
/// the caller before its null check, with the flags `r8` and `r9` at 1 for
/// a non-null answer, and the callee fills and stores 8 zero bytes through
/// the first slot where its flag stands 1 and through the second where its
/// flag stands 1, or in the second program where it stands 0. `.result =
/// ACCEPT` and `.result = REJECT, .errstr = "R0 invalid mem access
/// 'scalar'"`: the kernel loads the first `tc` program and ends the second.
const _: () = {
    #[inline(never)]
    fn subprog_35(r1: *mut u8, r2: u64, r3: *mut u8, r4: u64) -> u64 {
        'insn39: {
            if r2 != 1 {
                break 'insn39;
            }
            let r0 = fill(r1);
            store64(r0, 0, 0);
        }
        'insn42: {
            if r4 != 1 {
                break 'insn42;
            }
            let r0 = fill(r3);
            store64(r0, 0, 0);
        }
        0
    }

    #[inline(never)]
    fn subprog_7(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let _key: u64 = 0;
        let r0 = first.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r6, r0);
        let r8: u64 = if r0.is_null() { 0 } else { 1 };
        let r0 = second.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r7, r0);
        let r9: u64 = if r0.is_null() { 0 } else { 1 };
        subprog_35(r6, r8, r7, r9)
    }

    #[inline(never)]
    fn calls_two_calls_that_receive_map_value_ptr_or_null_via_arg_test1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_7(r1, r2, first, second);
        0
    }

    #[inline(never)]
    fn subprog_35_zero(r1: *mut u8, r2: u64, r3: *mut u8, r4: u64) -> u64 {
        'insn39: {
            if r2 != 1 {
                break 'insn39;
            }
            let r0 = fill(r1);
            store64(r0, 0, 0);
        }
        'insn42: {
            if r4 != 0 {
                break 'insn42;
            }
            let r0 = fill(r3);
            store64(r0, 0, 0);
        }
        0
    }

    #[inline(never)]
    fn subprog_7_zero(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let _key: u64 = 0;
        let r0 = first.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r6, r0);
        let r8: u64 = if r0.is_null() { 0 } else { 1 };
        let r0 = second.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r7, r0);
        let r9: u64 = if r0.is_null() { 0 } else { 1 };
        subprog_35_zero(r6, r8, r7, r9)
    }

    #[inline(never)]
    fn calls_two_calls_that_receive_map_value_ptr_or_null_via_arg_test2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_7_zero(r1, r2, first, second);
        0
    }

    pending!(
        calls_two_calls_that_receive_map_value_ptr_or_null_via_arg_test1,
        => [LinuxSafe, XDP]
    );
    breaks!(
        calls_two_calls_that_receive_map_value_ptr_or_null_via_arg_test2 => [
            LinuxSafe, XDP,
        ]
    );
};

/// `verifier/calls.c:1937` to `:2069`, "calls: pkt_ptr spill into caller
/// stack" and "... 2" to "... 4": a `tc` program hands `r4 = r10 - 8` to a
/// local function, which loads `data` (76) and `data_end` (80), spills
/// `data` through `r4` and checks `data + 8 > data_end`: the first returns
/// `data + 8` past a 4-byte store of 0 through the fill where the check
/// fails; the second does the same while the caller fills the slot and
/// stores through it unchecked; the third and fourth return 1 past the
/// store through the fill or through `data` where the check fails and 0
/// otherwise, and the caller fills the slot and stores through it where
/// the answer stands non-zero. `.result = ACCEPT, .retval = POINTER_VALUE`,
/// `.result = REJECT, .errstr = "invalid access to packet"`, and `.result =
/// ACCEPT, .retval = 1` (twice), each with
/// `F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`: the kernel loads the first, third
/// and fourth programs and ends the second.
const _: () = {
    #[inline(never)]
    fn subprog_4(packet: &mut [u8], r4: *mut u8) -> u64 {
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        spill(r4, r2);
        'insn10: {
            if r0 > r3 {
                break 'insn10;
            }
            let r2 = fill(r4);
            store32(r2, 0, 0);
        }
        address(r0)
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        subprog_4(packet, r4)
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        let r0 = subprog_4(packet, r4);
        let r4 = fill(r10.wrapping_offset(-8));
        store32(r4, 0, 0);
        r0
    }

    #[inline(never)]
    fn subprog_7_flag(packet: &mut [u8], r4: *mut u8) -> u64 {
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        spill(r4, r2);
        let mut r5: u64 = 0;
        'insn15: {
            if r0 > r3 {
                break 'insn15;
            }
            r5 = 1;
            let r2 = fill(r4);
            store32(r2, 0, 0);
        }
        r5
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        let r0 = subprog_7_flag(packet, r4);
        'insn6: {
            if r0 == 0 {
                break 'insn6;
            }
            let r4 = fill(r10.wrapping_offset(-8));
            store32(r4, 0, 0);
        }
        r0
    }

    #[inline(never)]
    fn subprog_7_direct(packet: &mut [u8], r4: *mut u8) -> u64 {
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        spill(r4, r2);
        let mut r5: u64 = 0;
        'insn14: {
            if r0 > r3 {
                break 'insn14;
            }
            r5 = 1;
            store32(r2, 0, 0);
        }
        r5
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_4(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        let r0 = subprog_7_direct(packet, r4);
        'insn6: {
            if r0 == 0 {
                break 'insn6;
            }
            let r4 = fill(r10.wrapping_offset(-8));
            store32(r4, 0, 0);
        }
        r0
    }

    pending!(
        calls_pkt_ptr_spill_into_caller_stack,
        calls_pkt_ptr_spill_into_caller_stack_3,
        calls_pkt_ptr_spill_into_caller_stack_4,
        => [LinuxSafe, XDP]
    );
    breaks!(calls_pkt_ptr_spill_into_caller_stack_2 => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:2069` to `:2215`, "calls: pkt_ptr spill into caller
/// stack 5" to "... 9": the caller spills the context pointer, `data_end`,
/// the scalar 0, or `data` past its own check `data + 8 <= data_end` at
/// `r10 - 8`, hands `r4 = r10 - 8` to a local function and loads 4 bytes
/// through the fill of the slot. The local function spills its own `data`
/// through `r4` and stores 4 zero bytes at it where `data + 8 > data_end`
/// fails, returning 1 there and 0 otherwise; in the ninth program it spills
/// `data` before the check. `.result = REJECT` with `.errstr = "same insn
/// cannot be used with different"`, `"R4 invalid mem access"` (twice),
/// `.result = ACCEPT`, and `.result = REJECT, .errstr = "invalid access to
/// packet"`, each with `F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`: the kernel
/// loads the eighth program and ends the other four.
const _: () = {
    #[inline(never)]
    fn subprog_7(packet: &mut [u8], r4: *mut u8) -> u64 {
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        let mut r5: u64 = 0;
        'insn17: {
            if r0 > r3 {
                break 'insn17;
            }
            spill(r4, r2);
            r5 = 1;
            store32(r2, 0, 0);
        }
        r5
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_5(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let context = ptr::from_mut(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        spill(r4, context);
        subprog_7(packet, r4);
        let r4 = fill(r10.wrapping_offset(-8));
        load32(r4, 0)
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_6(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2 = packet.as_mut_ptr_range().end;
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        spill(r4, r2);
        subprog_7(packet, r4);
        let r4 = fill(r10.wrapping_offset(-8));
        load32(r4, 0)
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_7(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2: u64 = 0;
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        store64(r4, 0, r2);
        subprog_7(packet, r4);
        let r4 = fill(r10.wrapping_offset(-8));
        load32(r4, 0)
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_8(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        if r0 > r3 {
            return address(r0);
        }
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        spill(r4, r2);
        subprog_7(packet, r4);
        let r4 = fill(r10.wrapping_offset(-8));
        load32(r4, 0)
    }

    #[inline(never)]
    fn subprog_7_early(packet: &mut [u8], r4: *mut u8) -> u64 {
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        let mut r5: u64 = 0;
        spill(r4, r2);
        'insn18: {
            if r0 > r3 {
                break 'insn18;
            }
            r5 = 1;
            store32(r2, 0, 0);
        }
        r5
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_9(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        if r0 > r3 {
            return address(r0);
        }
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        spill(r4, r2);
        subprog_7_early(packet, r4);
        let r4 = fill(r10.wrapping_offset(-8));
        load32(r4, 0)
    }

    pending!(calls_pkt_ptr_spill_into_caller_stack_8 => [LinuxSafe, XDP]);
    breaks!(
        calls_pkt_ptr_spill_into_caller_stack_5,
        calls_pkt_ptr_spill_into_caller_stack_6,
        calls_pkt_ptr_spill_into_caller_stack_7,
        calls_pkt_ptr_spill_into_caller_stack_9,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:2257` and `:2290`, "calls: caller stack init to zero
/// or map_value_or_null" and "calls: stack init to zero and pruning": an
/// XDP program zeroes `r10 - 8` and hands it to a local function, which
/// returns where the context pointer stands null and otherwise spills there
/// the answer of `bpf_map_lookup_elem` for its own zero key, and the caller
/// stores 4 zero bytes through the fill past its null check; and a
/// `socket` program zeroes `r10 - 16`, zeroes `r10 - 8` where
/// `bpf_get_prandom_u32() <= 2` alone and hands `r10 - 8` as the key of
/// `map_hash_48b`. `.result = ACCEPT` and `.result = ACCEPT` with
/// `.errstr_unpriv = "invalid read from stack R2 off -8+0 size 8"`,
/// `.result_unpriv = REJECT`: the kernel loads the first program and ends
/// the second for the unprivileged loader.
///
/// The unprivileged loader reads as
/// `calls_stack_init_to_zero_and_pruning_unprivileged`: the kernel ends the
/// load for it.
const _: () = {
    static MAP_HASH_48B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 48, 1, 0);

    #[inline(never)]
    fn subprog_9(r1: *const u8, r2: *mut u8, value: Option<&mut [u8; 8]>) {
        if r1.is_null() {
            return;
        }
        let r6 = r2;
        let _key: u64 = 0;
        let r0 = value.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r6, r0);
    }

    #[inline(never)]
    fn calls_caller_stack_init_to_zero_or_map_value_or_null(
        context: &XdpMd<BPF_PROG_TYPE_XDP>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        subprog_9(context.cast(), r2, value);
        let r0 = fill(r10.wrapping_offset(-8));
        'insn8: {
            if r0.is_null() {
                break 'insn8;
            }
            store32(r0, 0, 0);
        }
        address(r0)
    }

    #[inline(never)]
    fn calls_stack_init_to_zero_and_pruning(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let map_hash_48b = &raw const MAP_HASH_48B;
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        store64(r10, -16, 0);
        let r0 = random;
        if r0 <= 2 {
            store64(r10, -8, 0);
        }
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let _r0 = bpf_map_lookup_elem(map_hash_48b, r2);
        0
    }

    #[inline(never)]
    fn calls_stack_init_to_zero_and_pruning_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let map_hash_48b = &raw const MAP_HASH_48B;
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        store64(r10, -16, 0);
        let r0 = random;
        if r0 <= 2 {
            store64(r10, -8, 0);
        }
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let _r0 = bpf_map_lookup_elem(map_hash_48b, r2);
        0
    }

    holds!(calls_stack_init_to_zero_and_pruning => [LinuxSafe, XDP]);
    pending!(
        calls_caller_stack_init_to_zero_or_map_value_or_null,
        => [LinuxSafe, XDP]
    );
    breaks!(
        calls_stack_init_to_zero_and_pruning_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:2320`, "calls: ctx read at start of subprog": a
/// `socket` program calls twice a local function that loads the first byte
/// of its context argument and returns 0, with `if r0 s> r0 goto +0`
/// between the calls. `.result = ACCEPT` with `.errstr_unpriv =
/// "loading/calling other bpf or kernel functions are allowed for"`,
/// `.result_unpriv = REJECT`: the kernel ends the load for the unprivileged
/// loader.
///
/// The unprivileged loader reads as
/// `calls_ctx_read_at_start_of_subprog_unprivileged`: the kernel ends the load
/// for it.
const _: () = {
    #[inline(never)]
    fn subprog_7(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let _r9 = load8(ptr::from_ref(context).cast::<u8>(), 0);
        0
    }

    #[inline(never)]
    fn calls_ctx_read_at_start_of_subprog(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r6 = context;
        let r0 = subprog_7(context);
        'insn3: {
            if r0.cast_signed() > r0.cast_signed() {
                break 'insn3;
            }
        }
        let r1 = r6;
        let r0 = subprog_7(r1);
        let _r1 = r0;
        r0
    }

    #[inline(never)]
    fn calls_ctx_read_at_start_of_subprog_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r6 = context;
        let r0 = subprog_7(context);
        'insn3: {
            if r0.cast_signed() > r0.cast_signed() {
                break 'insn3;
            }
        }
        let r1 = r6;
        let r0 = subprog_7(r1);
        let _r1 = r0;
        r0
    }

    holds!(calls_ctx_read_at_start_of_subprog => [LinuxSafe, XDP]);
    breaks!(
        calls_ctx_read_at_start_of_subprog_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:2339` and `:2365`, "calls: cross frame pruning" and
/// "calls: cross frame pruning - liveness propagation": `r8` (and `r9`)
/// stand 1 where `bpf_get_prandom_u32` answers 0; a local function compares
/// its argument with 0 and exits; where `r8` stands 0 the caller loads a
/// byte through `r1` or `r2`, which the call leaves unwritten. `.result =
/// REJECT`, `.errstr = "!read_ok"` (twice), with `.errstr_unpriv =
/// "loading/calling other bpf or kernel functions are allowed for"`: the
/// kernel ends both `socket` loads, the pruning keeping the frames apart.
///
/// The unprivileged loader reads as `calls_cross_frame_pruning_unprivileged`
/// and `calls_cross_frame_pruning_liveness_propagation_unprivileged`: the
/// kernel ends both loads for it.
const _: () = {
    #[inline(never)]
    fn subprog_10(r1: u64) {
        'insn11: {
            if r1 == 0 {
                break 'insn11;
            }
        }
    }

    #[inline(never)]
    fn calls_cross_frame_pruning(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r0 = random;
        let mut r8: u64 = 0;
        if r0 == 0 {
            r8 = 1;
        }
        let r1 = r8;
        subprog_10(r1);
        'insn8: {
            if r8 == 1 {
                break 'insn8;
            }
            let _r9 = ended();
        }
        0
    }

    #[inline(never)]
    fn calls_cross_frame_pruning_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r0 = random;
        let mut r8: u64 = 0;
        if r0 == 0 {
            r8 = 1;
        }
        let r1 = r8;
        subprog_10(r1);
        'insn8: {
            if r8 == 1 {
                break 'insn8;
            }
            let _r9 = ended();
        }
        0
    }

    #[inline(never)]
    fn subprog_14(r1: u64) {
        'insn15: {
            if r1 == 0 {
                break 'insn15;
            }
        }
    }

    #[inline(never)]
    fn calls_cross_frame_pruning_liveness_propagation(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        first: u64,
        second: u64,
    ) -> u64 {
        let r0 = first;
        let mut r8: u64 = 0;
        if r0 == 0 {
            r8 = 1;
        }
        let r0 = second;
        let mut r9: u64 = 0;
        if r0 == 0 {
            r9 = 1;
        }
        let _ = r9;
        let r1 = r0;
        subprog_14(r1);
        'insn12: {
            if r8 == 1 {
                break 'insn12;
            }
            let _r1 = ended();
        }
        0
    }

    #[inline(never)]
    fn calls_cross_frame_pruning_liveness_propagation_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        first: u64,
        second: u64,
    ) -> u64 {
        unprivileged();
        let r0 = first;
        let mut r8: u64 = 0;
        if r0 == 0 {
            r8 = 1;
        }
        let r0 = second;
        let mut r9: u64 = 0;
        if r0 == 0 {
            r9 = 1;
        }
        let _ = r9;
        let r1 = r0;
        subprog_14(r1);
        'insn12: {
            if r8 == 1 {
                break 'insn12;
            }
            let _r1 = ended();
        }
        0
    }

    breaks!(
        calls_cross_frame_pruning,
        calls_cross_frame_pruning_unprivileged,
        calls_cross_frame_pruning_liveness_propagation,
        calls_cross_frame_pruning_liveness_propagation_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:2393`, "calls: check_ids() across call boundary": the
/// main program spills the two answers of `bpf_map_lookup_elem` for the
/// zero key of `map_hash_8b` at `r10 - 24` and `r10 - 32` and hands both
/// slots to `foo`, which takes `r9 = &fp[-24]`, `r8 = &fp[-32]`, sets `r9 =
/// r8` where the second of two `bpf_ktime_get_ns` answers stands at or
/// below the first, fills `r9`, and where that fill stands non-null fills
/// `r8` and loads 8 bytes through it, where the fill stands null loading 8
/// bytes at `&fp[-32]`. `BPF_F_TEST_STATE_FREQ`, `.result = REJECT`,
/// `.errstr = "R8 invalid mem access 'map_value_or_null'"`, `.result_unpriv
/// = REJECT`: the kernel ends the `cgroup/skb` load for both loaders.
///
/// The unprivileged loader reads as
/// `calls_check_ids_across_call_boundary_unprivileged`: the kernel ends the
/// load for it.
const _: () = {
    #[inline(never)]
    fn foo(r1: *mut u8, r2: *mut u8, first_ns: u64, second_ns: u64) -> u64 {
        let mut r9 = r1;
        let mut r8 = r2;
        let r7 = first_ns;
        let r6 = second_ns;
        'insn18: {
            if r6 > r7 {
                break 'insn18;
            }
            r9 = r8;
        }
        let r9 = fill(r9);
        'insn21: {
            if r9.is_null() {
                break 'insn21;
            }
            r8 = fill(r8);
        }
        let _r0 = load64(r8, 0);
        0
    }

    #[inline(never)]
    fn calls_check_ids_across_call_boundary(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
        first_ns: u64,
        second_ns: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 32]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(32);
        store64(r10, -8, 0);
        let r0 = first.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r10.wrapping_offset(-24), r0);
        let r0 = second.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r10.wrapping_offset(-32), r0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-32);
        foo(r1, r2, first_ns, second_ns);
        0
    }

    #[inline(never)]
    fn calls_check_ids_across_call_boundary_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
        first_ns: u64,
        second_ns: u64,
    ) -> u64 {
        unprivileged();
        let mut frame = MaybeUninit::<[u8; 32]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(32);
        store64(r10, -8, 0);
        let r0 = first.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r10.wrapping_offset(-24), r0);
        let r0 = second.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r10.wrapping_offset(-32), r0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-32);
        foo(r1, r2, first_ns, second_ns);
        0
    }

    breaks!(
        calls_check_ids_across_call_boundary,
        calls_check_ids_across_call_boundary_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/stack_arg.c:8` to `:177`, the programs of an x86-64 target
/// compiled with `__BPF_FEATURE_STACK_ARGUMENT` (`has_stack_arg` true),
/// whose local functions take more than five arguments in the outgoing
/// slots: `test_global_many_args` (`global_calls_many_args(1, 2, 3)`,
/// which calls `static_func_many_args` with ten `int` arguments, 55);
/// `test_bpf2bpf_ptr_stack_arg`, `test_bpf2bpf_mix_stack_args` and
/// `test_bpf2bpf_nesting_stack_arg` (global functions handing frame
/// `struct test_data`, `x` at 0 and `y` at 8, to static functions of ten
/// `long` arguments, 75, 66 and 84); `test_bpf2bpf_dynptr_stack_arg` (the
/// global `global_dynptr_stack_arg(skb __arg_ctx, 1, 2, 3, 4)` builds a
/// dynptr of the packet with `bpf_dynptr_from_skb` and hands it as the tenth
/// argument of `func_with_dynptr`, which adds `bpf_dynptr_size`, 99);
/// `test_two_callees` (`foo1` with ten and `foo2` with twelve `int`
/// arguments, 133); and `test_async_cb_many_args`, which arms the timer of
/// `timer_map` with `timer_cb_many_args`, which stores
/// `static_func_many_args(v, v * 2, ..., v * 10)` for the `.rodata`
/// `timer_base` 10 into `timer_result` (550). `prog_tests/stack_arg.c`
/// states `ASSERT_OK(stack_arg__load(skel), "load")`: the kernel loads the
/// seven `tc` programs.
const _: () = {
    /// `struct timer_elem` (`progs/stack_arg.c`, 16 bytes): `timer` 0.
    #[repr(C)]
    struct TimerElem {
        timer: BpfTimer,
    }

    static TIMER_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<TimerElem>();

    const TIMER_BASE: i32 = 10;

    static mut TIMER_RESULT: i32 = 0;

    #[repr(C)]
    struct TestData {
        x: i64,
        y: i64,
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro sum($first:expr $(, $rest:expr)* $(,)?) {
        $first$(.wrapping_add($rest))*
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn static_func_many_args(
        a: i32,
        b: i32,
        c: i32,
        d: i32,
        e: i32,
        f: i32,
        g: i32,
        h: i32,
        i: i32,
        j: i32,
    ) -> i32 {
        sum!(a, b, c, d, e, f, g, h, i, j)
    }

    #[inline(never)]
    fn global_calls_many_args(a: i32, b: i32, c: i32) -> i32 {
        global();
        static_func_many_args(
            a,
            b,
            c,
            a.wrapping_add(3),
            a.wrapping_add(4),
            a.wrapping_add(5),
            a.wrapping_add(6),
            a.wrapping_add(7),
            a.wrapping_add(8),
            a.wrapping_add(9),
        )
    }

    #[inline(never)]
    fn test_global_many_args(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        u64::from(global_calls_many_args(1, 2, 3).cast_unsigned())
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn func_with_ptr_stack_arg(
        a: i64,
        b: i64,
        c: i64,
        d: i64,
        e: i64,
        f: i64,
        g: i64,
        h: i64,
        i: i64,
        p: &TestData,
    ) -> i64 {
        sum!(a, b, c, d, e, f, g, h, i, p.x, p.y)
    }

    #[inline(never)]
    fn global_ptr_stack_arg(a: i64, b: i64, c: i64, d: i64, e: i64) -> i64 {
        global();
        let data = TestData { x: 10, y: 20 };
        func_with_ptr_stack_arg(
            a,
            b,
            c,
            d,
            e,
            a.wrapping_add(5),
            a.wrapping_add(6),
            a.wrapping_add(7),
            a.wrapping_add(8),
            &data,
        )
    }

    #[inline(never)]
    fn test_bpf2bpf_ptr_stack_arg(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        u64::from(low32(global_ptr_stack_arg(1, 2, 3, 4, 5).cast_unsigned()))
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn func_with_mix_stack_args(
        a: i64,
        b: i64,
        c: i64,
        d: i64,
        e: i64,
        f: i64,
        g: i64,
        p: &TestData,
        h: i64,
        q: &TestData,
    ) -> i64 {
        sum!(a, b, c, d, e, f, g, p.x, h, q.y)
    }

    #[inline(never)]
    fn global_mix_stack_args(a: i64, b: i64, c: i64, d: i64, e: i64) -> i64 {
        global();
        let p = TestData { x: 10, y: 0 };
        let q = TestData { x: 0, y: 20 };
        func_with_mix_stack_args(
            a,
            b,
            c,
            d,
            e,
            e.wrapping_add(1),
            e.wrapping_add(2),
            &p,
            e.wrapping_add(3),
            &q,
        )
    }

    #[inline(never)]
    fn test_bpf2bpf_mix_stack_args(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        u64::from(low32(global_mix_stack_args(1, 2, 3, 4, 5).cast_unsigned()))
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn func_inner_ptr(
        a: i64,
        b: i64,
        c: i64,
        d: i64,
        e: i64,
        f: i64,
        g: i64,
        h: i64,
        i: i64,
        p: &TestData,
    ) -> i64 {
        sum!(a, b, c, d, e, f, g, h, i, p.x, p.y)
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn func_outer_ptr(
        a: i64,
        b: i64,
        c: i64,
        d: i64,
        e: i64,
        f: i64,
        g: i64,
        h: i64,
        i: i64,
        p: &TestData,
    ) -> i64 {
        func_inner_ptr(
            a.wrapping_add(1),
            b.wrapping_add(1),
            c.wrapping_add(1),
            d.wrapping_add(1),
            e.wrapping_add(1),
            f.wrapping_add(1),
            g.wrapping_add(1),
            h.wrapping_add(1),
            i.wrapping_add(1),
            p,
        )
    }

    #[inline(never)]
    fn global_nesting_ptr(a: i64, b: i64, c: i64, d: i64, e: i64) -> i64 {
        global();
        let data = TestData { x: 10, y: 20 };
        func_outer_ptr(
            a,
            b,
            c,
            d,
            e,
            a.wrapping_add(5),
            a.wrapping_add(6),
            a.wrapping_add(7),
            a.wrapping_add(8),
            &data,
        )
    }

    #[inline(never)]
    fn test_bpf2bpf_nesting_stack_arg(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        u64::from(low32(global_nesting_ptr(1, 2, 3, 4, 5).cast_unsigned()))
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn func_with_dynptr(
        a: i64,
        b: i64,
        c: i64,
        d: i64,
        e: i64,
        f: i64,
        g: i64,
        h: i64,
        i: i64,
        ptr: *const u8,
    ) -> i64 {
        sum!(
            a,
            b,
            c,
            d,
            e,
            f,
            g,
            h,
            i,
            bpf_dynptr_size(ptr).cast_signed()
        )
    }

    #[inline(never)]
    fn global_dynptr_stack_arg(
        ctx: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        a: i64,
        b: i64,
        c: i64,
        d: i64,
    ) -> i64 {
        global();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(ctx.cast(), 0, ptr.as_mut_ptr().cast());
        func_with_dynptr(
            a,
            b,
            c,
            d,
            d.wrapping_add(1),
            d.wrapping_add(2),
            d.wrapping_add(3),
            d.wrapping_add(4),
            d.wrapping_add(5),
            ptr.as_ptr().cast(),
        )
    }

    #[inline(never)]
    fn test_bpf2bpf_dynptr_stack_arg(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = ptr::from_ref(skb);
        u64::from(low32(
            global_dynptr_stack_arg(skb, 1, 2, 3, 4).cast_unsigned(),
        ))
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn foo1(
        a: i32,
        b: i32,
        c: i32,
        d: i32,
        e: i32,
        f: i32,
        g: i32,
        h: i32,
        i: i32,
        j: i32,
    ) -> i32 {
        sum!(a, b, c, d, e, f, g, h, i, j)
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn foo2(
        a: i32,
        b: i32,
        c: i32,
        d: i32,
        e: i32,
        f: i32,
        g: i32,
        h: i32,
        i: i32,
        j: i32,
        k: i32,
        l: i32,
    ) -> i32 {
        sum!(a, b, c, d, e, f, g, h, i, j, k, l)
    }

    #[inline(never)]
    fn global_two_callees(a: i32, b: i32, c: i32, d: i32, e: i32) -> i32 {
        global();
        let ret = foo1(
            a,
            b,
            c,
            d,
            e,
            a.wrapping_add(5),
            a.wrapping_add(6),
            a.wrapping_add(7),
            a.wrapping_add(8),
            a.wrapping_add(9),
        );
        ret.wrapping_add(foo2(
            a,
            b,
            c,
            d,
            e,
            a.wrapping_add(5),
            a.wrapping_add(6),
            a.wrapping_add(7),
            a.wrapping_add(8),
            a.wrapping_add(9),
            a.wrapping_add(10),
            a.wrapping_add(11),
        ))
    }

    #[inline(never)]
    fn test_two_callees(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        u64::from(global_two_callees(1, 2, 3, 4, 5).cast_unsigned())
    }

    #[inline(never)]
    extern "C" fn timer_cb_many_args(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let v = TIMER_BASE;
        let result = static_func_many_args(
            v,
            v.wrapping_mul(2),
            v.wrapping_mul(3),
            v.wrapping_mul(4),
            v.wrapping_mul(5),
            v.wrapping_mul(6),
            v.wrapping_mul(7),
            v.wrapping_mul(8),
            v.wrapping_mul(9),
            v.wrapping_mul(10),
        );
        // SAFETY: the callback alone writes the global.
        unsafe { *(&raw mut TIMER_RESULT) = result };
        0
    }

    #[inline(never)]
    fn test_async_cb_many_args(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let timer_map = &raw const TIMER_MAP;
        let key: i32 = 0;
        let elem = bpf_map_lookup_elem(timer_map, (&raw const key).cast());
        if elem.is_null() {
            return (-1_i64).cast_unsigned();
        }
        bpf_timer_init(elem, timer_map, 1);
        bpf_timer_set_callback(elem, timer_cb_many_args);
        bpf_timer_start(elem, 1, 0);
        0
    }

    holds!(
        test_global_many_args,
        test_bpf2bpf_ptr_stack_arg,
        test_bpf2bpf_mix_stack_args,
        test_bpf2bpf_nesting_stack_arg,
        test_two_callees,
        => [LinuxSafe, XDP]
    );
    pending!(
        test_bpf2bpf_dynptr_stack_arg,
        test_async_cb_many_args,
        => [LinuxSafe, XDP]
    );
};

/// `progs/stack_arg.c:178` to `:216` and `progs/stack_arg_kfunc.c:93` to
/// `:136`, the programs of a target without `__BPF_FEATURE_STACK_ARGUMENT`
/// (`has_stack_arg` false), each returning 0. `prog_tests/stack_arg.c`
/// skips its runs on them and loads them with the object: the kernel loads
/// the fifteen `tc` programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro zero($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(_skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    zero!(
        test_global_many_args,
        test_bpf2bpf_ptr_stack_arg,
        test_bpf2bpf_mix_stack_args,
        test_bpf2bpf_nesting_stack_arg,
        test_bpf2bpf_dynptr_stack_arg,
        test_two_callees,
        test_async_cb_many_args
    );
};

/// The programs of `progs/stack_arg_kfunc.c` without
/// `__BPF_FEATURE_STACK_ARGUMENT`, each returning 0.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro zero($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(_skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    zero!(
        test_stack_arg_scalar,
        test_stack_arg_ptr,
        test_stack_arg_mix,
        test_stack_arg_dynptr,
        test_stack_arg_mem,
        test_stack_arg_iter,
        test_stack_arg_const_str,
        test_stack_arg_timer
    );
};

/// `progs/stack_arg_kfunc.c:8` to `:92`, the `tc` programs of an x86-64
/// target compiled with `__BPF_FEATURE_STACK_ARGUMENT`, each calling a
/// `bpf_testmod` kfunc with its sixth to tenth arguments in the outgoing
/// slots: ten scalars (`test_stack_arg_scalar`, 55); a frame `struct
/// prog_test_pass1` `{ .x0 = 10, .x1 = 20 }` (`test_stack_arg_ptr`, 75);
/// two of them around a scalar (`test_stack_arg_mix`, 66); a dynptr of the
/// packet (`test_stack_arg_dynptr`, 99); the 16 frame bytes 1 to 16 with
/// their size (`test_stack_arg_mem`, 151); a `bpf_iter_testmod_seq` of
/// value 100 and count 10 between its constructor and destructor
/// (`test_stack_arg_iter`, 145); the `.rodata` string `cstr` (`"hello"`,
/// `test_stack_arg_const_str`, 45); and the timer of `kfunc_timer_map` past
/// its null check (`test_stack_arg_timer`, 45). `prog_tests/stack_arg.c`
/// states `ASSERT_OK(stack_arg_kfunc__load(skel), "load")`: the kernel
/// loads the eight programs.
const _: () = {
    /// `struct timer_map_value` (`progs/stack_arg_kfunc.c`, 16 bytes): `timer`
    /// 0.
    #[repr(C)]
    struct TimerMapValue {
        timer: BpfTimer,
    }

    static KFUNC_TIMER_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<TimerMapValue>();

    #[inline(never)]
    fn test_stack_arg_scalar(_skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        bpf_kfunc_call_stack_arg(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
    }

    #[inline(never)]
    fn test_stack_arg_ptr(_skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut p = [0_i32; 4];
        p[0] = 10;
        p[1] = 20;
        bpf_kfunc_call_stack_arg_ptr(
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            p.as_mut_ptr().cast(),
        )
    }

    #[inline(never)]
    fn test_stack_arg_mix(_skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut p = [0_i32; 4];
        let mut q = [0_i32; 4];
        p[0] = 10;
        q[1] = 20;
        bpf_kfunc_call_stack_arg_mix(
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            p.as_mut_ptr().cast(),
            8,
            q.as_mut_ptr().cast(),
        )
    }

    #[inline(never)]
    fn test_stack_arg_dynptr(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast());
        bpf_kfunc_call_stack_arg_dynptr(
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            ptr.as_ptr().cast(),
        )
    }

    #[inline(never)]
    fn test_stack_arg_mem(_skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut buf: [u8; 16] =
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        bpf_kfunc_call_stack_arg_mem(1, 2, 3, 4, 5, buf.as_mut_ptr(), 16)
    }

    #[inline(never)]
    fn test_stack_arg_iter(_skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut it = MaybeUninit::<[u64; 2]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_testmod_seq_new(it, 100, 10);
        let ret = bpf_kfunc_call_stack_arg_iter(1, 2, 3, 4, 5, 6, 7, 8, 9, it);
        bpf_iter_testmod_seq_destroy(it);
        u64::from(low32(ret))
    }

    #[inline(never)]
    fn test_stack_arg_const_str(
        _skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        cstr: &[u8; 6],
    ) -> u64 {
        bpf_kfunc_call_stack_arg_const_str(
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            cstr.as_ptr(),
        )
    }

    #[inline(never)]
    fn test_stack_arg_timer(_skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let kfunc_timer_map = &raw const KFUNC_TIMER_MAP;
        let key: i32 = 0;
        let val = bpf_map_lookup_elem(kfunc_timer_map, (&raw const key).cast());
        if val.is_null() {
            return 0;
        }
        bpf_kfunc_call_stack_arg_timer(1, 2, 3, 4, 5, 6, 7, 8, 9, val)
    }

    pending!(
        test_stack_arg_scalar,
        test_stack_arg_ptr,
        test_stack_arg_mix,
        test_stack_arg_dynptr,
        test_stack_arg_mem,
        test_stack_arg_iter,
        test_stack_arg_const_str,
        test_stack_arg_timer,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_subprogs.c:9` to `:124`: the global functions `sub1(x)`
/// (which looks up the key 0 of `array` and answers `x + 1`), `sub2(y)`
/// (`sub5(y + 2)`) and `get_task_tgid(t)` (`BPF_CORE_READ` of `tgid` of
/// `struct task_struct`), and the static `sub3(z)` (`z + 3 +
/// sub1(4)`), `sub4(w)` (a lookup, then `w + sub3(5) + sub1(6)`) and
/// `sub5(v)` (`sub1(v) - 1`). `prog1` and `prog3` (`raw_tp/sys_enter`) and
/// `prog2` and `prog4` (`raw_tp/sys_exit`) return 1 where the `pid`
/// or the `tgid` of the task `bpf_get_current_task()` answers reads 0, and
/// store `sub1(1) + sub3(2)`, `sub2(3) + sub3(4)`, `sub3(5) + 6` past
/// `bpf_loop(1, empty_callback, NULL, 0)`, and `sub4(7) + sub1(8)` into
/// `res1` to `res4`. `progs/test_subprogs_unused.c` holds `main_prog`
/// (`raw_tp/sys_enter`), which returns 0, beside the functions `unused1`
/// and `unused2` no program calls. `prog_tests/subprogs.c` states
/// `ASSERT_OK_PTR(skel, "skel_open")` on `test_subprogs__open_and_load` and
/// `ASSERT_OK_PTR(skel2, "unused_progs_skel")` on
/// `test_subprogs_unused__open_and_load`: the kernel loads the five
/// programs.
const _: () = {
    static ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);

    #[inline(always)]
    fn core_read32(t: u64, off: usize) -> i32 {
        let mut value: i32 = 0;
        let task = kernel_pointer::<kernel::TaskStruct>(t);
        bpf_probe_read_kernel((&raw mut value).cast(), 4, field_of(task, off));
        value
    }

    #[inline(never)]
    fn sub1(array: &'static BpfMap, x: i32) -> i32 {
        global();
        let key: i32 = 0;
        bpf_map_lookup_elem(array, (&raw const key).cast());
        x.wrapping_add(1)
    }

    #[inline(never)]
    fn sub2(array: &'static BpfMap, y: i32) -> i32 {
        global();
        sub5(array, y.wrapping_add(2))
    }

    #[inline(never)]
    fn sub3(array: &'static BpfMap, z: i32) -> i32 {
        z.wrapping_add(3).wrapping_add(sub1(array, 4))
    }

    #[inline(never)]
    fn sub4(array: &'static BpfMap, w: i32) -> i32 {
        let key: i32 = 0;
        bpf_map_lookup_elem(array, (&raw const key).cast());
        w.wrapping_add(sub3(array, 5)).wrapping_add(sub1(array, 6))
    }

    #[inline(never)]
    fn sub5(array: &'static BpfMap, v: i32) -> i32 {
        sub1(array, v).wrapping_sub(1)
    }

    #[inline(never)]
    fn get_task_tgid(t: u64) -> i32 {
        global();
        core_read32(t, field!(TaskStruct, tgid))
    }

    #[inline(always)]
    fn task_checks(t: u64) -> bool {
        core_read32(t, field!(TaskStruct, pid)) == 0 || get_task_tgid(t) == 0
    }

    #[inline(never)]
    extern "C" fn empty_callback(_index: u64, _data: *mut u8) -> i64 {
        0
    }

    #[inline(never)]
    fn prog1(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res1: &mut i32,
    ) -> u64 {
        let array = &ARRAY;
        if task_checks(bpf_get_current_task()) {
            return 1;
        }
        *res1 = sub1(array, 1).wrapping_add(sub3(array, 2));
        0
    }

    #[inline(never)]
    fn prog2(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res2: &mut i32,
    ) -> u64 {
        let array = &ARRAY;
        if task_checks(bpf_get_current_task()) {
            return 1;
        }
        *res2 = sub2(array, 3).wrapping_add(sub3(array, 4));
        0
    }

    #[inline(never)]
    fn prog3(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res3: &mut i32,
    ) -> u64 {
        let array = &ARRAY;
        if task_checks(bpf_get_current_task()) {
            return 1;
        }
        bpf_loop(1, empty_callback, ptr::null_mut(), 0);
        *res3 = sub3(array, 5).wrapping_add(6);
        0
    }

    #[inline(never)]
    fn prog4(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res4: &mut i32,
    ) -> u64 {
        let array = &ARRAY;
        if task_checks(bpf_get_current_task()) {
            return 1;
        }
        *res4 = sub4(array, 7).wrapping_add(sub1(array, 8));
        0
    }

    #[inline(never)]
    fn main_prog(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        0
    }

    holds!(main_prog => [LinuxSafe, XDP]);
    pending!(prog1, prog2, prog3, prog4 => [LinuxSafe, XDP]);
};

/// `progs/linked_funcs1.c` and `progs/linked_funcs2.c` (lines 9 to 97 of
/// each), linked into one object: the weak `.rodata` `my_tid` (the thread
/// id the loader writes) and `.bss` `syscall_id` (`SYS_getpgid`), the
/// static `subprog` of each file (`x * 1`, `x * 2`), the global
/// `set_output_val1(x)` and `set_output_val2(x)` (storing `x + subprog(x)`
/// and `2 * x + 2 * subprog(x)` into `output_val1` and `output_val2`), the
/// `__hidden` `set_output_ctx1` and `set_output_ctx2` (storing `ctx[1]`),
/// and the weak `set_output_weak` of the first file, which wins (storing
/// `bpf_core_type_size(struct task_struct)`, 9920, into its static
/// `whatever` and `x` into `output_weak1`). `handler1` and `handler2`
/// (`?raw_tp/sys_enter`) return 0 unless the low half of
/// `bpf_get_current_pid_tgid()` equals `my_tid` and `ctx[1]` equals
/// `syscall_id`, store the type size into their own `whatever`, and call
/// `set_output_val2(1000)` and `set_output_ctx2(ctx)`, or
/// `set_output_val1(2000)` and `set_output_ctx1(ctx)`, and
/// `set_output_weak(42)`. `prog_tests/linked_funcs.c` turns both programs
/// on and states `ASSERT_OK(err, "skel_load")` on `linked_funcs__load`: the
/// kernel loads both programs.
const _: () = {
    static mut OUTPUT_VAL1: i32 = 0;
    static mut OUTPUT_VAL2: i32 = 0;
    static mut OUTPUT_CTX1: i32 = 0;
    static mut OUTPUT_CTX2: i32 = 0;
    static mut OUTPUT_WEAK1: i32 = 0;
    static mut WHATEVER: i32 = 0;

    #[inline(never)]
    fn subprog1(x: i32) -> i32 {
        x.wrapping_mul(1)
    }

    #[inline(never)]
    fn subprog2(x: i32) -> i32 {
        x.wrapping_mul(2)
    }

    #[inline(never)]
    fn set_output_val1(x: i32) -> i32 {
        global();
        // SAFETY: the global functions alone write the globals.
        unsafe { *(&raw mut OUTPUT_VAL1) = x.wrapping_add(subprog1(x)) };
        x
    }

    #[inline(never)]
    fn set_output_val2(x: i32) -> i32 {
        global();
        // SAFETY: the global functions alone write the globals.
        unsafe {
            *(&raw mut OUTPUT_VAL2) =
                x.wrapping_mul(2).wrapping_add(subprog2(x).wrapping_mul(2));
        };
        x.wrapping_mul(2)
    }

    #[inline(never)]
    fn set_output_ctx1(
        ctx: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) {
        global();
        // SAFETY: the functions of the object alone write the globals.
        unsafe {
            *(&raw mut OUTPUT_CTX1) =
                low32(load64(ptr::from_ref(ctx).cast::<u8>(), 8)).cast_signed()
        };
    }

    #[inline(never)]
    fn set_output_ctx2(
        ctx: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) {
        global();
        // SAFETY: the functions of the object alone write the globals.
        unsafe {
            *(&raw mut OUTPUT_CTX2) =
                low32(load64(ptr::from_ref(ctx).cast::<u8>(), 8)).cast_signed()
        };
    }

    #[inline(never)]
    fn set_output_weak(x: i32) -> i32 {
        global();
        // SAFETY: the global functions alone write the globals.
        unsafe {
            (&raw mut WHATEVER).write_volatile(9920);
            *(&raw mut OUTPUT_WEAK1) = x;
        }
        x
    }

    #[inline(never)]
    fn handler1(
        ctx: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid_tgid: u64,
        my_tid: u32,
        syscall_id: &i64,
        whatever: &mut i32,
    ) -> u64 {
        let id = load64(ptr::from_ref(ctx).cast::<u8>(), 8).cast_signed();
        if my_tid != low32(pid_tgid) || id != *syscall_id {
            return 0;
        }
        // SAFETY: `whatever` names the volatile static of the program.
        unsafe { ptr::from_mut(whatever).write_volatile(9920) };
        set_output_val2(1000);
        set_output_ctx2(ctx);
        set_output_weak(42);
        0
    }

    #[inline(never)]
    fn handler2(
        ctx: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid_tgid: u64,
        my_tid: i32,
        syscall_id: &i64,
        whatever: &mut i32,
    ) -> u64 {
        let id = load64(ptr::from_ref(ctx).cast::<u8>(), 8).cast_signed();
        if my_tid != low32(pid_tgid).cast_signed() || id != *syscall_id {
            return 0;
        }
        // SAFETY: `whatever` names the volatile static of the program.
        unsafe { ptr::from_mut(whatever).write_volatile(9920) };
        set_output_val1(2000);
        set_output_ctx1(ctx);
        set_output_weak(42);
        0
    }

    pending!(handler1, handler2 => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/factorial.data`, `factorial`: `mov %r1, 1; mov %r2, 20;
/// call local exponential; exit`, and `exponential: mul %r1, %r2; sub %r2,
/// 1; jne %r2, 0, exponential; mov %r0, %r1; exit`, the product of 20 down to
/// 1 (`-- result 0x21C3677C82B40000`); and
/// `3rd/ubpf/tests/extensions/call_local_use_stack.data`,
/// `call_local_use_stack`: `mov %r0, 0x55; stxw [%r10-4], %r0; call local
/// func1; ldxw %r0, [%r10-4]; exit`, and `func1: mov %r0, 0x66; stxw
/// [%r10-4], %r0; exit`, whose frame lies 256 bytes below the frame of the
/// program (`-- result 0x55`): uBPF loads both programs. The kernel loads the
/// same forms, a local call that loops on a counter it bounds and a local
/// function with a frame of its own.
const _: () = {
    #[inline(never)]
    fn exponential(r1: u64, r2: u64) -> u64 {
        let mut r1 = r1;
        let mut r2 = r2;
        loop {
            r1 = r1.wrapping_mul(r2);
            r2 = r2.wrapping_sub(1);
            if r2 == 0 {
                break;
            }
        }
        let r0 = r1;
        r0
    }

    #[inline(never)]
    fn factorial() -> u64 {
        let r1: u64 = 1;
        let r2: u64 = 20;
        exponential(r1, r2)
    }

    #[inline(never)]
    fn factorial_kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r1: u64 = 1;
        let r2: u64 = 20;
        exponential(r1, r2)
    }

    #[inline(never)]
    fn func1() -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r0: u64 = 0x66;
        store32(r10, -4, r0);
        r0
    }

    #[inline(never)]
    fn call_local_use_stack() -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r0: u64 = 0x55;
        store32(r10, -4, r0);
        let _r0 = func1();
        load32(r10, -4)
    }

    #[inline(never)]
    fn call_local_use_stack_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r0: u64 = 0x55;
        store32(r10, -4, r0);
        let _r0 = func1();
        load32(r10, -4)
    }

    holds!(call_local_use_stack => [EBPF]);
    pending!(factorial => [EBPF]);
    holds!(call_local_use_stack_kernel => [LinuxSafe, XDP]);
    pending!(factorial_kernel => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/call-local-tail-jump.data`, `call_local_tail_jump`: `mov
/// %r0, 0; call local body; exit`, and `body: mov %r0, 1; exit; add %r0, 1;
/// ja body`, two instructions past the `exit` of `body` that no path reaches,
/// the local function ending in the unconditional jump uBPF admits as its
/// end (`-- result 0x1`): uBPF loads the program. The kernel ends the same
/// form before it walks a path (`unreachable insn`, `progs/verifier_cfg.c`,
/// "unreachable"): the kernel ends the load.
///
/// `add %r0, 1; ja body` reads as the block [`unreachable_instruction`]
/// guards, inside the loop `ja body` closes onto the start of `body`.
const _: () = {
    #[inline(never)]
    fn body() -> u64 {
        loop {
            let r0: u64 = 1;
            if unreachable_instruction() {
                let _r0 = r0.wrapping_add(1);
                continue;
            }
            return r0;
        }
    }

    #[inline(never)]
    fn call_local_tail_jump() -> u64 {
        let _r0: u64 = 0;
        body()
    }

    #[inline(never)]
    fn call_local_tail_jump_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        body()
    }

    holds!(call_local_tail_jump => [EBPF]);
    breaks!(call_local_tail_jump_kernel => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/errors/err-call0.data`, `err-call-invalid-jump.data`,
/// `err-call-tail-conditional.data`, `err-call-unreg.data` and
/// `err-call-bad-imm.data`: `mov %r0, 0x12345678; call local next; next:
/// exit`, whose program ends in the call; `begin: mov %r1, 0x12345678; call
/// local next; exit; next: add %r1, 1; ja begin; exit`, whose local function
/// jumps back into the program; `mov %r0, 0; call local body; exit; body: mov
/// %r0, 1; exit; jne %r0, 0, body`, whose local function ends in a
/// conditional jump; and `mov %r1, 1` to `mov %r5, 5` before `call 63` and
/// `call 64`, helpers the runner leaves unregistered. uBPF ends each load
/// (`-- error Failed to load code: sub-program does not end with EXIT or
/// unconditional jump at PC 1`, `jump out of bounds at PC 4`, `sub-program
/// does not end with EXIT or unconditional jump at PC 5`, `call to
/// nonexistent function 63 at PC 5`, `call to nonexistent function 64 at PC
/// 5`; `err-call0.data` and `err-call-invalid-jump.data` state a `--
/// result 0x12345678` beside the error). The kernel ends the same forms
/// (`last insn is not an exit or jmp`, `jump out of range from insn 4 to 0`,
/// `invalid func unknown#63`, `invalid func unknown#64`): both checkers end
/// the five loads.
///
/// The `exit` past `ja begin` and the `jne %r0, 0, body` past the `exit` of
/// `body` read as the block [`unreachable_instruction`] guards; the jump
/// back into the program, the call of `body` and its last instruction, a
/// conditional jump, read as [`ended`].
const _: () = {
    #[inline(never)]
    fn err_call0() -> u64 {
        let _r0: u64 = 0x12345678;
        ended()
    }

    #[inline(never)]
    fn err_call0_kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let _r0: u64 = 0x12345678;
        ended()
    }

    #[inline(never)]
    fn next(r1: u64) -> u64 {
        let _r1 = r1.wrapping_add(1);
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn err_call_invalid_jump() -> u64 {
        let r1: u64 = 0x12345678;
        next(r1)
    }

    #[inline(never)]
    fn err_call_invalid_jump_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1: u64 = 0x12345678;
        next(r1)
    }

    #[inline(never)]
    fn err_call_tail_conditional() -> u64 {
        let _r0: u64 = 0;
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn err_call_tail_conditional_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn err_call_unreg() -> u64 {
        let _r1: u64 = 1;
        let _r2: u64 = 2;
        let _r3: u64 = 3;
        let _r4: u64 = 4;
        let _r5: u64 = 5;
        ended()
    }

    #[inline(never)]
    fn err_call_unreg_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r1: u64 = 1;
        let _r2: u64 = 2;
        let _r3: u64 = 3;
        let _r4: u64 = 4;
        let _r5: u64 = 5;
        ended()
    }

    #[inline(never)]
    fn err_call_bad_imm() -> u64 {
        let _r1: u64 = 1;
        let _r2: u64 = 2;
        let _r3: u64 = 3;
        let _r4: u64 = 4;
        let _r5: u64 = 5;
        ended()
    }

    #[inline(never)]
    fn err_call_bad_imm_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r1: u64 = 1;
        let _r2: u64 = 2;
        let _r3: u64 = 3;
        let _r4: u64 = 4;
        let _r5: u64 = 5;
        ended()
    }

    breaks!(
        err_call0,
        err_call_invalid_jump,
        err_call_tail_conditional,
        err_call_unreg,
        err_call_bad_imm,
        => [EBPF]
    );
    breaks!(
        err_call0_kernel,
        err_call_invalid_jump_kernel,
        err_call_tail_conditional_kernel,
        err_call_unreg_kernel,
        err_call_bad_imm_kernel,
        => [LinuxSafe, XDP]
    );
};

/// `ubpf_test_default_local_function_stack_size.cc` and
/// `ubpf_test_custom_local_function_stack_size.cc` of
/// `3rd/ubpf/custom_tests/srcs` with their programs
/// of `custom_tests/data/*.input`: four byte stores into `r10 - 1` to `r10 -
/// 4` (1 to 4), `call local` of a local function that stores 0x11 to 0x14
/// (or 5 to 8) into its own `r10 - 1` to `r10 - 4`, then `mov %r0, 0;
/// exit`. The local function takes the 256 bytes of
/// `UBPF_EBPF_LOCAL_FUNCTION_STACK_SIZE`, or the 16 bytes the registered
/// `stack_usage_calculator` answers, and the stack holds both frames apart
/// (the source compares the bytes of `external_stack`): uBPF loads both
/// programs. The kernel loads the same form, a local function with a frame
/// of its own that leaves `r0` unwritten (`prepare_func_exit` reads no
/// `r0` of a static function).
const _: () = {
    #[inline(never)]
    fn func1() {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -1, 0x11);
        store8(r10, -2, 0x12);
        store8(r10, -3, 0x13);
        store8(r10, -4, 0x14);
    }

    #[inline(never)]
    fn default_local_function_stack_size() -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -1, 0x1);
        store8(r10, -2, 0x2);
        store8(r10, -3, 0x3);
        store8(r10, -4, 0x4);
        func1();
        0
    }

    #[inline(never)]
    fn default_local_function_stack_size_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -1, 0x1);
        store8(r10, -2, 0x2);
        store8(r10, -3, 0x3);
        store8(r10, -4, 0x4);
        func1();
        0
    }

    #[inline(never)]
    fn inner() {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -4, 0x05);
        store8(r10, -3, 0x06);
        store8(r10, -2, 0x07);
        store8(r10, -1, 0x08);
    }

    #[inline(never)]
    fn custom_local_function_stack_size() -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -4, 0x01);
        store8(r10, -3, 0x02);
        store8(r10, -2, 0x03);
        store8(r10, -1, 0x04);
        inner();
        0
    }

    #[inline(never)]
    fn custom_local_function_stack_size_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -4, 0x01);
        store8(r10, -3, 0x02);
        store8(r10, -2, 0x03);
        store8(r10, -1, 0x04);
        inner();
        0
    }

    holds!(
        default_local_function_stack_size,
        custom_local_function_stack_size,
        => [EBPF]
    );
    holds!(
        default_local_function_stack_size_kernel,
        custom_local_function_stack_size_kernel,
        => [LinuxSafe, XDP]
    );
};

/// `ubpf_test_custom_local_function_stack_size_zero.cc` of
/// `3rd/ubpf/custom_tests/srcs` with its program of
/// `custom_tests/data/*.input`: the program of
/// `ubpf_test_custom_local_function_stack_size.cc` with a
/// `stack_usage_calculator` that answers 0, so the local function shares the
/// frame of the program and its four stores land on the bytes the program
/// wrote (the source compares the bytes of `external_stack`): uBPF loads the
/// program.
const _: () = {
    #[inline(never)]
    fn inner(r10: *mut u8) {
        store8(r10, -4, 0x05);
        store8(r10, -3, 0x06);
        store8(r10, -2, 0x07);
        store8(r10, -1, 0x08);
    }

    #[inline(never)]
    fn custom_local_function_stack_size_zero() -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -4, 0x01);
        store8(r10, -3, 0x02);
        store8(r10, -2, 0x03);
        store8(r10, -1, 0x04);
        inner(r10);
        0
    }

    holds!(custom_local_function_stack_size_zero => [EBPF]);
};

/// `3rd/ubpf/custom_tests/srcs/ubpf_test_frame_pointer.cc` with
/// `custom_tests/data/ubpf_test_frame_pointer.input`: `mov` 10 into `r6` to
/// `r9`, `mov %r1, 5; stxdw [%r10-8], %r1`, `call local` of a function that
/// runs `mov %r1, 0x37; stxdw [%r10-8], %r1; exit`, then `ldxdw %r0,
/// [%r10-8]; exit`, run under a `stack_usage_calculator` of 16 bytes
/// (`frame_pointer`, its own frame, the program answering 5) and of 0 bytes
/// (`frame_pointer_overwrite`, the frame of the program, answering `0x37`):
/// uBPF loads the program under both. The kernel loads the form of
/// `frame_pointer`, a local function with a frame of its own.
const _: () = {
    #[inline(never)]
    fn callee() {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x37;
        store64(r10, -8, r1);
    }

    #[inline(never)]
    fn frame_pointer() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let _r6: u64 = 10;
        let _r7: u64 = 10;
        let _r8: u64 = 10;
        let _r9: u64 = 10;
        let r1: u64 = 5;
        store64(r10, -8, r1);
        callee();
        load64(r10, -8)
    }

    #[inline(never)]
    fn frame_pointer_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let _r6: u64 = 10;
        let _r7: u64 = 10;
        let _r8: u64 = 10;
        let _r9: u64 = 10;
        let r1: u64 = 5;
        store64(r10, -8, r1);
        callee();
        load64(r10, -8)
    }

    #[inline(never)]
    fn callee_overwrite(r10: *mut u8) {
        let r1: u64 = 0x37;
        store64(r10, -8, r1);
    }

    #[inline(never)]
    fn frame_pointer_overwrite() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let _r6: u64 = 10;
        let _r7: u64 = 10;
        let _r8: u64 = 10;
        let _r9: u64 = 10;
        let r1: u64 = 5;
        store64(r10, -8, r1);
        callee_overwrite(r10);
        load64(r10, -8)
    }

    holds!(frame_pointer => [EBPF]);
    holds!(frame_pointer_kernel => [LinuxSafe, XDP]);
    holds!(frame_pointer_overwrite => [EBPF]);
};
