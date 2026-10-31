//! Loops: bounded loops the kernel walks to their end, the infinite loops
//! and the recursion it ends, the callbacks it walks for every number of
//! calls a helper may make (`bpf_loop`, `bpf_for_each_map_elem`,
//! `bpf_user_ringbuf_drain`, `bpf_find_vma`), the loops `may_goto`,
//! `can_loop` and `cond_break` close, the `bpf_iter_num` loops, and the
//! inlining of `bpf_loop`.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_loops1.c`: `bounded_loop_count_to_4`,
//!   `bounded_loop_count_to_20`, `from_positive_unknown_to_4`,
//!   `from_totally_unknown_to_4`, `count_to_4_with_equality`,
//!   `loop_start_in_the_middle`, `loop_containing_a_forward_jump`,
//!   `jumps_out_rather_than_in`, `loop_after_a_conditional_jump`,
//!   `bounded_recursion` with `bounded_recursion__1`,
//!   `infinite_loop_in_two_jumps`, `infinite_loop_three_jump_trick`,
//!   `back_jump_to_1st_insn_1`, `back_jump_to_1st_insn_2` with
//!   `back_jump_to_1st_insn_2__1`, `jump_to_1st_insn_2` with
//!   `jump_to_1st_insn_2__1`, `not_an_inifinite_loop`, `maybe_exit_scc_bug1`,
//!   `bounded_loop_stack_frames_reg` with `loop_stack_frames_reg`.
//! - `progs/verifier_iterating_callbacks.c`: `unsafe_on_2nd_iter`,
//!   `unsafe_on_zero_iter`, `widening`, `loop_detection`,
//!   `unsafe_for_each_map_elem`, `unsafe_ringbuf_drain`, `unsafe_find_vma`,
//!   `bpf_loop_reject_pointer`, `bpf_loop_iter_limit_ok`,
//!   `bpf_loop_iter_limit_overflow`, `bpf_loop_iter_limit_nested`,
//!   `jgt_imm64_and_may_goto`, `may_goto_self`, `may_goto_neg_off`,
//!   `iter_limit_bug`, `ja_and_may_goto`, `ja_and_may_goto2`,
//!   `jlt_and_may_goto`, `gotol_and_may_goto`, `ja_and_may_goto_subprog`,
//!   `cond_break1` to `cond_break5`, `loop_inside_iter`,
//!   `loop_inside_iter_signed`, `loop_inside_iter_volatile_limit`, `test1` to
//!   `test4`, `check_add_const`, `check_add_const_3regs`,
//!   `check_add_const_3regs_2if`, `check_add_const_regsafe_off`.
//! - `progs/verifier_may_goto_1.c`: `may_goto_simple`, `may_goto_batch_0`,
//!   `may_goto_batch_1`, `may_goto_batch_2`, `timed_may_goto_preserves_regs`.
//! - `progs/verifier_may_goto_2.c`: `may_goto_c_code`.
//! - `verifier/bpf_loop_inline.c`: "inline simple bpf_loop call", "don't inline
//!   bpf_loop call, flags non-zero", "don't inline bpf_loop call, callback
//!   non-constant", "bpf_loop_inline and a dead func", "bpf_loop_inline stack
//!   locations for loop vars", "inline bpf_loop call in a big program".
//! - `progs/find_vma.c`, `progs/find_vma_fail1.c`, `progs/find_vma_fail2.c`,
//!   with the verdicts `prog_tests/find_vma.c` states on their
//!   `__open_and_load`: `handle_getpid` and `handle_pe` of `find_vma.c`, and
//!   `handle_getpid` of each failing object.
//! - `progs/for_each_map_elem_write_key.c`, with the verdict
//!   `prog_tests/for_each.c` states on its `__open_and_load`:
//!   `test_map_key_write`.
//! - `progs/loop1.c` to `progs/loop6.c`, `progs/test_sysctl_loop1.c` and
//!   `progs/test_sysctl_loop2.c`, with the verdicts
//!   `prog_tests/bpf_verif_scale.c` states through `scale_test`:
//!   `nested_loops`, `while_true` (`loop2.c`, `loop3.c`, `loop5.c`),
//!   `combinations`, `trace_virtqueue_add_sgs`, `sysctl_tcp_mem` of each sysctl
//!   object.
//! - `progs/test_verif_scale1.c`, `progs/test_verif_scale2.c` and
//!   `progs/test_verif_scale3.c` with `progs/test_jhash.h`, with the verdicts
//!   `prog_tests/bpf_verif_scale.c` states through `scale_test`:
//!   `balancer_ingress` of each.
//! - `progs/bpf_loop.c`, with the verdict `prog_tests/bpf_loop.c` states on its
//!   `__open_and_load`: `test_prog`, `prog_null_ctx`, `prog_invalid_flags`,
//!   `prog_nested_calls`, `prog_non_constant_callback`, `stack_check`.
//! - `progs/for_each_array_map_elem.c`, `progs/for_each_hash_map_elem.c`,
//!   `progs/for_each_hash_modify.c` and `progs/for_each_multi_maps.c`, with the
//!   verdicts `prog_tests/for_each.c` states on their `__open_and_load`:
//!   `test_pkt_access` of each.
//! - `progs/bpf_loop_bench.c` and `progs/bpf_for_bench.c`, with the verdicts
//!   `benchs/bench_bpf_loop.c` and `benchs/bench_bpf_for.c` state on their
//!   `__open_and_load` (`exit(1)` past a load that fails): `benchmark` of each.
//! - `progs/pyperf50.c`, `progs/pyperf100.c`, `progs/pyperf180.c`,
//!   `progs/pyperf600.c`, `progs/pyperf600_nounroll.c`,
//!   `progs/pyperf600_bpf_loop.c`, `progs/pyperf600_iter.c`,
//!   `progs/pyperf_global.c` and `progs/pyperf_subprogs.c` with
//!   `progs/pyperf.h`, with the verdicts `prog_tests/bpf_verif_scale.c` states
//!   through `scale_test`: `on_event` of each.
//! - `progs/strobemeta.c`, `progs/strobemeta_nounroll1.c`,
//!   `progs/strobemeta_nounroll2.c`, `progs/strobemeta_subprogs.c` and
//!   `progs/strobemeta_bpf_loop.c` with `progs/strobemeta.h`, with the verdicts
//!   `prog_tests/bpf_verif_scale.c` states through `scale_test`: `on_event` of
//!   each.
//! - `progs/bpf_nop_bench.c` with `progs/bench_bpf_timing.bpf.h`, with the
//!   verdict `benchs/bench_bpf_nop.c` states on its load: `bench_nop`.
//!
//! A `tracepoint` program returns any value, and a `socket` program runs
//! under the unprivileged loader only where its source states a verdict
//! for it.
//!
//! A loop the compiler unrolls (`__pragma_loop_unroll_full`,
//! `__pragma_loop_unroll_count(n)`, `__pragma_loop_unroll`) reads as the
//! loop the source spells, the kernel walking each unrolled copy.
//!
//! The family gathers, below `3rd/ubpf/tests`, the loops of the uBPF suite:
//! `mul-loop.data`, `mul-loop-memory-iterations.data`.

use core::mem::MaybeUninit;
use core::ptr;

use super::*;

/// `progs/verifier_loops1.c:7` to `:63`, "bounded loop, count to 4", "...
/// count to 20", "... count from positive unknown to 4", "... count from
/// totally unknown to 4" and "... count to 4 with equality": `r0` climbs by
/// 1 from 0 while `r0 < 4`, by 3 from 0 while `r0 < 20`, by 1 from
/// `bpf_get_prandom_u32()` (past `if r0 s< 0`, which exits) and from it
/// unchecked while `r0 < 4`, and by 1 from 0 while `r0 != 4`. `SEC("xdp")
/// __success __retval(4)` and `SEC("tracepoint") __success` (four times):
/// the kernel loads the five programs.
const _: () = {
    #[inline(never)]
    fn bounded_loop_count_to_4(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let mut r0: u64 = 0;
        loop {
            r0 = r0.wrapping_add(1);
            if r0 >= 4 {
                break;
            }
        }
        r0
    }

    #[inline(never)]
    fn bounded_loop_count_to_20(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut r0: u64 = 0;
        loop {
            r0 = r0.wrapping_add(3);
            if r0 >= 20 {
                break;
            }
        }
        r0
    }

    #[inline(never)]
    fn from_positive_unknown_to_4(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        if r0.cast_signed() < 0 {
            return r0;
        }
        loop {
            r0 = r0.wrapping_add(1);
            if r0 >= 4 {
                break;
            }
        }
        r0
    }

    #[inline(never)]
    fn from_totally_unknown_to_4(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        loop {
            r0 = r0.wrapping_add(1);
            if r0 >= 4 {
                break;
            }
        }
        r0
    }

    #[inline(never)]
    fn count_to_4_with_equality(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut r0: u64 = 0;
        loop {
            r0 = r0.wrapping_add(1);
            if r0 == 4 {
                break;
            }
        }
        r0
    }

    pending!(
        bounded_loop_count_to_4,
        bounded_loop_count_to_20,
        from_positive_unknown_to_4,
        from_totally_unknown_to_4,
        count_to_4_with_equality,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_loops1.c:78` to `:111`, "bounded loop, start in the
/// middle", "bounded loop containing a forward jump" and "bounded loop that
/// jumps out rather than in": a `socket` program enters its loop at the
/// comparison `r0 < 4`; an XDP program jumps over nothing (`if r0 == r0
/// goto l0`) inside the loop; and `r6` climbs by 1 past a call of
/// `bpf_get_prandom_u32` until `r6 > 10000`. `__success __failure_unpriv
/// __msg_unpriv("back-edge")`, `__success __retval(4)` and `__success`: the
/// kernel ends the first load for the unprivileged loader and loads the
/// other two.
///
/// The unprivileged loader reads as `loop_start_in_the_middle_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn loop_start_in_the_middle(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        while r0 < 4 {
            r0 = r0.wrapping_add(1);
        }
        r0
    }

    #[inline(never)]
    fn loop_start_in_the_middle_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0;
        while r0 < 4 {
            r0 = r0.wrapping_add(1);
        }
        r0
    }

    #[inline(never)]
    fn loop_containing_a_forward_jump(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let mut r0: u64 = 0;
        loop {
            r0 = r0.wrapping_add(1);
            'l0: {
                if r0 == r0 {
                    break 'l0;
                }
            }
            if r0 >= 4 {
                break;
            }
        }
        r0
    }

    #[inline(never)]
    fn jumps_out_rather_than_in(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut r6: u64 = 0;
        let mut r0: u64 = 0;
        loop {
            r6 = r6.wrapping_add(1);
            if r6 > 10000 {
                break;
            }
            r0 = bpf_get_prandom_u32();
        }
        r0
    }

    pending!(
        loop_containing_a_forward_jump,
        jumps_out_rather_than_in,
        loop_start_in_the_middle,
        => [LinuxSafe, XDP]
    );
    breaks!(loop_start_in_the_middle_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_loops1.c:123` to `:176`, "infinite loop after a
/// conditional jump", "bounded recursion", "infinite loop in two jumps" and
/// "infinite loop: three-jump trick": `r0 = 5` skips the exit past `r0 < 4`
/// and climbs by 1 forever; `bounded_recursion__1` adds 1 to `r1` and calls
/// itself while `r1 < 4`; `goto l0; l0: if r0 < 4 goto l1` loops on `r0 =
/// 0`; and `r0 = (r0 + 1) & 1` stays below 2 through three jumps.
/// `__failure` with `__msg("program is too large")`, `__msg("recursive call
/// from")`, `__msg("loop detected")` and `__msg("loop detected")`: the
/// kernel ends the four loads.
const _: () = {
    #[inline(never)]
    fn loop_after_a_conditional_jump(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut r0: u64 = 5;
        if r0 < 4 {
            return r0;
        }
        loop {
            r0 = r0.wrapping_add(1);
        }
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn bounded_recursion__1(mut r1: u64) -> u64 {
        r1 = r1.wrapping_add(1);
        let r0 = r1;
        if r1 < 4 {
            return bounded_recursion__1(r1);
        }
        r0
    }

    #[inline(never)]
    fn bounded_recursion(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 0;
        bounded_recursion__1(r1)
    }

    #[inline(never)]
    fn infinite_loop_in_two_jumps(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let r0: u64 = 0;
        while r0 < 4 {}
        r0
    }

    #[inline(never)]
    fn infinite_loop_three_jump_trick(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut r0: u64 = 0;
        loop {
            r0 = r0.wrapping_add(1);
            r0 &= 1;
            if r0 >= 2 {
                return r0;
            }
            r0 = r0.wrapping_add(1);
            r0 &= 1;
            if r0 >= 2 {
                return r0;
            }
            r0 = r0.wrapping_add(1);
            r0 &= 1;
            if r0 >= 2 {
                return r0;
            }
        }
    }

    breaks!(
        loop_after_a_conditional_jump,
        bounded_recursion,
        infinite_loop_in_two_jumps,
        infinite_loop_three_jump_trick,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_loops1.c:197` to `:249`, "not-taken loop with back jump
/// to 1st insn", "taken loop with back jump to 1st insn" and "... , 2": `r0
/// = 123` jumps back to itself where it stands 4; and a local function adds
/// `r1` from 10 down to 1 into `r2` while `r1 != 0` (or `w1 != 0`) and
/// returns the sum. `SEC("xdp") __success __retval(123)` and `__success
/// __retval(55)` (twice): the kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn back_jump_to_1st_insn_1(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        loop {
            let r0: u64 = 123;
            if r0 != 4 {
                return r0;
            }
        }
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn back_jump_to_1st_insn_2__1(mut r1: u64, mut r2: u64) -> u64 {
        loop {
            r2 = r2.wrapping_add(r1);
            r1 = r1.wrapping_sub(1);
            if r1 == 0 {
                break;
            }
        }
        r2
    }

    #[inline(never)]
    fn back_jump_to_1st_insn_2(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let r1: u64 = 10;
        let r2: u64 = 0;
        back_jump_to_1st_insn_2__1(r1, r2)
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn jump_to_1st_insn_2__1(mut r1: u64, mut r2: u64) -> u64 {
        loop {
            r2 = r2.wrapping_add(r1);
            r1 = r1.wrapping_sub(1);
            if low32(r1) == 0 {
                break;
            }
        }
        r2
    }

    #[inline(never)]
    fn jump_to_1st_insn_2(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let r1: u64 = 10;
        let r2: u64 = 0;
        jump_to_1st_insn_2__1(r1, r2)
    }

    holds!(back_jump_to_1st_insn_1 => [LinuxSafe, XDP]);
    pending!(back_jump_to_1st_insn_2, jump_to_1st_insn_2 => [LinuxSafe, XDP]);
};

/// `progs/verifier_loops1.c:252`, `:280` and `:315`, `not_an_inifinite_loop`,
/// `maybe_exit_scc_bug1` and "bounded loop changing stack frame in a
/// register": `bpf_get_prandom_u32() & 0xff` spilled at `r10 - 8` climbs by
/// 1 through the slot until it passes 10; a `socket` program stores `r0 =
/// 100` at `r10 - 512` and loops back to the store while `r0 <= 0`; and an
/// XDP program hands its zeroed `r10 - 8` to `loop_stack_frames_reg`,
/// which writes 1 at its own `r10 - 8` and loads through `r1` until the load
/// answers non-zero, moving `r1` to its own slot after the first load.
/// `SEC("xdp") __success`, the success the loader takes by default
/// (`__arch_x86_64 __caps_unpriv(CAP_BPF)`), and `__success __retval(1)
/// __flag(BPF_F_TEST_STATE_FREQ)`: the kernel loads the three programs.
///
/// The unprivileged loader with `CAP_BPF` reads as
/// `maybe_exit_scc_bug1_unprivileged`: the kernel loads the program for it.
const _: () = {
    #[inline(never)]
    fn not_an_inifinite_loop(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = random;
        r0 &= 0xff;
        store64(r10, -8, r0);
        loop {
            let mut r0 = load64(r10, -8);
            if r0 > 10 {
                break;
            }
            r0 = r0.wrapping_add(1);
            store64(r10, -8, r0);
        }
        0
    }

    #[inline(never)]
    fn maybe_exit_scc_bug1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r0: u64 = 100;
        loop {
            store64(r10, -512, r0);
            if r0 > 0x0 {
                break;
            }
        }
        r0
    }

    #[inline(never)]
    fn maybe_exit_scc_bug1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        capable(CAP_BPF);
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r0: u64 = 100;
        loop {
            store64(r10, -512, r0);
            if r0 > 0x0 {
                break;
            }
        }
        r0
    }

    #[inline(never)]
    fn loop_stack_frames_reg(mut r1: *mut u8) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 1);
        loop {
            let r0 = load64(r1, 0);
            if r0 != 0 {
                return r0;
            }
            r1 = r10;
            r1 = r1.wrapping_offset(-8);
        }
    }

    #[inline(never)]
    fn bounded_loop_stack_frames_reg(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        loop_stack_frames_reg(r1)
    }

    holds!(
        maybe_exit_scc_bug1,
        maybe_exit_scc_bug1_unprivileged,
        => [LinuxSafe, XDP]
    );
    pending!(
        not_an_inifinite_loop,
        bounded_loop_stack_frames_reg,
        => [LinuxSafe, XDP]
    );
};

/// `struct num_context` of `progs/verifier_iterating_callbacks.c`: the two
/// counters a callback updates through its context.
#[repr(C)]
struct NumContext {
    i: u64,
    j: u64,
}

/// `progs/verifier_iterating_callbacks.c:39` to `:94`, `unsafe_on_2nd_iter`,
/// `unsafe_on_zero_iter`, `widening` and `loop_detection`: `bpf_loop(100,
/// cb, &loop_ctx, 0)` with a callback that sets `ctx->buf` of `struct
/// buf_context` to `0xDEAD` on index 0 and hands it to
/// `bpf_probe_read_user(ctx->buf, 8, 0xBADC0FFEE)` on later indexes, the
/// main program pointing it at its 4-byte `buf`; a callback that sets
/// `ctx->i = 0`, the main program starting it at 32 and returning
/// `choice_arr[loop_ctx.i]` of the global `__u8 choice_arr[2] = { 0, 1 }`; a
/// callback that adds 1 to `ctx->i`, the main program returning
/// `choice_arr[loop_ctx.j]` with `j = 1`; and a callback that loops
/// forever. `SEC("?raw_tp")` with `__failure __msg("R1 type=scalar
/// expected=fp")`, `__failure __msg("invalid access to map value,
/// value_size=2 off=32 size=1")`, `__success` and `__failure
/// __msg("infinite loop detected")`: the kernel loads the third program and
/// ends the other three, walking each callback for zero, one and more
/// calls.
const _: () = {
    #[repr(C)]
    struct BufContext {
        buf: *mut u8,
    }

    #[inline(never)]
    extern "C" fn unsafe_on_2nd_iter_cb(idx: u64, ctx: *mut u8) -> i64 {
        let ctx = ctx.cast::<BufContext>();
        if low32(idx) == 0 {
            // SAFETY: `ctx` names the `struct buf_context` the main program
            // hands to `bpf_loop`.
            unsafe { (*ctx).buf = ptr::with_exposed_provenance_mut(0xDEAD) };
            return 0;
        }
        // SAFETY: `ctx` names the `struct buf_context` the main program
        // hands to `bpf_loop`.
        let buf = unsafe { (*ctx).buf };
        let source = ptr::with_exposed_provenance(offset(0xBADC0FFEE));
        if bpf_probe_read_user(buf, 8, source).cast_signed() != 0 {
            return 1;
        }
        0
    }

    #[inline(never)]
    fn unsafe_on_2nd_iter(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut buf = core::mem::MaybeUninit::<[u8; 4]>::uninit();
        let mut loop_ctx = BufContext {
            buf: buf.as_mut_ptr().cast(),
        };
        let ctx = ptr::from_mut(&mut loop_ctx).cast();
        bpf_loop(100, unsafe_on_2nd_iter_cb, ctx, 0);
        0
    }

    #[inline(never)]
    extern "C" fn unsafe_on_zero_iter_cb(_idx: u64, ctx: *mut u8) -> i64 {
        // SAFETY: `ctx` names the `struct num_context` the main program
        // hands to `bpf_loop`.
        unsafe { (*ctx.cast::<NumContext>()).i = 0 };
        0
    }

    #[inline(never)]
    fn unsafe_on_zero_iter(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        choice_arr: &[u8; 2],
    ) -> u64 {
        let mut loop_ctx = NumContext { i: 32, j: 0 };
        let ctx = ptr::from_mut(&mut loop_ctx).cast();
        bpf_loop(100, unsafe_on_zero_iter_cb, ctx, 0);
        u64::from(choice_arr[offset(loop_ctx.i)])
    }

    #[inline(never)]
    extern "C" fn widening_cb(_idx: u64, ctx: *mut u8) -> i64 {
        let ctx = ctx.cast::<NumContext>();
        // SAFETY: `ctx` names the `struct num_context` the main program
        // hands to `bpf_loop`.
        unsafe { (*ctx).i = (*ctx).i.wrapping_add(1) };
        0
    }

    #[inline(never)]
    fn widening(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        choice_arr: &[u8; 2],
    ) -> u64 {
        let mut loop_ctx = NumContext { i: 0, j: 1 };
        let ctx = ptr::from_mut(&mut loop_ctx).cast();
        bpf_loop(100, widening_cb, ctx, 0);
        u64::from(choice_arr[offset(loop_ctx.j)])
    }

    #[inline(never)]
    extern "C" fn loop_detection_cb(_idx: u64, _ctx: *mut u8) -> i64 {
        loop {}
    }

    #[inline(never)]
    fn loop_detection(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut loop_ctx = NumContext { i: 0, j: 0 };
        let ctx = ptr::from_mut(&mut loop_ctx).cast();
        bpf_loop(100, loop_detection_cb, ctx, 0);
        0
    }

    pending!(widening => [LinuxSafe, XDP]);
    breaks!(
        unsafe_on_2nd_iter,
        unsafe_on_zero_iter,
        loop_detection,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_iterating_callbacks.c:117` to `:153`,
/// `unsafe_for_each_map_elem`, `unsafe_ringbuf_drain` and `unsafe_find_vma`:
/// a callback of `bpf_for_each_map_elem` on the 8-entry array `map`, of
/// `bpf_user_ringbuf_drain` on the user ring buffer `ringbuf` and of
/// `bpf_find_vma` on the running task steps `ctx->i` from 0 to 1 and from 1
/// to 32 (`oob_state_machine`), and the main program returns
/// `choice_arr[loop_ctx.i]`. `SEC("?raw_tp") __failure __msg("invalid access
/// to map value, value_size=2 off=32 size=1")` (three times): the kernel
/// ends the three loads.
const _: () = {
    static MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 8, 0);
    static RINGBUF: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_USER_RINGBUF, 0, 0, 4096, 0);

    #[inline(always)]
    fn oob_state_machine(ctx: *mut NumContext) -> u64 {
        // SAFETY: `ctx` names the `struct num_context` the main program
        // hands to the helper.
        unsafe {
            match (*ctx).i {
                0 => (*ctx).i = 1,
                1 => (*ctx).i = 32,
                _ => {}
            }
        }
        0
    }

    #[inline(never)]
    extern "C" fn for_each_map_elem_cb(
        _map: *const BpfMap,
        _key: *const u8,
        _val: *mut u8,
        data: *mut u8,
    ) -> i64 {
        oob_state_machine(data.cast()).cast_signed()
    }

    #[inline(never)]
    fn unsafe_for_each_map_elem(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        choice_arr: &[u8; 2],
    ) -> u64 {
        let map = &raw const MAP;
        let mut loop_ctx = NumContext { i: 0, j: 0 };
        let ctx = ptr::from_mut(&mut loop_ctx).cast();
        bpf_for_each_map_elem(map, for_each_map_elem_cb, ctx, 0);
        u64::from(choice_arr[offset(loop_ctx.i)])
    }

    #[inline(never)]
    extern "C" fn ringbuf_drain_cb(_dynptr: *const u8, data: *mut u8) -> i64 {
        oob_state_machine(data.cast()).cast_signed()
    }

    #[inline(never)]
    fn unsafe_ringbuf_drain(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        choice_arr: &[u8; 2],
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut loop_ctx = NumContext { i: 0, j: 0 };
        let ctx = ptr::from_mut(&mut loop_ctx).cast();
        bpf_user_ringbuf_drain(ringbuf, ringbuf_drain_cb, ctx, 0);
        u64::from(choice_arr[offset(loop_ctx.i)])
    }

    #[inline(never)]
    extern "C" fn find_vma_cb(
        _task: *const u8,
        _vma: *const u8,
        data: *mut u8,
    ) -> i64 {
        oob_state_machine(data.cast()).cast_signed()
    }

    #[inline(never)]
    fn unsafe_find_vma(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        choice_arr: &[u8; 2],
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        let mut loop_ctx = NumContext { i: 0, j: 0 };
        let ctx = ptr::from_mut(&mut loop_ctx).cast();
        bpf_find_vma(task, 0, find_vma_cb, ctx, 0);
        u64::from(choice_arr[offset(loop_ctx.i)])
    }

    breaks!(
        unsafe_for_each_map_elem,
        unsafe_ringbuf_drain,
        unsafe_find_vma,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_iterating_callbacks.c:164` to `:194`,
/// `bpf_loop_reject_pointer`, `bpf_loop_iter_limit_ok` and
/// `bpf_loop_iter_limit_overflow`: `bpf_loop` takes the context pointer `r1`
/// as its count with `iter_limit_cb`, which adds 1 to `ctx->i`, and a null
/// context; and takes the counts 1 and 2 with that callback and `ctx = { .i
/// = 0 }`, the main program returning `choice_arr[ctx.i]`. `SEC("?raw_tp")`
/// with `__failure __msg("R1 type=ctx expected=scalar")`, `__success` and
/// `__failure __msg("invalid access to map value, value_size=2 off=2
/// size=1")`: the kernel loads the second program and ends the other two.
const _: () = {
    #[inline(never)]
    extern "C" fn iter_limit_cb(_idx: u64, ctx: *mut u8) -> i64 {
        let ctx = ctx.cast::<NumContext>();
        // SAFETY: `ctx` names the `struct num_context` the main program
        // hands to `bpf_loop`.
        unsafe { (*ctx).i = (*ctx).i.wrapping_add(1) };
        0
    }

    #[inline(never)]
    fn bpf_loop_reject_pointer(
        context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r1 = context;
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(address(r1))), iter_limit_cb, r3, r4)
    }

    #[inline(never)]
    fn bpf_loop_iter_limit_ok(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        choice_arr: &[u8; 2],
    ) -> u64 {
        let mut ctx = NumContext { i: 0, j: 0 };
        bpf_loop(1, iter_limit_cb, ptr::from_mut(&mut ctx).cast(), 0);
        u64::from(choice_arr[offset(ctx.i)])
    }

    #[inline(never)]
    fn bpf_loop_iter_limit_overflow(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        choice_arr: &[u8; 2],
    ) -> u64 {
        let mut ctx = NumContext { i: 0, j: 0 };
        bpf_loop(2, iter_limit_cb, ptr::from_mut(&mut ctx).cast(), 0);
        u64::from(choice_arr[offset(ctx.i)])
    }

    pending!(bpf_loop_iter_limit_ok => [LinuxSafe, XDP]);
    breaks!(
        bpf_loop_reject_pointer,
        bpf_loop_iter_limit_overflow,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_iterating_callbacks.c:216`, `bpf_loop_iter_limit_nested`:
/// `bpf_loop(1, iter_limit_level1_cb, &ctx, 0)` for `ctx1` and `ctx2`, the
/// callback adding 1 to `ctx->i` and calling `bpf_loop(1, ...)` with
/// callbacks that add 100 and 10; `a = ctx1.i` and `b = ctx2.i`, `c =
/// choice_arr[(a + b) % 2] / 10`, the division by the immediate 0 (`r0 /=
/// 0`) on the path where `a` and `b` both fall outside `{0, 1, 11, 101,
/// 111}`, and the program returns `1000 * a + b + c`. `SEC("socket")
/// __success __retval(111111)`: the kernel loads the program, walking the
/// division as dead.
const _: () = {
    #[inline(never)]
    extern "C" fn iter_limit_level2a_cb(_idx: u64, ctx: *mut u8) -> i64 {
        let ctx = ctx.cast::<NumContext>();
        // SAFETY: `ctx` names the `struct num_context` the caller hands to
        // `bpf_loop`.
        unsafe { (*ctx).i = (*ctx).i.wrapping_add(100) };
        0
    }

    #[inline(never)]
    extern "C" fn iter_limit_level2b_cb(_idx: u64, ctx: *mut u8) -> i64 {
        let ctx = ctx.cast::<NumContext>();
        // SAFETY: `ctx` names the `struct num_context` the caller hands to
        // `bpf_loop`.
        unsafe { (*ctx).i = (*ctx).i.wrapping_add(10) };
        0
    }

    #[inline(never)]
    extern "C" fn iter_limit_level1_cb(_idx: u64, ctx: *mut u8) -> i64 {
        let num = ctx.cast::<NumContext>();
        // SAFETY: `num` names the `struct num_context` the main program
        // hands to `bpf_loop`.
        unsafe { (*num).i = (*num).i.wrapping_add(1) };
        bpf_loop(1, iter_limit_level2a_cb, ctx, 0);
        bpf_loop(1, iter_limit_level2b_cb, ctx, 0);
        0
    }

    #[inline(never)]
    fn bpf_loop_iter_limit_nested(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        choice_arr: &[u8; 2],
    ) -> u64 {
        let mut ctx1 = NumContext { i: 0, j: 0 };
        let mut ctx2 = NumContext { i: 0, j: 0 };
        bpf_loop(1, iter_limit_level1_cb, ptr::from_mut(&mut ctx1).cast(), 0);
        bpf_loop(1, iter_limit_level1_cb, ptr::from_mut(&mut ctx2).cast(), 0);
        let a = ctx1.i;
        let b = ctx2.i;
        let mut c = u64::from(choice_arr[offset(a.wrapping_add(b) % 2)]);
        c /= 10;
        if a != 0
            && a != 1
            && a != 11
            && a != 101
            && a != 111
            && b != 0
            && b != 1
            && b != 11
            && b != 101
            && b != 111
        {
            let _r0 = ended();
        }
        let r0 = 1000_u64.wrapping_mul(a).wrapping_add(b).wrapping_add(c);
        u64::from(low32(r0))
    }

    pending!(bpf_loop_iter_limit_nested => [LinuxSafe, XDP]);
};

/// `progs/verifier_iterating_callbacks.c:284` to `:330`,
/// `jgt_imm64_and_may_goto`, `may_goto_self` and `may_goto_neg_off`: `r0`
/// holds the address of the global `tmp_var`, and `may_goto` with offset -3
/// jumps back to that load, with `if r0 > 10` looping onto the `may_goto`;
/// `r0` loads 4 unwritten bytes at `r10 - 4`, and `may_goto` with offset -1
/// jumps onto itself; and `may_goto` with offset -2 jumps back onto `goto
/// l1`, the exit. `SEC("socket")` with `__failure __msg("infinite loop
/// detected at insn 2")`, `__failure __msg("infinite loop detected at insn
/// 1")` and `__success __retval(0)`: the kernel ends the first two loads
/// and loads the third.
const _: () = {
    #[inline(never)]
    fn jgt_imm64_and_may_goto(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        tmp_var: &i32,
        mut count: u64,
    ) -> u64 {
        loop {
            let r0 = address(ptr::from_ref(tmp_var));
            loop {
                if may_goto(&mut count) {
                    break;
                }
                if r0 > 10 {
                    continue;
                }
                return 0;
            }
        }
    }

    #[inline(never)]
    fn may_goto_self(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        mut count: u64,
    ) -> u64 {
        let frame = core::mem::MaybeUninit::<[u8; 4]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(4);
        let r0 = load32(r10, -4);
        loop {
            if may_goto(&mut count) {
                continue;
            }
            if r0 > 10 {
                continue;
            }
            return 0;
        }
    }

    #[inline(never)]
    fn may_goto_neg_off(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        mut count: u64,
    ) -> u64 {
        let frame = core::mem::MaybeUninit::<[u8; 4]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(4);
        let r0 = load32(r10, -4);
        loop {
            if may_goto(&mut count) {
                break;
            }
            if r0 > 10 {
                continue;
            }
            break;
        }
        0
    }

    pending!(may_goto_neg_off => [LinuxSafe, XDP]);
    breaks!(jgt_imm64_and_may_goto, may_goto_self => [LinuxSafe, XDP]);
};

/// `progs/verifier_iterating_callbacks.c:345`, `iter_limit_bug`: a `tc`
/// program hands `ctx = { 7, 7, 7 }` (`struct iter_limit_bug_ctx`: `a`, `b`,
/// `c`) to `bpf_loop(2, iter_limit_bug_cb, &ctx, 0)`, whose callback stores
/// 42 into `a` where `bpf_get_prandom_u32()` answers 1, into `b` where it
/// answers 2 and into `c` otherwise, then divides `r1` by the immediate 0
/// where `a` and `b` stand 42 and `c` stands 7. `__failure
/// __flag(BPF_F_TEST_STATE_FREQ)`: the kernel ends the load, two calls
/// reaching the division.
const _: () = {
    #[repr(C)]
    struct IterLimitBugCtx {
        a: u64,
        b: u64,
        c: u64,
    }

    #[inline(never)]
    extern "C" fn iter_limit_bug_cb(_idx: u64, ctx: *mut u8) -> i64 {
        let r9 = ctx.cast::<IterLimitBugCtx>();
        let r1 = bpf_get_prandom_u32();
        let r2: u64 = 42;
        // SAFETY: `r9` names the `struct iter_limit_bug_ctx` the main
        // program hands to `bpf_loop`.
        unsafe {
            if r1 == 0x1 {
                (*r9).a = r2;
            } else if r1 == 0x2 {
                (*r9).b = r2;
            } else {
                (*r9).c = r2;
            }
        }
        0
    }

    #[inline(never)]
    fn iter_limit_bug(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut ctx = IterLimitBugCtx { a: 7, b: 7, c: 7 };
        bpf_loop(2, iter_limit_bug_cb, ptr::from_mut(&mut ctx).cast(), 0);
        'l1: {
            if ctx.a != 42 {
                break 'l1;
            }
            if ctx.b != 42 {
                break 'l1;
            }
            if ctx.c != 7 {
                break 'l1;
            }
            let _r1 = ended();
        }
        0
    }

    breaks!(iter_limit_bug => [LinuxSafe, XDP]);
};

/// `progs/verifier_iterating_callbacks.c:384` to `:461`, `ja_and_may_goto`,
/// `ja_and_may_goto2`, `jlt_and_may_goto`, `gotol_and_may_goto` and
/// `ja_and_may_goto_subprog`: a loop of `may_goto` with offset +1 and `goto
/// l0` back onto it (after `r0 = 0`, or with `gotol` for the fourth), the
/// exit past the jump returning `r0 = 0`; a loop that calls `bpf_jiffies64`
/// and returns to the call while `r0 < 10` past the `may_goto`; and the
/// first loop in a local function the main program returns. `SEC("socket")
/// __success __retval(0)` (five times, the fourth under `CAN_USE_GOTOL`):
/// the kernel loads the five programs.
const _: () = {
    #[inline(never)]
    fn ja_and_may_goto(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        mut count: u64,
    ) -> u64 {
        loop {
            if may_goto(&mut count) {
                break;
            }
        }
        0
    }

    #[inline(never)]
    fn ja_and_may_goto2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        mut count: u64,
    ) -> u64 {
        loop {
            let _r0: u64 = 0;
            if may_goto(&mut count) {
                break;
            }
        }
        0
    }

    #[inline(never)]
    fn jlt_and_may_goto(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        mut count: u64,
    ) -> u64 {
        loop {
            let r0 = bpf_jiffies64();
            if may_goto(&mut count) {
                break;
            }
            if r0 >= 10 {
                break;
            }
        }
        0
    }

    #[inline(never)]
    fn gotol_and_may_goto(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        mut count: u64,
    ) -> u64 {
        loop {
            let _r0: u64 = 0;
            if may_goto(&mut count) {
                break;
            }
        }
        0
    }

    #[inline(never)]
    fn subprog_with_may_goto(mut count: u64) -> u64 {
        loop {
            if may_goto(&mut count) {
                break;
            }
        }
        0
    }

    #[inline(never)]
    fn ja_and_may_goto_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        count: u64,
    ) -> u64 {
        subprog_with_may_goto(count)
    }

    pending!(
        ja_and_may_goto,
        ja_and_may_goto2,
        jlt_and_may_goto,
        gotol_and_may_goto,
        ja_and_may_goto_subprog,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_iterating_callbacks.c:466` to `:546`, `cond_break1` to
/// `cond_break5`: `unsigned long i` from the global `zero` sums `i` into
/// `unsigned int sum` while `i < ARR_SZ && can_loop` (`ARR_SZ` 1000000), then
/// sums `i + arr[i]` of the global `char arr[ARR_SZ]` while `i < ARR_SZ`,
/// `cond_break` past each step; `int i` and `j` from `zero` sum `i + j` while
/// `i < 1000 && can_loop` and `j < 1000` with `cond_break`; the local
/// function `loop` sums `i` from `zero` while `i <= 1000000 && can_loop`;
/// `cnt` from `zero` climbs past `cond_break` in an endless `for`, and the
/// program returns `cnt > 1 ? 1 : 0`; and the same loop in the main
/// program and in `static_subprog`, the program returning `cnt1 > 1 && cnt2
/// > 1 ? 1 : 0`. `SEC("socket")` with `__success __retval(0xd495cdc0)`,
/// `__success __retval(999000000)`, `__success __retval(0x6a5a2920)`,
/// `__success __retval(1)` and `__success __retval(1)`: the kernel loads
/// the five programs.
const _: () = {
    const ARR_SZ: u64 = 1000000;

    #[inline(never)]
    fn cond_break1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        zero: &i32,
        arr: &[u8; 1000000],
        mut count: u64,
    ) -> u64 {
        let mut sum: u32 = 0;
        let mut i = i64::from(*zero).cast_unsigned();
        while i < ARR_SZ && !may_goto(&mut count) {
            sum = sum.wrapping_add(low32(i));
            i = i.wrapping_add(1);
        }
        i = i64::from(*zero).cast_unsigned();
        while i < ARR_SZ {
            let element =
                i32::from(arr[offset(i)].cast_signed()).cast_unsigned();
            sum = sum.wrapping_add(low32(i).wrapping_add(element));
            if may_goto(&mut count) {
                break;
            }
            i = i.wrapping_add(1);
        }
        u64::from(sum)
    }

    #[inline(never)]
    fn cond_break2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        zero: &i32,
        mut count: u64,
    ) -> u64 {
        let mut sum: i32 = 0;
        let mut i = *zero;
        while i < 1000 && !may_goto(&mut count) {
            let mut j = *zero;
            while j < 1000 {
                sum = sum.wrapping_add(i.wrapping_add(j));
                if may_goto(&mut count) {
                    break;
                }
                j = j.wrapping_add(1);
            }
            i = i.wrapping_add(1);
        }
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn r#loop(zero: &i32, mut count: u64) -> i32 {
        let mut sum: i32 = 0;
        let mut i = *zero;
        while i <= 1000000 && !may_goto(&mut count) {
            sum = sum.wrapping_add(i);
            i = i.wrapping_add(1);
        }
        sum
    }

    #[inline(never)]
    fn cond_break3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        zero: &i32,
        count: u64,
    ) -> u64 {
        u64::from(r#loop(zero, count).cast_unsigned())
    }

    #[inline(never)]
    fn cond_break4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        zero: &i32,
        mut count: u64,
    ) -> u64 {
        let mut cnt = *zero;
        loop {
            if may_goto(&mut count) {
                break;
            }
            cnt = cnt.wrapping_add(1);
        }
        if cnt > 1 { 1 } else { 0 }
    }

    #[inline(never)]
    fn static_subprog(zero: &i32, mut count: u64) -> i32 {
        let mut cnt = *zero;
        loop {
            if may_goto(&mut count) {
                break;
            }
            cnt = cnt.wrapping_add(1);
        }
        cnt
    }

    #[inline(never)]
    fn cond_break5(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        zero: &i32,
        mut count: u64,
        subprog_count: u64,
    ) -> u64 {
        let mut cnt1 = *zero;
        loop {
            if may_goto(&mut count) {
                break;
            }
            cnt1 = cnt1.wrapping_add(1);
        }
        let cnt2 = static_subprog(zero, subprog_count);
        if cnt1 > 1 && cnt2 > 1 { 1 } else { 0 }
    }

    pending!(
        cond_break1,
        cond_break2,
        cond_break3,
        cond_break4,
        cond_break5,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_iterating_callbacks.c:552` to `:597`, `loop_inside_iter`,
/// `loop_inside_iter_signed` and `loop_inside_iter_volatile_limit`: a
/// `bpf_iter_num` over `[0, ARR2_SZ)` (`ARR2_SZ` 1000) adds `arr2[i++]` of the
/// global `char arr2[ARR2_SZ]` (`.data.arr2`) to `sum` at each step where
/// the `__u64 i < ARR2_SZ`, where the `long i < ARR2_SZ && i >= 0`, and where
/// `i <` the frozen `volatile const int limit = ARR2_SZ`. `SEC("socket")
/// __success __flag(BPF_F_TEST_STATE_FREQ)` (three times): the kernel loads
/// the three programs.
const _: () = {
    const ARR2_SZ: u64 = 1000;
    const LIMIT: i32 = 1000;

    #[inline(never)]
    fn loop_inside_iter(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        arr2: &[u8; 1000],
    ) -> u64 {
        let mut it = 0_u64;
        let it = (&raw mut it).cast::<u8>();
        let mut sum: i32 = 0;
        let mut i: u64 = 0;
        bpf_iter_num_new(it, 0, 1000);
        loop {
            let v = bpf_iter_num_next(it);
            if v.is_null() {
                break;
            }
            if i < ARR2_SZ {
                sum =
                    sum.wrapping_add(i32::from(arr2[offset(i)].cast_signed()));
                i = i.wrapping_add(1);
            }
        }
        bpf_iter_num_destroy(it);
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn loop_inside_iter_signed(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        arr2: &[u8; 1000],
    ) -> u64 {
        let mut it = 0_u64;
        let it = (&raw mut it).cast::<u8>();
        let mut sum: i32 = 0;
        let mut i: i64 = 0;
        bpf_iter_num_new(it, 0, 1000);
        loop {
            let v = bpf_iter_num_next(it);
            if v.is_null() {
                break;
            }
            if i < 1000 && i >= 0 {
                let element = arr2[offset(i.cast_unsigned())].cast_signed();
                sum = sum.wrapping_add(i32::from(element));
                i = i.wrapping_add(1);
            }
        }
        bpf_iter_num_destroy(it);
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn loop_inside_iter_volatile_limit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        arr2: &[u8; 1000],
    ) -> u64 {
        let mut it = 0_u64;
        let it = (&raw mut it).cast::<u8>();
        let mut sum: i32 = 0;
        let mut i: u64 = 0;
        bpf_iter_num_new(it, 0, 1000);
        loop {
            let v = bpf_iter_num_next(it);
            if v.is_null() {
                break;
            }
            if i < i64::from(LIMIT).cast_unsigned() {
                sum =
                    sum.wrapping_add(i32::from(arr2[offset(i)].cast_signed()));
                i = i.wrapping_add(1);
            }
        }
        bpf_iter_num_destroy(it);
        u64::from(sum.cast_unsigned())
    }

    pending!(
        loop_inside_iter,
        loop_inside_iter_signed,
        loop_inside_iter_volatile_limit,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_iterating_callbacks.c:602` to `:651`, `test1` to `test4`:
/// `arr_long[i] = i` of the global `long arr_long[ARR_LONG_SZ]`
/// (`ARR_LONG_SZ` 1000, `.data.arr_long`) for the `long i` from 0 and for
/// the `__u64 i` from the global `zero` while `i < ARR_LONG_SZ && can_loop`;
/// and `arr_foo[i].a = i` and `arr_foo[i].b = i` of the global `struct { int
/// a; int b; } arr_foo[ARR_LONG_SZ]` for the `__u64 i` from `zero` upward
/// and for the `long i` from `zero + ARR_LONG_SZ - 1` downward while `i >=
/// 0`. `SEC("socket") __success` (four times): the kernel loads the four
/// programs.
const _: () = {
    const ARR_LONG_SZ: i64 = 1000;

    #[repr(C)]
    struct Foo {
        a: i32,
        b: i32,
    }

    #[inline(never)]
    fn test1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        arr_long: &mut [i64; 1000],
        mut count: u64,
    ) -> u64 {
        let mut i: i64 = 0;
        while i < ARR_LONG_SZ && !may_goto(&mut count) {
            arr_long[offset(i.cast_unsigned())] = i;
            i = i.wrapping_add(1);
        }
        0
    }

    #[inline(never)]
    fn test2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        zero: &i32,
        arr_long: &mut [i64; 1000],
        mut count: u64,
    ) -> u64 {
        let mut i = i64::from(*zero).cast_unsigned();
        while i < ARR_LONG_SZ.cast_unsigned() && !may_goto(&mut count) {
            arr_long[offset(i)] = i.cast_signed();
            i = i.wrapping_add(1);
        }
        0
    }

    #[inline(never)]
    fn test3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        zero: &i32,
        arr_foo: &mut [Foo; 1000],
        mut count: u64,
    ) -> u64 {
        let mut i = i64::from(*zero).cast_unsigned();
        while i < ARR_LONG_SZ.cast_unsigned() && !may_goto(&mut count) {
            arr_foo[offset(i)].a = low32(i).cast_signed();
            arr_foo[offset(i)].b = low32(i).cast_signed();
            i = i.wrapping_add(1);
        }
        0
    }

    #[inline(never)]
    fn test4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        zero: &i32,
        arr_foo: &mut [Foo; 1000],
        mut count: u64,
    ) -> u64 {
        let mut i = i64::from(*zero).wrapping_add(ARR_LONG_SZ).wrapping_sub(1);
        while i < ARR_LONG_SZ && i >= 0 && !may_goto(&mut count) {
            arr_foo[offset(i.cast_unsigned())].a =
                low32(i.cast_unsigned()).cast_signed();
            arr_foo[offset(i.cast_unsigned())].b =
                low32(i.cast_unsigned()).cast_signed();
            i = i.wrapping_sub(1);
        }
        0
    }

    pending!(test1, test2, test3, test4 => [LinuxSafe, XDP]);
};

/// `progs/verifier_iterating_callbacks.c:657` to `:745`, "check add const",
/// `check_add_const_3regs`, `check_add_const_3regs_2if` and
/// `check_add_const_regsafe_off`: `bpf_ktime_get_ns()` in `r0` indexes the
/// global `char buf[10]` (`.data.buf`): a loop loads `buf[r2]` for `r2 = r0`
/// past `r0 > 9`, steps `r0 = r2 + 1` while `r2 < 9`, `may_goto` with offset
/// 4 leaving it; `r1 = r0 + 1` and `r2 = r0 + 2` past `r0 > 8` store at
/// `buf + r1` and `buf + r2`; past `r0 < 2`, `r2 > 11` and `r0 s< 0`, stores
/// at `buf + r0`, `buf + r1 - 1` and `buf + r2 - 1`; and `r1 = r0` moved by
/// 1 or by 100 on the two sides of `r6 > r7` for two more answers stores at
/// `buf + r1` past `r0 > 8`. `__success`, `__failure __msg("*(u8 *)(r7 +0)
/// = r0") __msg("invalid access to map value, value_size=10 off=10
/// size=1")`, `__failure __msg("*(u8 *)(r8 -1) = r0") __msg("invalid
/// access to map value, value_size=10 off=10 size=1")` and `__failure
/// __flag(BPF_F_TEST_STATE_FREQ)`: the kernel loads the first program and
/// ends the other three.
const _: () = {
    #[inline(never)]
    fn check_add_const(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        buf: &[u8; 10],
        ns: u64,
        mut count: u64,
    ) -> u64 {
        let mut r0 = ns;
        if r0 > 9 {
            return 0;
        }
        loop {
            let mut r1 = buf.as_ptr();
            let r2 = r0;
            r1 = r1.wrapping_add(offset(r2));
            let _r3 = load8(r1, 0);
            if may_goto(&mut count) {
                return 0;
            }
            r0 = r2;
            r0 = r0.wrapping_add(1);
            if r2 >= 9 {
                return r0;
            }
        }
    }

    #[inline(never)]
    fn check_add_const_3regs(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        buf: &mut [u8; 10],
        ns: u64,
    ) -> u64 {
        let mut r6 = buf.as_mut_ptr();
        let mut r7 = r6;
        let r0 = ns;
        let mut r1 = r0;
        let mut r2 = r0;
        r1 = r1.wrapping_add(1);
        r2 = r2.wrapping_add(2);
        if r0 > 8 {
            return r0;
        }
        r6 = r6.wrapping_add(offset(r1));
        r7 = r7.wrapping_add(offset(r2));
        store8(r6, 0, r0);
        store8(r7, 0, r0);
        r0
    }

    #[inline(never)]
    fn check_add_const_3regs_2if(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        buf: &mut [u8; 10],
        ns: u64,
    ) -> u64 {
        let mut r6 = buf.as_mut_ptr();
        let mut r7 = r6;
        let mut r8 = r6;
        let r0 = ns;
        if r0 < 2 {
            return r0;
        }
        let mut r1 = r0;
        let mut r2 = r0;
        r1 = r1.wrapping_add(1);
        r2 = r2.wrapping_add(2);
        if r2 > 11 {
            return r0;
        }
        if r0.cast_signed() < 0 {
            return r0;
        }
        r6 = r6.wrapping_add(offset(r0));
        r7 = r7.wrapping_add(offset(r1));
        r8 = r8.wrapping_add(offset(r2));
        store8(r6, 0, r0);
        store8(r7, -1, r0);
        store8(r8, -1, r0);
        r0
    }

    #[inline(never)]
    fn check_add_const_regsafe_off(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        buf: &mut [u8; 10],
        first_ns: u64,
        second_ns: u64,
        third_ns: u64,
    ) -> u64 {
        let mut r8 = buf.as_mut_ptr();
        let r6 = first_ns;
        let r7 = second_ns;
        let r0 = third_ns;
        let mut r1 = r0;
        if r6 > r7 {
            r1 = r1.wrapping_add(100);
        } else {
            r1 = r1.wrapping_add(1);
        }
        if r0 > 8 {
            return r0;
        }
        r8 = r8.wrapping_add(offset(r1));
        store8(r8, 0, r0);
        r0
    }

    pending!(check_add_const => [LinuxSafe, XDP]);
    breaks!(
        check_add_const_3regs,
        check_add_const_3regs_2if,
        check_add_const_regsafe_off,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_may_goto_1.c:10` to `:79`, "may_goto 0", "batch 2 of
/// may_goto 0", "may_goto batch with offsets 2/1/0" and "may_goto batch
/// with offsets 2/0": `raw_tp` programs of `may_goto` with offset 0 around
/// `r0 = 1`, two of them on each side, three with offsets 2, 1 and 0 on each
/// side, and offsets 2 and 0 ahead of `r0 = 1; r0 = 2`, each jump landing
/// past the batch. `__success` with the `__xlated` forms that drop each
/// batch (four times): the kernel loads the four programs.
const _: () = {
    #[inline(never)]
    fn may_goto_simple(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        mut count: u64,
    ) -> u64 {
        'next1: {
            if may_goto(&mut count) {
                break 'next1;
            }
        }
        let r0: u64 = 1;
        'next2: {
            if may_goto(&mut count) {
                break 'next2;
            }
        }
        r0
    }

    #[inline(never)]
    fn may_goto_batch_0(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        mut count: u64,
    ) -> u64 {
        'next1: {
            if may_goto(&mut count) {
                break 'next1;
            }
        }
        'next2: {
            if may_goto(&mut count) {
                break 'next2;
            }
        }
        let r0: u64 = 1;
        'next3: {
            if may_goto(&mut count) {
                break 'next3;
            }
        }
        'next4: {
            if may_goto(&mut count) {
                break 'next4;
            }
        }
        r0
    }

    #[inline(never)]
    fn may_goto_batch_1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        mut count: u64,
    ) -> u64 {
        'batch1: {
            if may_goto(&mut count) {
                break 'batch1;
            }
            if may_goto(&mut count) {
                break 'batch1;
            }
            if may_goto(&mut count) {
                break 'batch1;
            }
        }
        let r0: u64 = 1;
        'batch2: {
            if may_goto(&mut count) {
                break 'batch2;
            }
            if may_goto(&mut count) {
                break 'batch2;
            }
            if may_goto(&mut count) {
                break 'batch2;
            }
        }
        r0
    }

    #[inline(never)]
    fn may_goto_batch_2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        mut count: u64,
    ) -> u64 {
        'insn3: {
            if may_goto(&mut count) {
                break 'insn3;
            }
            'next: {
                if may_goto(&mut count) {
                    break 'next;
                }
            }
            let _r0: u64 = 1;
        }
        let r0: u64 = 2;
        r0
    }

    holds!(
        may_goto_simple,
        may_goto_batch_0,
        may_goto_batch_1,
        may_goto_batch_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_may_goto_1.c:87`, "timed may_goto preserves R0-R5": a
/// `syscall` program sets `r0` to `r5` to `0x1111` to `0x6666` plus `r6 =
/// bpf_get_prandom_u32()`, loops on `may_goto` with offset +1 over `goto -2`
/// until the counter runs out, takes `r6` off each register and returns 0
/// where each holds its constant and 1 to 6 for the first that differs.
/// `__success __retval(0)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn timed_may_goto_preserves_regs(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u64,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let r6 = random;
        let mut r0: u64 = 0x1111;
        r0 = r0.wrapping_add(r6);
        let mut r1: u64 = 0x2222;
        r1 = r1.wrapping_add(r6);
        let mut r2: u64 = 0x3333;
        r2 = r2.wrapping_add(r6);
        let mut r3: u64 = 0x4444;
        r3 = r3.wrapping_add(r6);
        let mut r4: u64 = 0x5555;
        r4 = r4.wrapping_add(r6);
        let mut r5: u64 = 0x6666;
        r5 = r5.wrapping_add(r6);
        loop {
            if may_goto(&mut count) {
                break;
            }
        }
        r0 = r0.wrapping_sub(r6);
        r1 = r1.wrapping_sub(r6);
        r2 = r2.wrapping_sub(r6);
        r3 = r3.wrapping_sub(r6);
        r4 = r4.wrapping_sub(r6);
        r5 = r5.wrapping_sub(r6);
        if r0 != 0x1111 {
            return 1;
        }
        if r1 != 0x2222 {
            return 2;
        }
        if r2 != 0x3333 {
            return 3;
        }
        if r3 != 0x4444 {
            return 4;
        }
        if r4 != 0x5555 {
            return 5;
        }
        if r5 != 0x6666 {
            return 6;
        }
        0
    }

    pending!(timed_may_goto_preserves_regs => [LinuxSafe, XDP]);
};

/// `progs/verifier_may_goto_2.c:11`, "C code with may_goto 0": a `raw_tp`
/// program writes 0 into `tmp[i]` of its local `int tmp[3]`, then `gvar -
/// i`, then adds `tmp[i]` to the global `gvar`, each for `i < 3 && can_loop`,
/// and returns 0. `__success`: the kernel loads the program, the privileged
/// loader reading frame bytes a short loop leaves unwritten.
const _: () = {
    #[inline(never)]
    fn may_goto_c_code(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        gvar: &mut i32,
        mut count: u64,
    ) -> u64 {
        let mut tmp = core::mem::MaybeUninit::<[i32; 3]>::uninit();
        let tmp = tmp.as_mut_ptr().cast::<i32>();
        let mut i: i32 = 0;
        while i < 3 && !may_goto(&mut count) {
            // SAFETY: `tmp` names the 12 bytes of the local array.
            unsafe {
                tmp.wrapping_add(offset(u64::from(i.cast_unsigned())))
                    .write(0)
            };
            i = i.wrapping_add(1);
        }
        i = 0;
        while i < 3 && !may_goto(&mut count) {
            // SAFETY: `tmp` names the 12 bytes of the local array.
            unsafe {
                tmp.wrapping_add(offset(u64::from(i.cast_unsigned())))
                    .write((*gvar).wrapping_sub(i));
            }
            i = i.wrapping_add(1);
        }
        i = 0;
        while i < 3 && !may_goto(&mut count) {
            // SAFETY: `tmp` names the 12 bytes of the local array.
            let element = unsafe {
                tmp.wrapping_add(offset(u64::from(i.cast_unsigned())))
                    .read()
            };
            *gvar = (*gvar).wrapping_add(element);
            i = i.wrapping_add(1);
        }
        0
    }

    pending!(may_goto_c_code => [LinuxSafe, XDP]);
};

/// `verifier/bpf_loop_inline.c:31` to `:217`, "inline simple bpf_loop call",
/// "don't inline bpf_loop call, flags non-zero", "don't inline bpf_loop
/// call, callback non-constant", "bpf_loop_inline and a dead func" and
/// "bpf_loop_inline stack locations for loop vars": `tracepoint` programs
/// call `bpf_loop` with a local callback that returns 1: with the count 1 or
/// 2 by `bpf_jiffies64() == 777`; with the flags 0 or 1 by a first
/// `bpf_jiffies64()` past a no-op jump on a second; with the callback at
/// insn 16 or at insn 14 by `bpf_jiffies64() == 777`; past a load of a
/// second callback the program overwrites; and three times, with counts 1
/// and 2 past `*(u32 *)(r10 - 12) = 0x77` and with count 2 in a local
/// function past `*(u64 *)(r10 - 32) = 0x55`. `.result = ACCEPT` with
/// `F_NEEDS_JIT_ENABLED` and the instructions the inlining leaves
/// (`.expected_insns`, `.unexpected_insns`) (five times): the kernel loads
/// the five programs.
const _: () = {
    #[inline(never)]
    extern "C" fn callback_12(_i: u64, _ctx: *mut u8) -> i64 {
        1
    }

    #[inline(never)]
    fn inline_simple_bpf_loop_call(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        jiffies: u64,
    ) -> u64 {
        let r0 = jiffies;
        let r1: u64 = if r0 == 777 { 2 } else { 1 };
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), callback_12, r3, r4);
        0
    }

    #[inline(never)]
    extern "C" fn callback_16(_i: u64, _ctx: *mut u8) -> i64 {
        1
    }

    #[inline(never)]
    fn don_t_inline_bpf_loop_call_flags_non_zero(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        first: u64,
        second: u64,
    ) -> u64 {
        let r6 = first;
        let r7 = second;
        let r4: u64 = if r6 != 0 { 1 } else { 0 };
        'insn7: {
            if r7 != 0 {
                break 'insn7;
            }
        }
        let r1: u64 = 1;
        let r3 = ptr::null_mut();
        bpf_loop(u64::from(low32(r1)), callback_16, r3, r4);
        0
    }

    #[inline(never)]
    extern "C" fn callback_14(_i: u64, _ctx: *mut u8) -> i64 {
        1
    }

    #[inline(never)]
    fn don_t_inline_bpf_loop_call_callback_non_constant(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        jiffies: u64,
    ) -> u64 {
        let r0 = jiffies;
        let r1: u64 = 1;
        let r2: extern "C" fn(u64, *mut u8) -> i64 =
            if r0 == 777 { callback_16 } else { callback_14 };
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), r2, r3, r4);
        0
    }

    #[inline(never)]
    extern "C" fn callback_10(_i: u64, _ctx: *mut u8) -> i64 {
        1
    }

    #[inline(never)]
    fn bpf_loop_inline_and_a_dead_func(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let _r2: extern "C" fn(u64, *mut u8) -> i64 = callback_10;
        let r1: u64 = 1;
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), callback_12, r3, r4);
        0
    }

    #[inline(never)]
    extern "C" fn callback_25(_i: u64, _ctx: *mut u8) -> i64 {
        1
    }

    #[inline(never)]
    fn subprog_16() -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -32, 0x55);
        bpf_loop(2, callback_25, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn bpf_loop_inline_stack_locations_for_loop_vars(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 12];
        let r10 = frame.as_mut_ptr().wrapping_add(12);
        store32(r10, -12, 0x77);
        bpf_loop(1, callback_25, ptr::null_mut(), 0);
        bpf_loop(2, callback_25, ptr::null_mut(), 0);
        subprog_16();
        0
    }

    pending!(
        inline_simple_bpf_loop_call,
        don_t_inline_bpf_loop_call_flags_non_zero,
        don_t_inline_bpf_loop_call_callback_non_constant,
        bpf_loop_inline_and_a_dead_func,
        bpf_loop_inline_stack_locations_for_loop_vars,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/bpf_loop_inline.c:236`, "inline bpf_loop call in a big
/// program": `bpf_fill_big_prog_with_loop_1` of `test_verifier.c` fills
/// `getpagesize() - 25` (4071) instructions: `bpf_loop(1, callback, 0, 0)`
/// with the callback at insn 4069, which returns 0, then 4062 `r0 = 0` and
/// the exit. `.result = ACCEPT` with `F_NEEDS_JIT_ENABLED`: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    extern "C" fn callback_4069(_i: u64, _ctx: *mut u8) -> i64 {
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn inline_bpf_loop_call_in_a_big_program(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 1;
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), callback_4069, r3, r4);
        let mut r0: u64;
        rept!([0 1 1 1 1 0 1 1 1 1 1 1]
            r0 = 0;
        );
        r0
    }

    pending!(inline_bpf_loop_call_in_a_big_program => [LinuxSafe, XDP]);
};

/// `progs/find_vma.c:23` to `:68`, `handle_getpid` and `handle_pe`: a
/// `raw_tp/sys_enter` and a `perf_event` program take the current task,
/// return 0 where its `pid` differs from the global `target_pid`, and store
/// the answers of `bpf_find_vma(task, addr, check_vma, &data, 0)` and
/// `bpf_find_vma(task, 0, check_vma, &data, 0)` into the globals
/// `find_addr_ret` and `find_zero_ret`; `check_vma` copies the
/// `d_shortname.string` of the dentry of `vma->vm_file` into the global
/// `d_iname` (31 bytes) through `bpf_probe_read_kernel_str` where `vm_file`
/// stands non-null, and stores 1 into the global `found_vm_exec` where
/// `vm_flags & VM_EXEC` (`0x00000004`) stands nonzero, returning 0. The
/// fields stand at the offsets the loader relocates them to on x86-64:
/// `vm_flags` 32 and `vm_file` 88 of `struct vm_area_struct`, `f_path` 64
/// of `struct file`, `dentry` 8 of `struct path` and `d_shortname` 56 of
/// `struct dentry`, each load through them the probe load of a BTF pointer.
/// `prog_tests/find_vma.c` states `ASSERT_OK_PTR(find_vma__open_and_load())`:
/// the kernel loads both programs.
const _: () = {
    static mut D_INAME: [u8; 32] = [0; 32];
    static mut FOUND_VM_EXEC: u32 = 0;

    #[inline(never)]
    extern "C" fn check_vma(
        _task: *const u8,
        vma: *const u8,
        _data: *mut u8,
    ) -> i64 {
        let mut vm_file = 0_u64;
        bpf_probe_read_kernel(
            (&raw mut vm_file).cast(),
            8,
            vma.wrapping_add(88),
        );
        if vm_file != 0 {
            let file: *const u8 = ptr::with_exposed_provenance(offset(vm_file));
            let mut dentry = 0_u64;
            bpf_probe_read_kernel(
                (&raw mut dentry).cast(),
                8,
                file.wrapping_add(64 + 8),
            );
            let dentry: *const u8 =
                ptr::with_exposed_provenance(offset(dentry));
            bpf_probe_read_kernel_str(
                (&raw mut D_INAME).cast(),
                u64::from(32_u32 - 1),
                dentry.wrapping_add(56),
            );
        }
        let mut vm_flags = 0_u64;
        bpf_probe_read_kernel(
            (&raw mut vm_flags).cast(),
            8,
            vma.wrapping_add(32),
        );
        if vm_flags & 0x00000004 != 0 {
            let found_vm_exec = &raw mut FOUND_VM_EXEC;
            // SAFETY: `found_vm_exec` names the global `found_vm_exec` of the
            // program, which `check_vma` writes alone.
            unsafe { *found_vm_exec = 1 };
        }
        0
    }

    #[inline(never)]
    fn handle_getpid(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        target_pid: &i32,
        addr: &u64,
        find_addr_ret: &mut i32,
        find_zero_ret: &mut i32,
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        let mut data: i32 = 0;
        if task.pid != *target_pid {
            return 0;
        }
        *find_addr_ret = low32(
            bpf_find_vma(task, *addr, check_vma, (&raw mut data).cast(), 0)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        *find_zero_ret = low32(
            bpf_find_vma(task, 0, check_vma, (&raw mut data).cast(), 0)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    #[inline(never)]
    fn handle_pe(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        target_pid: &i32,
        addr: &u64,
        find_addr_ret: &mut i32,
        find_zero_ret: &mut i32,
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        let mut data: i32 = 0;
        if task.pid != *target_pid {
            return 0;
        }
        *find_addr_ret = low32(
            bpf_find_vma(task, *addr, check_vma, (&raw mut data).cast(), 0)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        *find_zero_ret = low32(
            bpf_find_vma(task, 0, check_vma, (&raw mut data).cast(), 0)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    pending!(handle_getpid, handle_pe => [LinuxSafe, XDP]);
};

/// `progs/find_vma_fail1.c:13` to `:29`, `handle_getpid`: the callback
/// `write_vma` of `bpf_find_vma(task, 0, write_vma, &data, 0)` stores
/// `0xffffffffff600000` into `vma->vm_start` (0), a field of the trusted
/// `struct vm_area_struct` the kernel admits loads alone through.
/// `prog_tests/find_vma.c` states
/// `ASSERT_ERR_PTR(find_vma_fail1__open_and_load())`: the kernel ends the
/// load.
const _: () = {
    #[inline(never)]
    extern "C" fn write_vma(
        _task: *const u8,
        _vma: *const u8,
        _data: *mut u8,
    ) -> i64 {
        let _vm_start: u64 = 0xffffffffff600000;
        ended();
        0
    }

    #[inline(never)]
    fn handle_getpid(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        let mut data: i32 = 0;
        bpf_find_vma(task, 0, write_vma, (&raw mut data).cast(), 0);
        0
    }

    breaks!(handle_getpid => [LinuxSafe, XDP]);
};

/// `progs/find_vma_fail2.c:12` to `:28`, `handle_getpid`: the callback
/// `write_task` of `bpf_find_vma(task, 0, write_task, &data, 0)` stores
/// null into `task->mm`, a field of the trusted task the kernel admits
/// loads alone through. `prog_tests/find_vma.c` states
/// `ASSERT_ERR_PTR(find_vma_fail2__open_and_load())`: the kernel ends the
/// load.
const _: () = {
    #[inline(never)]
    extern "C" fn write_task(
        _task: *const u8,
        _vma: *const u8,
        _data: *mut u8,
    ) -> i64 {
        ended();
        0
    }

    #[inline(never)]
    fn handle_getpid(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        let mut data: i32 = 0;
        bpf_find_vma(task, 0, write_task, (&raw mut data).cast(), 0);
        0
    }

    breaks!(handle_getpid => [LinuxSafe, XDP]);
};

/// `progs/for_each_map_elem_write_key.c:12` to `:24`, `test_map_key_write`:
/// a `raw_tp/sys_enter` program walks the 1-entry array `array_map` with
/// `check_array_elem`, which hands its `key`, the read-only key of the
/// element, to `bpf_get_current_comm` as 4 bytes of writable memory.
/// "write_map_key" of `prog_tests/for_each.c` states
/// `ASSERT_ERR_PTR(for_each_map_elem_write_key__open_and_load())`: the
/// kernel ends the load. The write into the key reads as [`ended`] at the
/// call.
const _: () = {
    static ARRAY_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);

    #[inline(never)]
    extern "C" fn check_array_elem(
        _map: *const BpfMap,
        _key: *const u8,
        _val: *mut u8,
        _data: *mut u8,
    ) -> i64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_map_key_write(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let array_map = &raw const ARRAY_MAP;
        bpf_for_each_map_elem(array_map, check_array_elem, ptr::null_mut(), 0);
        0
    }

    breaks!(test_map_key_write => [LinuxSafe, XDP]);
};

/// `progs/loop1.c:9`, `nested_loops`, and `progs/loop2.c:9`, `while_true`:
/// the `raw_tracepoint` programs read `PT_REGS_RC(ctx)` (`ax` at 80 of the
/// `struct pt_regs` the program casts its context to, inside the 96 bytes
/// of `MAX_BPF_FUNC_ARGS` slots the kernel admits) through a `volatile`
/// pointer at every step. `nested_loops` sums `i * m` over `j` below 300 and
/// `i` below `j`, `m` the register for an odd `j` and `j` otherwise, and
/// returns the `int` sum; `while_true` adds 3 for an odd register and 7
/// otherwise until the `int` passes 40, and returns it.
/// `prog_tests/bpf_verif_scale.c` states `ASSERT_OK(err, "expect_success")`
/// through `scale_test` for `verif_scale_loop1` and `verif_scale_loop2`: the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn nested_loops(
        context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ctx = core::ptr::from_ref(context).cast::<u8>();
        let mut sum: i32 = 0;
        for j in 0..300_i32 {
            for i in 0..j {
                let m = if j & 1 != 0 {
                    low32(load64(ctx, 80)).cast_signed()
                } else {
                    j
                };
                sum = sum.wrapping_add(i.wrapping_mul(m));
            }
        }
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn while_true(
        context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ctx = core::ptr::from_ref(context).cast::<u8>();
        let mut i: i32 = 0;
        loop {
            if load64(ctx, 80) & 1 != 0 {
                i += 3;
            } else {
                i += 7;
            }
            if i > 40 {
                break;
            }
        }
        u64::from(i.cast_unsigned())
    }

    holds!(nested_loops => [LinuxSafe, XDP]);
    pending!(while_true => [LinuxSafe, XDP]);
};

/// `progs/loop3.c:9`, `while_true`: the `raw_tracepoint` program adds
/// `PT_REGS_RC(ctx)` (`ax` at 80) to the `volatile __u64` frame `sum` while
/// the `volatile __u64` frame counter `i`, stepped by one, stays below
/// `0x100000000ULL`, and returns `sum`; the loop takes `2^32` steps, past the
/// one million instructions the kernel walks (`BPF program is too large.
/// Processed 1000001 insn`). `prog_tests/bpf_verif_scale.c` states
/// `ASSERT_ERR(err, "expect_error")` through `scale_test` for
/// `verif_scale_loop3_fail`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn while_true(
        context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ctx = core::ptr::from_ref(context).cast::<u8>();
        let mut i: u64 = 0;
        let mut sum: u64 = 0;
        loop {
            i += 1;
            sum = sum.wrapping_add(load64(ctx, 80));
            if i >= 0x100000000 {
                break;
            }
        }
        sum
    }

    breaks!(while_true => [LinuxSafe, XDP]);
};

/// `progs/loop4.c:9`, `combinations`, and `progs/loop5.c:9`, `while_true`:
/// the programs, which `scale_test` loads as `BPF_PROG_TYPE_SCHED_CLS`,
/// read `skb->len` (0 of `struct __sk_buff`) through a `volatile` pointer at
/// every step; `combinations` ors `1 << i` into the `int` `ret` for each `i`
/// below 20 where the length stands nonzero (`__pragma_loop_no_unroll`) and
/// returns it; `while_true` adds 3 for a nonzero length and 7 otherwise
/// until the `int` reaches 9, 10, 13 or 14, and returns it.
/// `prog_tests/bpf_verif_scale.c` states `ASSERT_OK(err, "expect_success")`
/// for `verif_scale_loop4` and `verif_scale_loop5`: the kernel loads both
/// programs.
const _: () = {
    #[inline(never)]
    fn combinations(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let skb = core::ptr::from_ref(context).cast::<u8>();
        let mut ret: i32 = 0;
        for i in 0..20 {
            if load32(skb, 0) != 0 {
                ret |= 1 << i;
            }
        }
        u64::from(ret.cast_unsigned())
    }

    #[inline(never)]
    fn while_true(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let skb = core::ptr::from_ref(context).cast::<u8>();
        let mut i: i32 = 0;
        loop {
            if load32(skb, 0) != 0 {
                i += 3;
            } else {
                i += 7;
            }
            if i == 9 {
                break;
            }
            if i == 10 {
                break;
            }
            if i == 13 {
                break;
            }
            if i == 14 {
                break;
            }
        }
        u64::from(i.cast_unsigned())
    }

    pending!(while_true, combinations => [LinuxSafe, XDP]);
};

/// `progs/loop6.c:39`, `trace_virtqueue_add_sgs`: the `kprobe` program of
/// `virtqueue_add_sgs` returns 0 where the global `run_once` stands nonzero;
/// for each `i` below `VIRTIO_MAX_SGS` (6) and below `out_sgs` (`regs->dx`
/// at 96), then below `in_sgs` (`regs->cx` at 88), it loads the
/// `struct scatterlist *` at `sgs + i` (`sgs` at `regs->si`, 104) through
/// `bpf_probe_read_kernel` (`get_sgp`) and walks the list while the pointer
/// stands non-null and `n` below `SG_MAX` (10), adding the `length` (12 of
/// the 32-byte `struct scatterlist`, `BPF_CORE_READ`) to `length1` or
/// `length2`; `__sg_next` copies the entry, answers null where its
/// `page_link` (0) carries `SG_END` (2), steps to the next entry and follows
/// its `page_link & ~3` where it carries `SG_CHAIN` (1). It sets `run_once`,
/// stores `length2 - length1` into the `int` global `result` and returns 0.
/// `prog_tests/bpf_verif_scale.c` states `ASSERT_OK(err, "expect_success")`
/// for `verif_scale_loop6`: the kernel loads the program.
const _: () = {
    #[inline(always)]
    fn sg_next(sgp: *const u8) -> *const u8 {
        let mut sg = MaybeUninit::<[u8; 32]>::uninit();
        bpf_probe_read_kernel(sg.as_mut_ptr().cast(), 32, sgp);
        if load64(sg.as_ptr().cast(), 0) & 0x02 != 0 {
            return ptr::null();
        }
        let mut sgp = sgp.wrapping_add(32);
        bpf_probe_read_kernel(sg.as_mut_ptr().cast(), 32, sgp);
        let page_link = load64(sg.as_ptr().cast(), 0);
        if page_link & 0x01 != 0 {
            sgp = ptr::with_exposed_provenance(offset(page_link & !0x03));
        }
        sgp
    }

    #[inline(always)]
    fn get_sgp(sgs: *const u8, i: u32) -> *const u8 {
        let mut sgp = 0_u64;
        bpf_probe_read_kernel(
            (&raw mut sgp).cast(),
            8,
            sgs.wrapping_add(8 * offset(u64::from(i))),
        );
        ptr::with_exposed_provenance(offset(sgp))
    }

    #[inline(always)]
    fn length(sgp: *const u8) -> u32 {
        let mut len = 0_u32;
        bpf_probe_read_kernel((&raw mut len).cast(), 4, sgp.wrapping_add(12));
        len
    }

    #[inline(never)]
    fn trace_virtqueue_add_sgs(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        run_once: &mut i32,
        result: &mut i32,
    ) -> u64 {
        let regs = core::ptr::from_ref(context).cast::<u8>();
        let sgs: *const u8 =
            ptr::with_exposed_provenance(offset(load64(regs, 104)));
        let out_sgs = low32(load64(regs, 96));
        let in_sgs = low32(load64(regs, 88));
        let mut length1: u64 = 0;
        let mut length2: u64 = 0;
        if *run_once != 0 {
            return 0;
        }
        let mut i: u32 = 0;
        while i < 6 && i < out_sgs {
            let mut n: u32 = 0;
            let mut sgp = get_sgp(sgs, i);
            while !sgp.is_null() && n < 10 {
                length1 = length1.wrapping_add(u64::from(length(sgp)));
                n += 1;
                sgp = sg_next(sgp);
            }
            i += 1;
        }
        let mut i: u32 = 0;
        while i < 6 && i < in_sgs {
            let mut n: u32 = 0;
            let mut sgp = get_sgp(sgs, i);
            while !sgp.is_null() && n < 10 {
                length2 = length2.wrapping_add(u64::from(length(sgp)));
                n += 1;
                sgp = sg_next(sgp);
            }
            i += 1;
        }
        *run_once = 1;
        *result = low32(length2.wrapping_sub(length1)).cast_signed();
        0
    }

    pending!(trace_virtqueue_add_sgs => [LinuxSafe, XDP]);
};

/// `progs/test_sysctl_loop1.c:23` and `progs/test_sysctl_loop2.c:23`,
/// `sysctl_tcp_mem` of each: the `cgroup/sysctl` program returns 0 where
/// `ctx->write` (0) holds a write or where `is_tcp_mem` (an
/// `__always_inline` function in the first, `noinline` in the second) finds
/// the name `bpf_sysctl_get_name` writes into the zeroed frame `char
/// name[sizeof(tcp_mem_name)]` (59 and 79 bytes) other than the `.rodata`
/// string `tcp_mem_name`, compared byte by byte under
/// `__pragma_loop_no_unroll`; then it returns 0 where
/// `bpf_sysctl_get_current_value` answers below 0 or at `MAX_VALUE_STR_LEN`
/// (`TCP_MEM_LOOPS * 7`: 196 and 140) and above, runs
/// `bpf_strtoul(value + off, MAX_ULONG_STR_LEN, 0, tcp_mem + i)`
/// (`MAX_ULONG_STR_LEN` 7) for each `i` below `TCP_MEM_LOOPS` (28 and 20),
/// returning 0 where an answer lies at 0 and below or past 7 and adding
/// `ret & 7` to `off`, and returns `tcp_mem[0] < tcp_mem[1] && tcp_mem[1] <
/// tcp_mem[2]`. `prog_tests/bpf_verif_scale.c` states `ASSERT_OK(err,
/// "expect_success")` for `verif_scale_sysctl_loop1` and
/// `verif_scale_sysctl_loop2`: the kernel loads both programs.
const _: () = {
    const TCP_MEM_NAME: [u8; 59] =
        *b"net/ipv4/tcp_mem/very_very_very_very_long_pointless_string\0";

    #[inline(always)]
    fn is_tcp_mem(
        ctx: *const BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL, BPF_CGROUP_SYSCTL>,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let mut name = [0_u8; 59];
        let ret = low32(bpf_sysctl_get_name(ctx, name.as_mut_ptr(), 59, 0))
            .cast_signed();
        if ret < 0 || ret != 59 - 1 {
            return 0;
        }
        let mut i: u8 = 0;
        while usize::from(i) < TCP_MEM_NAME.len() {
            if name[usize::from(i)] != TCP_MEM_NAME[usize::from(i)] {
                return 0;
            }
            i = i.wrapping_add(1);
        }
        1
    }

    #[inline(never)]
    fn sysctl_tcp_mem(
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL, BPF_CGROUP_SYSCTL>,
    ) -> u64 {
        let ctx = core::ptr::from_ref(context).cast::<u8>();
        let mut tcp_mem = [0_u64; 28];
        let mut value = MaybeUninit::<[u8; 196]>::uninit();
        let mut off: u8 = 0;
        if load32(ctx, 0) != 0 {
            return bounded(0, 0, 1);
        }
        if is_tcp_mem(ctx.cast()) == 0 {
            return bounded(0, 0, 1);
        }
        let mut ret = low32(
            bpf_sysctl_get_current_value(ctx, value.as_mut_ptr().cast(), 196)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        if ret < 0 || ret >= 196 {
            return bounded(0, 0, 1);
        }
        let mut i: u8 = 0;
        while usize::from(i) < tcp_mem.len() {
            ret = low32(
                bpf_strtoul(
                    value.as_ptr().cast::<u8>().wrapping_add(usize::from(off)),
                    7,
                    0,
                    tcp_mem.as_mut_ptr().wrapping_add(usize::from(i)),
                )
                .cast_signed()
                .cast_unsigned(),
            )
            .cast_signed();
            if ret <= 0 || ret > 7 {
                return bounded(0, 0, 1);
            }
            off = off.wrapping_add(low8(u64::from((ret & 7).cast_unsigned())));
            i = i.wrapping_add(1);
        }
        bounded(
            u64::from(tcp_mem[0] < tcp_mem[1] && tcp_mem[1] < tcp_mem[2]),
            0,
            1,
        )
    }

    pending!(sysctl_tcp_mem => [LinuxSafe, XDP]);
};

/// `progs/test_verif_scale1.c:8`, `progs/test_verif_scale2.c:8` and
/// `progs/test_verif_scale3.c:8`, `balancer_ingress` of each: the `tc`
/// program runs 90 copies of the step `C` (`C30;C30;C30;`), each taking
/// `ptr = data + i`, leaving the copy where `ptr + nh_off` passes
/// `data_end`, and otherwise storing `jhash(ptr, nh_off, ctx->cb[0] + i++)`
/// into `ctx->tc_index` (44 of `struct __sk_buff`, `cb[0]` at 48), and
/// returns 0. `nh_off` is 14, 14 and 32, and `jhash` of `test_jhash.h` is
/// a `noinline` local function in the first and third objects and
/// `__always_inline` in the second: it seeds `a`, `b` and `c` with
/// `JHASH_INITVAL` (`0xdeadbeef`) plus the length and `initval`, mixes three
/// `volatile u32` loads per 12 bytes while the length passes 12
/// (`__jhash_mix`, rotations by 4, 6, 8, 16, 19 and 4), adds the trailing
/// bytes through the falling cases of its `switch` and runs `__jhash_final`
/// (rotations by 14, 11, 25, 16, 4, 14 and 24) where any byte remains,
/// returning `c`. `prog_tests/bpf_verif_scale.c` states `ASSERT_OK(err,
/// "expect_success")` for `verif_scale1`, `verif_scale2` and
/// `verif_scale3`: the kernel loads the three programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro verif_scale([$($inline:tt)*] $nh_off:literal) {
        const _: () = {
            #[inline(always)]
            fn mix(a: &mut u32, b: &mut u32, c: &mut u32) {
                *a = a.wrapping_sub(*c);
                *a ^= c.rotate_left(4);
                *c = c.wrapping_add(*b);
                *b = b.wrapping_sub(*a);
                *b ^= a.rotate_left(6);
                *a = a.wrapping_add(*c);
                *c = c.wrapping_sub(*b);
                *c ^= b.rotate_left(8);
                *b = b.wrapping_add(*a);
                *a = a.wrapping_sub(*c);
                *a ^= c.rotate_left(16);
                *c = c.wrapping_add(*b);
                *b = b.wrapping_sub(*a);
                *b ^= a.rotate_left(19);
                *a = a.wrapping_add(*c);
                *c = c.wrapping_sub(*b);
                *c ^= b.rotate_left(4);
                *b = b.wrapping_add(*a);
            }

            #[inline(always)]
            fn last(a: &mut u32, b: &mut u32, c: &mut u32) {
                *c ^= *b;
                *c = c.wrapping_sub(b.rotate_left(14));
                *a ^= *c;
                *a = a.wrapping_sub(c.rotate_left(11));
                *b ^= *a;
                *b = b.wrapping_sub(a.rotate_left(25));
                *c ^= *b;
                *c = c.wrapping_sub(b.rotate_left(16));
                *a ^= *c;
                *a = a.wrapping_sub(c.rotate_left(4));
                *b ^= *a;
                *b = b.wrapping_sub(a.rotate_left(14));
                *c ^= *b;
                *c = c.wrapping_sub(b.rotate_left(24));
            }

            #[$($inline)*]
            fn jhash(key: *const u8, length: u32, initval: u32) -> u32 {
                let mut length = length;
                let mut a = 0xdeadbeef_u32.wrapping_add(length).wrapping_add(initval);
                let mut b = a;
                let mut c = a;
                let mut k = key;
                while length > 12 {
                    a = a.wrapping_add(low32(load32(k, 0)));
                    b = b.wrapping_add(low32(load32(k, 4)));
                    c = c.wrapping_add(low32(load32(k, 8)));
                    mix(&mut a, &mut b, &mut c);
                    length -= 12;
                    k = k.wrapping_add(12);
                }
                if length == 0 {
                    return c;
                }
                if length >= 12 {
                    c = c.wrapping_add(low32(load8(k, 11)) << 24);
                }
                if length >= 11 {
                    c = c.wrapping_add(low32(load8(k, 10)) << 16);
                }
                if length >= 10 {
                    c = c.wrapping_add(low32(load8(k, 9)) << 8);
                }
                if length >= 9 {
                    c = c.wrapping_add(low32(load8(k, 8)));
                }
                if length >= 8 {
                    b = b.wrapping_add(low32(load8(k, 7)) << 24);
                }
                if length >= 7 {
                    b = b.wrapping_add(low32(load8(k, 6)) << 16);
                }
                if length >= 6 {
                    b = b.wrapping_add(low32(load8(k, 5)) << 8);
                }
                if length >= 5 {
                    b = b.wrapping_add(low32(load8(k, 4)));
                }
                if length >= 4 {
                    a = a.wrapping_add(low32(load8(k, 3)) << 24);
                }
                if length >= 3 {
                    a = a.wrapping_add(low32(load8(k, 2)) << 16);
                }
                if length >= 2 {
                    a = a.wrapping_add(low32(load8(k, 1)) << 8);
                }
                a = a.wrapping_add(low32(load8(k, 0)));
                c ^= a;
                last(&mut a, &mut b, &mut c);
                c
            }

            #[inline(never)]
            #[allow(unused_assignments)]
            fn balancer_ingress(context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>, packet: &[u8]) -> u64 {
                let ctx = core::ptr::from_mut(context).cast::<u8>();
                let packet = packet.as_ptr_range();
                let data_end = packet.end;
                let data = packet.start;
                let nh_off: u32 = $nh_off;
                let mut i: i32 = 0;
                rept!([0 1 0 1 1 0 1] 'c: {
                    let ptr = data.wrapping_add(offset(u64::from(i.cast_unsigned())));
                    if ptr.wrapping_add(offset(u64::from(nh_off))) > data_end {
                        break 'c;
                    }
                    let initval = low32(load32(ctx, 48)).wrapping_add(i.cast_unsigned());
                    i += 1;
                    store32(ctx, 44, u64::from(jhash(ptr, nh_off, initval)));
                });
                0
            }

            pending!(balancer_ingress => [LinuxSafe, XDP]);
        };
    }

    verif_scale!([inline(never)] 14);
    verif_scale!([inline(always)] 14);
    verif_scale!([inline(never)] 32);
};

/// `progs/bpf_loop.c:44` to `:167`, `test_prog`, `prog_null_ctx`,
/// `prog_invalid_flags`, `prog_nested_calls`, `prog_non_constant_callback`
/// and `stack_check`: each `fentry` program of `sys_nanosleep` returns 0
/// where the upper half of `bpf_get_current_pid_tgid()` differs from the
/// global `pid`. `test_prog` runs `bpf_loop(nr_loops, callback, &data, 0)`
/// over the zeroed frame `struct callback_ctx` (`int output`), whose
/// callback returns 1 at `index >= stop_index` and adds `index` to `output`
/// otherwise, and stores the answer into `nr_loops_returned` and `err` or
/// `output` into `g_output`; `prog_null_ctx` runs `empty_callback` with a
/// null context; `prog_invalid_flags` stores the answer of the flags 1 into
/// `err`; `prog_nested_calls` nests `nested_callback1` and
/// `nested_callback2`, each running `bpf_loop(nested_callback_nr_loops, ...)`
/// and the inner one adding the answers of `callback` to
/// `nr_loops_returned`; `prog_non_constant_callback` hands
/// `callback_set_0f` or `callback_set_f0` (each storing `0x0F` or `0xF0`
/// into `g_output`) as the global `callback_selector` picks; `stack_check`
/// reads the keys 7 to 12 of the hash map `map1` (-1 at a null answer),
/// runs `stack_check_outer_callback`, which does the same for the keys 1 to
/// 6 around a `bpf_loop` of `stack_check_inner_callback`, and writes each
/// value plus 1 back. Each program returns 0. `prog_tests/bpf_loop.c`
/// states `ASSERT_OK_PTR(skel, "bpf_loop__open_and_load")`: the kernel loads
/// the six programs.
const _: () = {
    static MAP1: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 32, 0);
    static mut NESTED_CALLBACK_NR_LOOPS: u32 = 0;
    static mut STOP_INDEX: u32 = u32::MAX;
    static mut NR_LOOPS_RETURNED: i32 = 0;
    static mut G_OUTPUT: i32 = 0;

    #[inline(never)]
    extern "C" fn callback(index: u64, data: *mut u8) -> i64 {
        // SAFETY: `stop_index` names the global `stop_index` of the program,
        // which the program reads alone.
        if low32(index) >= unsafe { *(&raw const STOP_INDEX) } {
            return 1;
        }
        store32(
            data,
            0,
            load32(data, 0).wrapping_add(u64::from(low32(index))),
        );
        0
    }

    #[inline(never)]
    extern "C" fn empty_callback(_index: u64, _data: *mut u8) -> i64 {
        0
    }

    #[inline(never)]
    extern "C" fn nested_callback2(_index: u64, data: *mut u8) -> i64 {
        // SAFETY: the globals of the program, which its callbacks reach
        // with no parameter.
        unsafe {
            let returned = bpf_loop(
                u64::from(*(&raw const NESTED_CALLBACK_NR_LOOPS)),
                callback,
                data,
                0,
            )
            .cast_signed();
            *(&raw mut NR_LOOPS_RETURNED) = (*(&raw const NR_LOOPS_RETURNED))
                .wrapping_add(low32(returned.cast_unsigned()).cast_signed());
        }
        0
    }

    #[inline(never)]
    extern "C" fn nested_callback1(_index: u64, data: *mut u8) -> i64 {
        // SAFETY: the global `nested_callback_nr_loops`, read alone.
        bpf_loop(
            u64::from(unsafe { *(&raw const NESTED_CALLBACK_NR_LOOPS) }),
            nested_callback2,
            data,
            0,
        );
        0
    }

    #[inline(never)]
    extern "C" fn callback_set_f0(_i: u64, _ctx: *mut u8) -> i64 {
        // SAFETY: the global `g_output`, written alone here.
        unsafe { *(&raw mut G_OUTPUT) = 0xF0 };
        0
    }

    #[inline(never)]
    extern "C" fn callback_set_0f(_i: u64, _ctx: *mut u8) -> i64 {
        // SAFETY: the global `g_output`, written alone here.
        unsafe { *(&raw mut G_OUTPUT) = 0x0F };
        0
    }

    #[inline(never)]
    extern "C" fn stack_check_inner_callback(_i: u64, _ctx: *mut u8) -> i64 {
        0
    }

    #[inline(never)]
    fn map1_lookup_elem(key: i32) -> i32 {
        let val = bpf_map_lookup_elem(&raw const MAP1, (&raw const key).cast());
        if val.is_null() {
            -1
        } else {
            low32(load32(val, 0)).cast_signed()
        }
    }

    #[inline(never)]
    fn map1_update_elem(key: i32, val: i32) {
        bpf_map_update_elem(
            &raw const MAP1,
            (&raw const key).cast(),
            (&raw const val).cast(),
            0,
        );
    }

    #[inline(never)]
    extern "C" fn stack_check_outer_callback(_i: u64, _ctx: *mut u8) -> i64 {
        let a = map1_lookup_elem(1);
        let b = map1_lookup_elem(2);
        let c = map1_lookup_elem(3);
        let d = map1_lookup_elem(4);
        let e = map1_lookup_elem(5);
        let f = map1_lookup_elem(6);
        bpf_loop(1, stack_check_inner_callback, ptr::null_mut(), 0);
        map1_update_elem(1, a.wrapping_add(1));
        map1_update_elem(2, b.wrapping_add(1));
        map1_update_elem(3, c.wrapping_add(1));
        map1_update_elem(4, d.wrapping_add(1));
        map1_update_elem(5, e.wrapping_add(1));
        map1_update_elem(6, f.wrapping_add(1));
        0
    }

    #[inline(never)]
    fn test_prog(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &i32,
        nr_loops: &u32,
        err: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        let mut data = [0_u8; 4];
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        let returned = low32(bpf_loop(
            u64::from(*nr_loops),
            callback,
            data.as_mut_ptr(),
            0,
        ))
        .cast_signed();
        // SAFETY: the globals `nr_loops_returned` and `g_output` of the
        // program.
        unsafe {
            *(&raw mut NR_LOOPS_RETURNED) = returned;
            if returned < 0 {
                *err = returned;
            } else {
                *(&raw mut G_OUTPUT) = i32::from_le_bytes(data);
            }
        }
        0
    }

    #[inline(never)]
    fn prog_null_ctx(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &i32,
        nr_loops: &u32,
        pid_tgid: u64,
    ) -> u64 {
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        let returned =
            bpf_loop(u64::from(*nr_loops), empty_callback, ptr::null_mut(), 0)
                .cast_signed();
        // SAFETY: the global `nr_loops_returned` of the program.
        unsafe {
            *(&raw mut NR_LOOPS_RETURNED) =
                low32(returned.cast_unsigned()).cast_signed();
        }
        0
    }

    #[inline(never)]
    fn prog_invalid_flags(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &i32,
        nr_loops: &u32,
        err: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        let mut data = [0_u8; 4];
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        *err = low32(bpf_loop(
            u64::from(*nr_loops),
            callback,
            data.as_mut_ptr(),
            1,
        ))
        .cast_signed();
        0
    }

    #[inline(never)]
    fn prog_nested_calls(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &i32,
        nr_loops: &u32,
        pid_tgid: u64,
    ) -> u64 {
        let mut data = [0_u8; 4];
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        // SAFETY: the globals `nr_loops_returned` and `g_output` of the
        // program.
        unsafe { *(&raw mut NR_LOOPS_RETURNED) = 0 };
        bpf_loop(u64::from(*nr_loops), nested_callback1, data.as_mut_ptr(), 0);
        // SAFETY: the global `g_output` of the program.
        unsafe { *(&raw mut G_OUTPUT) = i32::from_le_bytes(data) };
        0
    }

    #[inline(never)]
    fn prog_non_constant_callback(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &i32,
        callback_selector: &i32,
        pid_tgid: u64,
    ) -> u64 {
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        // SAFETY: the global `g_output` of the program.
        unsafe { *(&raw mut G_OUTPUT) = 0 };
        let callback: extern "C" fn(u64, *mut u8) -> i64 =
            if *callback_selector == 0x0F {
                callback_set_0f
            } else {
                callback_set_f0
            };
        bpf_loop(1, callback, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn stack_check(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        let a = map1_lookup_elem(7);
        let b = map1_lookup_elem(8);
        let c = map1_lookup_elem(9);
        let d = map1_lookup_elem(10);
        let e = map1_lookup_elem(11);
        let f = map1_lookup_elem(12);
        bpf_loop(1, stack_check_outer_callback, ptr::null_mut(), 0);
        map1_update_elem(7, a.wrapping_add(1));
        map1_update_elem(8, b.wrapping_add(1));
        map1_update_elem(9, c.wrapping_add(1));
        map1_update_elem(10, d.wrapping_add(1));
        map1_update_elem(11, e.wrapping_add(1));
        map1_update_elem(12, f.wrapping_add(1));
        0
    }

    pending!(
        test_prog,
        prog_null_ctx,
        prog_invalid_flags,
        prog_nested_calls,
        prog_non_constant_callback,
        stack_check,
        => [LinuxSafe, XDP]
    );
};

const _: () = {
    const TCP_MEM_NAME: [u8; 79] = *b"net/ipv4/tcp_mem/\
        very_very_very_very_long_pointless_string_to_stress_byte_loop\0";

    #[inline(never)]
    fn is_tcp_mem(
        ctx: *const BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL, BPF_CGROUP_SYSCTL>,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let mut name = [0_u8; 79];
        let ret = low32(bpf_sysctl_get_name(ctx, name.as_mut_ptr(), 79, 0))
            .cast_signed();
        if ret < 0 || ret != 79 - 1 {
            return 0;
        }
        let mut i: u8 = 0;
        while usize::from(i) < TCP_MEM_NAME.len() {
            if name[usize::from(i)] != TCP_MEM_NAME[usize::from(i)] {
                return 0;
            }
            i = i.wrapping_add(1);
        }
        1
    }

    #[inline(never)]
    fn sysctl_tcp_mem(
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL, BPF_CGROUP_SYSCTL>,
    ) -> u64 {
        let ctx = core::ptr::from_ref(context).cast::<u8>();
        let mut tcp_mem = [0_u64; 20];
        let mut value = MaybeUninit::<[u8; 140]>::uninit();
        let mut off: u8 = 0;
        if load32(ctx, 0) != 0 {
            return bounded(0, 0, 1);
        }
        if is_tcp_mem(ctx.cast()) == 0 {
            return bounded(0, 0, 1);
        }
        let mut ret = low32(
            bpf_sysctl_get_current_value(ctx, value.as_mut_ptr().cast(), 140)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        if ret < 0 || ret >= 140 {
            return bounded(0, 0, 1);
        }
        let mut i: u8 = 0;
        while usize::from(i) < tcp_mem.len() {
            ret = low32(
                bpf_strtoul(
                    value.as_ptr().cast::<u8>().wrapping_add(usize::from(off)),
                    7,
                    0,
                    tcp_mem.as_mut_ptr().wrapping_add(usize::from(i)),
                )
                .cast_signed()
                .cast_unsigned(),
            )
            .cast_signed();
            if ret <= 0 || ret > 7 {
                return bounded(0, 0, 1);
            }
            off = off.wrapping_add(low8(u64::from((ret & 7).cast_unsigned())));
            i = i.wrapping_add(1);
        }
        bounded(
            u64::from(tcp_mem[0] < tcp_mem[1] && tcp_mem[1] < tcp_mem[2]),
            0,
            1,
        )
    }

    pending!(sysctl_tcp_mem => [LinuxSafe, XDP]);
};

/// `progs/for_each_array_map_elem.c:8` to `:73`, `test_pkt_access` (`tc`):
/// it walks `arraymap` (3 `__u64` values) with `check_array_elem`, which
/// adds each value into `data.output` (`struct callback_ctx`) and returns 1
/// at the key 1, skips the walk with `unused_subprog` where the `.rodata`
/// `bypass_unused` reads 1, stores the sum into `arraymap_output`, and
/// walks `percpu_map` with `check_percpu_elem`, which stores the processor
/// number and the value into `cpu` and `percpu_val`.
/// `prog_tests/for_each.c` states `ASSERT_OK_PTR(skel,
/// "for_each_array_map_elem__open_and_load")`: the kernel loads the
/// program.
const _: () = {
    static ARRAYMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 3, 0);
    static PERCPU_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1, 0);

    const BYPASS_UNUSED: i32 = 1;

    static mut CPU: u32 = 0;
    static mut PERCPU_VAL: u64 = 0;

    #[inline(never)]
    extern "C" fn unused_subprog(
        _map: *const BpfMap,
        _key: *const u8,
        _val: *mut u8,
        data: *mut u8,
    ) -> i64 {
        store32(data, 0, 0);
        1
    }

    #[inline(never)]
    extern "C" fn check_array_elem(
        _map: *const BpfMap,
        key: *const u8,
        val: *mut u8,
        data: *mut u8,
    ) -> i64 {
        let output =
            i64::from(low32(load32(data, 0)).cast_signed()).cast_unsigned();
        store32(
            data,
            0,
            u64::from(low32(output.wrapping_add(load64(val, 0)))),
        );
        if load32(key, 0) == 1 {
            return 1;
        }
        0
    }

    #[inline(never)]
    extern "C" fn check_percpu_elem(
        _map: *const BpfMap,
        _key: *const u8,
        val: *mut u8,
        _data: *mut u8,
    ) -> i64 {
        // SAFETY: the callbacks alone write the two globals.
        unsafe {
            *(&raw mut CPU) = low32(bpf_get_smp_processor_id());
            *(&raw mut PERCPU_VAL) = load64(val, 0);
        }
        0
    }

    #[inline(never)]
    fn test_pkt_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        _skb: *const u8,
        arraymap_output: &mut u32,
    ) -> u64 {
        let arraymap = &raw const ARRAYMAP;
        let percpu_map = &raw const PERCPU_MAP;
        let mut data: i32 = 0;
        bpf_for_each_map_elem(
            arraymap,
            check_array_elem,
            (&raw mut data).cast(),
            0,
        );
        if BYPASS_UNUSED == 0 {
            bpf_for_each_map_elem(
                arraymap,
                unused_subprog,
                (&raw mut data).cast(),
                0,
            );
        }
        *arraymap_output = data.cast_unsigned();
        bpf_for_each_map_elem(
            percpu_map,
            check_percpu_elem,
            ptr::null_mut(),
            0,
        );
        0
    }

    pending!(test_pkt_access => [LinuxSafe, XDP]);
};

/// `progs/for_each_hash_map_elem.c:8` to `:95`, `test_pkt_access` (`tc`):
/// `struct callback_ctx` (`ctx` at 0, `input` at 8, `output` at 12) holds
/// the context, 10 and 0; `check_hash_elem` stores 3 into `output` where
/// `skb->len` reads 10000 and the key and value read 10, 4 otherwise, and,
/// for a null `ctx`, stores `input` and deletes the key. The program stores
/// the count `bpf_for_each_map_elem` answers over `hashmap` into
/// `hashmap_elems` and `output` into `hashmap_output`, and walks
/// `percpu_map` with `check_percpu_elem`, which counts its calls, stores
/// the processor number, the key and the value, and walks `hashmap` with a
/// frame `struct callback_ctx` of a null `ctx` and `input` 100, storing its
/// `output` into `percpu_output`. `prog_tests/for_each.c` states
/// `ASSERT_OK_PTR(skel, "for_each_hash_map_elem__open_and_load")`: the
/// kernel loads the program.
const _: () = {
    static PERCPU_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_HASH, 4, 8, 1, 0);

    #[repr(C)]
    struct CallbackCtx {
        ctx: *const u8,
        input: i32,
        output: i32,
    }

    static HASHMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 3, 0);
    static mut CPU: u32 = 0;
    static mut PERCPU_CALLED: u32 = 0;
    static mut PERCPU_KEY: u32 = 0;
    static mut PERCPU_VAL: u64 = 0;
    static mut PERCPU_OUTPUT: i32 = 0;

    #[inline(never)]
    extern "C" fn check_hash_elem(
        map: *const BpfMap,
        key: *const u8,
        val: *mut u8,
        data: *mut u8,
    ) -> i64 {
        let data = data.cast::<CallbackCtx>();
        // SAFETY: `data` names the `struct callback_ctx` of the frame that
        // walks the map.
        unsafe {
            let skb = (*data).ctx;
            if !skb.is_null() {
                let k = low32(load32(key, 0));
                let v = load64(val, 0);
                if load32(skb, 0) == 10000 && k == 10 && v == 10 {
                    (*data).output = 3;
                } else {
                    (*data).output = 4;
                }
            } else {
                (*data).output = (*data).input;
                bpf_map_delete_elem(map, key);
            }
        }
        0
    }

    #[inline(never)]
    extern "C" fn check_percpu_elem(
        _map: *const BpfMap,
        key: *const u8,
        val: *mut u8,
        _unused: *mut u8,
    ) -> i64 {
        let mut data = CallbackCtx {
            ctx: ptr::null(),
            input: 100,
            output: 0,
        };
        // SAFETY: the callbacks alone write the globals.
        unsafe {
            *(&raw mut PERCPU_CALLED) =
                (*(&raw const PERCPU_CALLED)).wrapping_add(1);
            *(&raw mut CPU) = low32(bpf_get_smp_processor_id());
            *(&raw mut PERCPU_KEY) = low32(load32(key, 0));
            *(&raw mut PERCPU_VAL) = load64(val, 0);
        }
        bpf_for_each_map_elem(
            &raw const HASHMAP,
            check_hash_elem,
            (&raw mut data).cast(),
            0,
        );
        // SAFETY: the callbacks alone write the globals.
        unsafe { *(&raw mut PERCPU_OUTPUT) = data.output };
        0
    }

    #[inline(never)]
    fn test_pkt_access(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        hashmap_output: &mut i32,
        hashmap_elems: &mut i32,
        percpu_map_elems: &mut i32,
    ) -> u64 {
        let percpu_map = &raw const PERCPU_MAP;
        let mut data = CallbackCtx {
            ctx: core::ptr::from_ref(skb).cast::<u8>(),
            input: 10,
            output: 0,
        };
        *hashmap_elems = low32(
            bpf_for_each_map_elem(
                &raw const HASHMAP,
                check_hash_elem,
                (&raw mut data).cast(),
                0,
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        *hashmap_output = data.output;
        *percpu_map_elems = low32(
            bpf_for_each_map_elem(
                percpu_map,
                check_percpu_elem,
                ptr::null_mut(),
                0,
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    pending!(test_pkt_access => [LinuxSafe, XDP]);
};

/// `progs/for_each_hash_modify.c:8` to `:30`, `test_pkt_access` (`tc`): it
/// walks `hashmap` (128 `__u64` keys and values) with `cb`, which deletes
/// the key of each element and writes it again with its value.
/// `prog_tests/for_each.c` states `ASSERT_OK_PTR(skel,
/// "for_each_hash_modify__open_and_load")`: the kernel loads the program.
const _: () = {
    static HASHMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 128, 0);

    #[inline(never)]
    extern "C" fn cb(
        map: *const BpfMap,
        key: *const u8,
        val: *mut u8,
        _arg: *mut u8,
    ) -> i64 {
        bpf_map_delete_elem(map, key);
        bpf_map_update_elem(map, key, val.cast_const(), 0);
        0
    }

    #[inline(never)]
    fn test_pkt_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        _skb: *const u8,
    ) -> u64 {
        let hashmap = &raw const HASHMAP;
        bpf_for_each_map_elem(hashmap, cb, ptr::null_mut(), 0);
        0
    }

    pending!(test_pkt_access => [LinuxSafe, XDP]);
};

/// `progs/for_each_multi_maps.c:8` to `:49`, `test_pkt_access` (`tc`): it
/// walks `arraymap` (3 entries) where the `.bss` `use_array` holds and
/// `hashmap` (5 entries) otherwise with `check_map_elem`, which adds each
/// `__u64` value into `data.output`, and stores the sum into
/// `data_output`. `prog_tests/for_each.c` states `ASSERT_OK_PTR(skel,
/// "for_each_multi_maps__open_and_load")`: the kernel loads the program.
const _: () = {
    static ARRAYMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 3, 0);
    static HASHMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 5, 0);

    #[inline(never)]
    extern "C" fn check_map_elem(
        _map: *const BpfMap,
        _key: *const u8,
        val: *mut u8,
        data: *mut u8,
    ) -> i64 {
        let output =
            i64::from(low32(load32(data, 0)).cast_signed()).cast_unsigned();
        store32(
            data,
            0,
            u64::from(low32(output.wrapping_add(load64(val, 0)))),
        );
        0
    }

    #[inline(never)]
    fn test_pkt_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        _skb: *const u8,
        use_array: &i32,
        data_output: &mut u32,
    ) -> u64 {
        let arraymap = &raw const ARRAYMAP;
        let hashmap = &raw const HASHMAP;
        let mut data: i32 = 0;
        if *use_array != 0 {
            bpf_for_each_map_elem(
                arraymap,
                check_map_elem,
                (&raw mut data).cast(),
                0,
            );
        } else {
            bpf_for_each_map_elem(
                hashmap,
                check_map_elem,
                (&raw mut data).cast(),
                0,
            );
        }
        *data_output = data.cast_unsigned();
        0
    }

    pending!(test_pkt_access => [LinuxSafe, XDP]);
};

/// `progs/bpf_loop_bench.c:8` to `:30`, `benchmark` (`fentry/`
/// `sys_getpgid`): `bpf_loop(1000, outer_loop, NULL, 0)`, whose callback
/// runs `bpf_loop(nr_loops, empty_callback, NULL, 0)` and adds `nr_loops`
/// to `hits`. `benchs/bench_bpf_loop.c` states `fprintf(stderr, "failed to
/// open skeleton\n")` and `exit(1)` past a failing
/// `bpf_loop_bench__open_and_load`: the kernel loads the program.
const _: () = {
    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    static mut NR_LOOPS: u32 = 0;
    static mut HITS: i64 = 0;

    #[inline(never)]
    extern "C" fn empty_callback(_index: u64, _data: *mut u8) -> i64 {
        0
    }

    #[inline(never)]
    extern "C" fn outer_loop(_index: u64, _data: *mut u8) -> i64 {
        // SAFETY: the loader writes `nr_loops` before the run, and the
        // atomic adds to the 8 bytes of `hits`.
        unsafe {
            let nr_loops = *(&raw const NR_LOOPS);
            bpf_loop(u64::from(nr_loops), empty_callback, ptr::null_mut(), 0);
            AtomicI64::from_ptr(&raw mut HITS)
                .fetch_add(i64::from(nr_loops), Relaxed);
        }
        0
    }

    #[inline(never)]
    fn benchmark(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
    ) -> u64 {
        bpf_loop(1000, outer_loop, ptr::null_mut(), 0);
        0
    }

    pending!(benchmark => [LinuxSafe, XDP]);
};

/// `progs/bpf_for_bench.c:8` to `:32`, `benchmark` (`fentry/`
/// `sys_getpgid`): `bpf_loop(1000, outer_loop, NULL, 0)`, whose callback
/// runs the empty `bpf_for(i, 0, nr_loops)` (the loop of
/// `bpf_iter_num_new`, `bpf_iter_num_next` and `bpf_iter_num_destroy`) and
/// adds `nr_loops` to `hits`. `benchs/bench_bpf_for.c` states
/// `fprintf(stderr, "failed to open skeleton\n")` and `exit(1)` past a
/// failing `bpf_for_bench__open_and_load`: the kernel loads the program.
const _: () = {
    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    static mut NR_LOOPS: i32 = 0;
    static mut HITS: i64 = 0;

    #[inline(never)]
    extern "C" fn outer_loop(_index: u64, _data: *mut u8) -> i64 {
        // SAFETY: the loader writes `nr_loops` before the run.
        let nr_loops = unsafe { *(&raw const NR_LOOPS) };
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, i64::from(nr_loops).cast_unsigned());
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if !(0..nr_loops).contains(&i) {
                break;
            }
        }
        bpf_iter_num_destroy(it);
        // SAFETY: the atomic adds to the 8 bytes of `hits`.
        unsafe { AtomicI64::from_ptr(&raw mut HITS) }
            .fetch_add(i64::from(nr_loops), Relaxed);
        0
    }

    #[inline(never)]
    fn benchmark(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
    ) -> u64 {
        bpf_loop(1000, outer_loop, ptr::null_mut(), 0);
        0
    }

    pending!(benchmark => [LinuxSafe, XDP]);
};

/// `progs/pyperf50.c`, `progs/pyperf100.c`, `progs/pyperf180.c`,
/// `progs/pyperf600.c`, `progs/pyperf600_nounroll.c`, `progs/pyperf_global.c`
/// and `progs/pyperf_subprogs.c` with `progs/pyperf.h:77` to `:364`,
/// `on_event` of each: the `raw_tracepoint/kfree_skb` program ors the
/// answers of five calls of `__on_event(ctx)`. `__on_event` looks up
/// `pidmap` (hash, the 56-byte `PidData`) at the pid, the upper half of
/// `bpf_get_current_pid_tgid()`, and `eventmap` (hash, the `Event` of `52 + 4
/// * STACK_MAX_LEN` bytes) at 0, returning 0 at a null answer; stores the pid
/// (0) and the tid (4), the name of the task (8, 16 bytes) and the user and
/// kernel stack ids `bpf_get_stackid` answers on `stackmap` (28 with
/// `BPF_F_USER_STACK` 256, 24 with 0); reads `thread_state_current` at
/// `current_state_addr` (0) through `bpf_probe_read_user`; takes the thread
/// state from `get_thread_state` (the `int` key at `tls_key_addr` (8), then
/// the pointer at `task + 0x310 + key * 0x10 + 0x08` for the address
/// `bpf_get_current_task()` answers) where `use_tls` (52) holds, and
/// `thread_state_current` otherwise; stores `thread_current` (32) and
/// `pthread_match` (33: `pthread_self` at `task + 0x10` against
/// `pthread_created` at `thread_state + PyThreadState_thread` (20), or 1
/// without `use_tls`). Where `pthread_match` holds or `use_tls` stands
/// clear, it reads `frame_ptr` at `thread_state + PyThreadState_frame` (16),
/// looks up `symbolmap` (hash, the 192-byte `Symbol` key, an `int` value) at
/// the zeroed frame `sym`, returning 0 at null, and for each `i` below
/// `STACK_MAX_LEN` (50, 100, 180, 600, 600, 50 and 50), where `frame_ptr`
/// stands non-null and the global function `__get_frame_data` (`__weak`,
/// `__arg_nonnull` on `pidData`, `frame` and `symbol`) answers true, takes
/// `new_symbol_id = *symbol_counter * 64 + cur_cpu`, looks up `symbolmap` at
/// `sym`, inserting 0 and looking up again at a null answer (returning 0 at
/// a second null), adds 1 to `*symbol_counter` where the id equals
/// `new_symbol_id`, stores the id into `stack[i]` (40 + 4i) and `i + 1`
/// into the 16-bit `stack_len` (36), and steps `frame_ptr` to `f_back`; it
/// stores `stack_complete` (34), adds 1 to `success` of `statsmap` (array, 4
/// bytes) past its null check, zeroes `has_meta` (`40 + 4 * STACK_MAX_LEN`)
/// and outputs the `offsetof(Event, metadata)` bytes (`44 + 4 *
/// STACK_MAX_LEN`) of the event to `perfmap`. `__get_frame_data` reads
/// `f_back` and `f_code` (0 and 8 of the 32-byte `FrameData`) at `frame_ptr +
/// PyFrameObject_back` (24) and `+ PyFrameObject_code` (28), answers false at
/// a null `f_code`, reads `co_filename` and `co_name` (16, 24) at `f_code +
/// PyCodeObject_filename` (36) and `+ PyCodeObject_name` (40), and copies
/// the strings at `+ String_data` (44) into `file` (64, 128 bytes) and
/// `name` (0, 64 bytes) of the symbol where the pointers stand non-null;
/// each offset is an `int` the address adds sign-extended.
/// `get_thread_state` and `__on_event` are `__always_inline` apart from
/// `pyperf_subprogs.c` (`SUBPROGS`: both `__noinline`) and `pyperf_global.c`
/// (`GLOBAL_FUNC`: `__on_event` a global function); the loop unrolls in full
/// (`pyperf50.c`, `pyperf100.c`, `pyperf_global.c`, `pyperf_subprogs.c`,
/// `pyperf180.c` from CPU version 4), by 90 (`pyperf180.c` below CPU version
/// 4 or under clang 18) or by 150 (`pyperf600.c`), and stays a loop in
/// `pyperf600_nounroll.c` (`NO_UNROLL`). `prog_tests/bpf_verif_scale.c`
/// states `ASSERT_OK(err, "expect_success")` for `verif_scale_pyperf50`,
/// `verif_scale_pyperf100`, `verif_scale_pyperf180`, `verif_scale_pyperf600`,
/// `verif_scale_pyperf600_nounroll`, `verif_scale_pyperf_global` and
/// `verif_scale_pyperf_subprogs`, each loaded as
/// `BPF_PROG_TYPE_RAW_TRACEPOINT`: the kernel loads the seven programs.
const _: () = {
    static PIDMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 48, 1, 0);
    static EVENTMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 252, 1, 0);
    static SYMBOLMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 192, 4, 1, 0);
    static STATSMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static PERFMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 32, 0);
    static STACKMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK_TRACE, 4, 1016, 1000, 0);

    #[rustc_macro_transparency = "semiopaque"]
    macro pyperf(
        [$($state_inline:tt)*] [$($event_inline:tt)*] $stack_max_len:literal
    ) {
        const _: () = {
            const STACK_MAX_LEN: u32 = $stack_max_len;
            const HAS_META: isize = 40 + 4 * $stack_max_len;
            const METADATA: u64 = 44 + 4 * $stack_max_len;

            /// `void *` plus an `int` offset of `PidData`, sign-extended.
            #[inline(always)]
            fn user(base: u64, off: u64) -> *const u8 {
                let off = i64::from(low32(off).cast_signed()).cast_unsigned();
                ptr::with_exposed_provenance(offset(base.wrapping_add(off)))
            }

            #[$($state_inline)*]
            fn get_thread_state(tls_base: u64, pid_data: *const u8) -> u64 {
                let mut key: i32 = 0;
                bpf_probe_read_user(
                    (&raw mut key).cast(),
                    4,
                    ptr::with_exposed_provenance(offset(load64(pid_data, 8))),
                );
                let mut thread_state: u64 = 0;
                bpf_probe_read_user(
                    (&raw mut thread_state).cast(),
                    8,
                    ptr::with_exposed_provenance(offset(
                        tls_base
                            .wrapping_add(0x310)
                            .wrapping_add(
                                i64::from(key.wrapping_mul(0x10)).cast_unsigned(),
                            )
                            .wrapping_add(0x08),
                    )),
                );
                thread_state
            }

            #[inline(never)]
            fn __get_frame_data(
                frame_ptr_: i64,
                pid_data: &[u8; 56],
                frame: &mut [u8; 32],
                symbol: &mut [u8; 192],
            ) -> bool {
                global();
                let frame_ptr = frame_ptr_.cast_unsigned();
                let offsets = pid_data.as_ptr();
                let frame = frame.as_mut_ptr();
                bpf_probe_read_user(frame, 8, user(frame_ptr, load32(offsets, 24)));
                bpf_probe_read_user(
                    frame.wrapping_add(8),
                    8,
                    user(frame_ptr, load32(offsets, 28)),
                );
                let f_code = load64(frame, 8);
                if f_code == 0 {
                    return false;
                }
                bpf_probe_read_user(
                    frame.wrapping_add(16),
                    8,
                    user(f_code, load32(offsets, 36)),
                );
                bpf_probe_read_user(
                    frame.wrapping_add(24),
                    8,
                    user(f_code, load32(offsets, 40)),
                );
                let co_filename = load64(frame, 16);
                if co_filename != 0 {
                    bpf_probe_read_user_str(
                        symbol.as_mut_ptr().wrapping_add(64),
                        128,
                        user(co_filename, load32(offsets, 44)),
                    );
                }
                let co_name = load64(frame, 24);
                if co_name != 0 {
                    bpf_probe_read_user_str(
                        symbol.as_mut_ptr(),
                        64,
                        user(co_name, load32(offsets, 44)),
                    );
                }
                true
            }

            #[inline(always)]
            fn get_frame_data(
                frame_ptr: u64,
                pid_data: &[u8; 56],
                frame: &mut [u8; 32],
                symbol: &mut [u8; 192],
            ) -> bool {
                __get_frame_data(frame_ptr.cast_signed(), pid_data, frame, symbol)
            }

            #[$($event_inline)*]
            #[allow(clippy::too_many_arguments)]
            fn __on_event(pidmap: &'static BpfMap, eventmap: &'static BpfMap, symbolmap: &'static BpfMap, statsmap: &'static BpfMap, perfmap: &'static BpfMap, stackmap: &'static BpfMap, ctx: *const BpfRawTracepointArgs<4, BPF_PROG_TYPE_RAW_TRACEPOINT>, pid_tgid: u64) -> i32 {
                let pid = low32(pid_tgid >> 32).cast_signed();
                let pid_data = bpf_map_lookup_elem(pidmap, (&raw const pid).cast());
                if pid_data.is_null() {
                    return 0;
                }
                let zero: i32 = 0;
                let event = bpf_map_lookup_elem(eventmap, (&raw const zero).cast());
                if event.is_null() {
                    return 0;
                }
                store32(event, 0, u64::from(pid.cast_unsigned()));
                store32(event, 4, pid_tgid);
                bpf_get_current_comm(event.wrapping_add(8), 16);
                store32(event, 28, bpf_get_stackid(ctx.cast(), stackmap, 256));
                store32(event, 24, bpf_get_stackid(ctx.cast(), stackmap, 0));
                let mut thread_state_current: u64 = 0;
                bpf_probe_read_user(
                    (&raw mut thread_state_current).cast(),
                    8,
                    ptr::with_exposed_provenance(offset(load64(pid_data, 0))),
                );
                let task = bpf_get_current_task();
                let tls_base = task;
                let thread_state = if load8(pid_data, 52) != 0 {
                    get_thread_state(tls_base, pid_data)
                } else {
                    thread_state_current
                };
                store8(event, 32, u64::from(thread_state == thread_state_current));
                if load8(pid_data, 52) != 0 {
                    let mut pthread_created: u64 = 0;
                    let mut pthread_self: u64 = 0;
                    bpf_probe_read_user(
                        (&raw mut pthread_self).cast(),
                        8,
                        ptr::with_exposed_provenance(offset(tls_base.wrapping_add(0x10))),
                    );
                    bpf_probe_read_user(
                        (&raw mut pthread_created).cast(),
                        8,
                        user(thread_state, load32(pid_data, 20)),
                    );
                    store8(event, 33, u64::from(pthread_created == pthread_self));
                } else {
                    store8(event, 33, 1);
                }
                if load8(event, 33) != 0 || load8(pid_data, 52) == 0 {
                    let mut frame_ptr: u64 = 0;
                    let mut frame = [0_u8; 32];
                    let mut sym = [0_u8; 192];
                    let cur_cpu = low32(bpf_get_smp_processor_id()).cast_signed();
                    bpf_probe_read_user(
                        (&raw mut frame_ptr).cast(),
                        8,
                        user(thread_state, load32(pid_data, 16)),
                    );
                    let symbol_counter = bpf_map_lookup_elem(symbolmap, sym.as_ptr());
                    if symbol_counter.is_null() {
                        return 0;
                    }
                    let mut i: u32 = 0;
                    while i < STACK_MAX_LEN {
                        // SAFETY: `pid_data` names the 56-byte value of
                        // `pidmap`, past its null check.
                        let pid_data_ref = unsafe { &*pid_data.cast::<[u8; 56]>() };
                        if frame_ptr != 0
                            && get_frame_data(frame_ptr, pid_data_ref, &mut frame, &mut sym)
                        {
                            let new_symbol_id = low32(load32(symbol_counter, 0))
                                .cast_signed()
                                .wrapping_mul(64)
                                .wrapping_add(cur_cpu);
                            let mut symbol_id = bpf_map_lookup_elem(symbolmap, sym.as_ptr());
                            if symbol_id.is_null() {
                                bpf_map_update_elem(
                                    symbolmap,
                                    sym.as_ptr(),
                                    (&raw const zero).cast(),
                                    0,
                                );
                                symbol_id = bpf_map_lookup_elem(symbolmap, sym.as_ptr());
                                if symbol_id.is_null() {
                                    return 0;
                                }
                            }
                            if low32(load32(symbol_id, 0)).cast_signed() == new_symbol_id {
                                store32(
                                    symbol_counter,
                                    0,
                                    load32(symbol_counter, 0).wrapping_add(1),
                                );
                            }
                            store32(
                                event.wrapping_add(40).wrapping_add(4 * offset(u64::from(i))),
                                0,
                                load32(symbol_id, 0),
                            );
                            store16(event, 36, u64::from(i + 1));
                            frame_ptr = load64(frame.as_ptr(), 0);
                        }
                        i += 1;
                    }
                    store8(event, 34, u64::from(frame_ptr == 0));
                } else {
                    store8(event, 34, 1);
                }
                let stats = bpf_map_lookup_elem(statsmap, (&raw const zero).cast());
                if !stats.is_null() {
                    store32(stats, 0, load32(stats, 0).wrapping_add(1));
                }
                store32(event, HAS_META, 0);
                bpf_perf_event_output(ctx.cast(), perfmap, 0, event, METADATA);
                0
            }

            #[inline(never)]
            #[allow(clippy::too_many_arguments)]
            fn on_event(context: &BpfRawTracepointArgs<4, BPF_PROG_TYPE_RAW_TRACEPOINT>, pid_tgid: [u64; 5]) -> u64 {
                let context = ptr::from_ref(context);
                let [first, second, third, fourth, fifth] = pid_tgid;
                let mut ret: i32 = 0;
                ret |= __on_event(
                    &PIDMAP, &EVENTMAP, &SYMBOLMAP, &STATSMAP, &PERFMAP, &STACKMAP, context, first,
                );
                ret |= __on_event(
                    &PIDMAP, &EVENTMAP, &SYMBOLMAP, &STATSMAP, &PERFMAP, &STACKMAP, context, second,
                );
                ret |= __on_event(
                    &PIDMAP, &EVENTMAP, &SYMBOLMAP, &STATSMAP, &PERFMAP, &STACKMAP, context, third,
                );
                ret |= __on_event(
                    &PIDMAP, &EVENTMAP, &SYMBOLMAP, &STATSMAP, &PERFMAP, &STACKMAP, context, fourth,
                );
                ret |= __on_event(
                    &PIDMAP, &EVENTMAP, &SYMBOLMAP, &STATSMAP, &PERFMAP, &STACKMAP, context, fifth,
                );
                u64::from(ret.cast_unsigned())
            }

            pending!(on_event => [LinuxSafe, XDP]);
        };
    }

    pyperf!([inline(always)] [inline(always)] 50);
    pyperf!([inline(always)] [inline(always)] 100);
    pyperf!([inline(always)] [inline(always)] 180);
    pyperf!([inline(always)] [inline(always)] 600);
    pyperf!([inline(always)] [inline(always)] 600);
    pyperf!([inline(always)] [inline(never)] 50);
    pyperf!([inline(never)] [inline(never)] 50);
};

/// `progs/pyperf600_bpf_loop.c` with `progs/pyperf.h:77` to `:364`
/// (`USE_BPF_LOOP`, `STACK_MAX_LEN` 600), `on_event`: the program of the
/// block above with the unwinding loop handed to `bpf_loop(STACK_MAX_LEN,
/// process_frame_callback, &ctx, 0)` over the frame `struct
/// process_frame_ctx` (`cur_cpu` 0, `symbol_counter` 8, `frame_ptr` 16,
/// `frame` 24, `pidData` 32, `sym` 40, `event` 48, `done` 56); the callback
/// copies the fields, and where `frame_ptr` stands non-null and
/// `get_frame_data` answers true it takes `new_symbol_id`, looks up the id
/// in `symbolmap` (inserting 0 and setting `done` and returning 1 at a
/// second null answer), counts it, returns 1 at `i >= STACK_MAX_LEN` past
/// `barrier_var(i)` (an empty `asm` that hides `i` from the compiler alone,
/// so the comparison reads as it stands), stores the id into `stack[i]` and
/// `i + 1` into `stack_len` and steps its own copy of `frame_ptr` to
/// `f_back`, returning 0. The program returns 0 where `done` holds past the
/// loop.
/// `prog_tests/bpf_verif_scale.c` states `ASSERT_OK(err, "expect_success")`
/// for `verif_scale_pyperf600_bpf_loop`: the kernel loads the program.
const _: () = {
    static PIDMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 48, 1, 0);
    static EVENTMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 2452, 1, 0);
    static STATSMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static PERFMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 32, 0);
    static STACKMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK_TRACE, 4, 1016, 1000, 0);

    const STACK_MAX_LEN: u32 = 600;
    const HAS_META: isize = 40 + 4 * 600;
    const METADATA: u64 = 44 + 4 * 600;

    static SYMBOLMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 192, 4, 1, 0);

    #[repr(C)]
    struct ProcessFrameCtx {
        cur_cpu: i32,
        symbol_counter: *mut u8,
        frame_ptr: u64,
        frame: *mut [u8; 32],
        pid_data: *const u8,
        sym: *mut [u8; 192],
        event: *mut u8,
        done: bool,
    }

    /// `void *` plus an `int` offset of `PidData`, sign-extended.
    #[inline(always)]
    fn user(base: u64, off: u64) -> *const u8 {
        let off = i64::from(low32(off).cast_signed()).cast_unsigned();
        ptr::with_exposed_provenance(offset(base.wrapping_add(off)))
    }

    #[inline(always)]
    fn get_thread_state(tls_base: u64, pid_data: *const u8) -> u64 {
        let mut key: i32 = 0;
        bpf_probe_read_user(
            (&raw mut key).cast(),
            4,
            ptr::with_exposed_provenance(offset(load64(pid_data, 8))),
        );
        let mut thread_state: u64 = 0;
        bpf_probe_read_user(
            (&raw mut thread_state).cast(),
            8,
            ptr::with_exposed_provenance(offset(
                tls_base
                    .wrapping_add(0x310)
                    .wrapping_add(
                        i64::from(key.wrapping_mul(0x10)).cast_unsigned(),
                    )
                    .wrapping_add(0x08),
            )),
        );
        thread_state
    }

    #[inline(never)]
    fn __get_frame_data(
        frame_ptr_: i64,
        pid_data: &[u8; 56],
        frame: &mut [u8; 32],
        symbol: &mut [u8; 192],
    ) -> bool {
        global();
        let frame_ptr = frame_ptr_.cast_unsigned();
        let offsets = pid_data.as_ptr();
        let frame = frame.as_mut_ptr();
        bpf_probe_read_user(frame, 8, user(frame_ptr, load32(offsets, 24)));
        bpf_probe_read_user(
            frame.wrapping_add(8),
            8,
            user(frame_ptr, load32(offsets, 28)),
        );
        let f_code = load64(frame, 8);
        if f_code == 0 {
            return false;
        }
        bpf_probe_read_user(
            frame.wrapping_add(16),
            8,
            user(f_code, load32(offsets, 36)),
        );
        bpf_probe_read_user(
            frame.wrapping_add(24),
            8,
            user(f_code, load32(offsets, 40)),
        );
        let co_filename = load64(frame, 16);
        if co_filename != 0 {
            bpf_probe_read_user_str(
                symbol.as_mut_ptr().wrapping_add(64),
                128,
                user(co_filename, load32(offsets, 44)),
            );
        }
        let co_name = load64(frame, 24);
        if co_name != 0 {
            bpf_probe_read_user_str(
                symbol.as_mut_ptr(),
                64,
                user(co_name, load32(offsets, 44)),
            );
        }
        true
    }

    #[inline(always)]
    fn get_frame_data(
        frame_ptr: u64,
        pid_data: &[u8; 56],
        frame: &mut [u8; 32],
        symbol: &mut [u8; 192],
    ) -> bool {
        __get_frame_data(frame_ptr.cast_signed(), pid_data, frame, symbol)
    }

    #[inline(never)]
    extern "C" fn process_frame_callback(i: u64, ctx: *mut u8) -> i64 {
        let i = low32(i);
        let ctx = ctx.cast::<ProcessFrameCtx>();
        let zero: i32 = 0;
        // SAFETY: `ctx` names the `struct process_frame_ctx` of the frame of
        // the main program, which hands it to `bpf_loop`.
        let (frame_ptr, pid_data, frame, symbol_counter, cur_cpu, event, sym) = unsafe {
            (
                (*ctx).frame_ptr,
                (*ctx).pid_data,
                (*ctx).frame,
                (*ctx).symbol_counter,
                (*ctx).cur_cpu,
                (*ctx).event,
                (*ctx).sym,
            )
        };
        // SAFETY: `pid_data` names the 56-byte value of `pidmap`, `frame` and
        // `sym` the frame locals of the main program.
        let (pid_data_ref, frame_ref, sym_ref) =
            unsafe { (&*pid_data.cast::<[u8; 56]>(), &mut *frame, &mut *sym) };
        if frame_ptr != 0
            && get_frame_data(frame_ptr, pid_data_ref, frame_ref, sym_ref)
        {
            let new_symbol_id = low32(load32(symbol_counter, 0))
                .cast_signed()
                .wrapping_mul(64)
                .wrapping_add(cur_cpu);
            let mut symbol_id =
                bpf_map_lookup_elem(&raw const SYMBOLMAP, sym.cast());
            if symbol_id.is_null() {
                bpf_map_update_elem(
                    &raw const SYMBOLMAP,
                    sym.cast(),
                    (&raw const zero).cast(),
                    0,
                );
                symbol_id =
                    bpf_map_lookup_elem(&raw const SYMBOLMAP, sym.cast());
                if symbol_id.is_null() {
                    // SAFETY: `ctx` names the `struct process_frame_ctx` the
                    // main program hands to `bpf_loop`.
                    unsafe { (*ctx).done = true };
                    return 1;
                }
            }
            if low32(load32(symbol_id, 0)).cast_signed() == new_symbol_id {
                store32(
                    symbol_counter,
                    0,
                    load32(symbol_counter, 0).wrapping_add(1),
                );
            }
            if i >= STACK_MAX_LEN {
                return 1;
            }
            store32(
                event
                    .wrapping_add(40)
                    .wrapping_add(4 * offset(u64::from(i))),
                0,
                load32(symbol_id, 0),
            );
            store16(event, 36, u64::from(i + 1));
            let _frame_ptr = load64(frame.cast(), 0);
        }
        0
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn __on_event(
        pidmap: &'static BpfMap,
        eventmap: &'static BpfMap,
        statsmap: &'static BpfMap,
        perfmap: &'static BpfMap,
        stackmap: &'static BpfMap,
        ctx: *const BpfRawTracepointArgs<4, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid_tgid: u64,
    ) -> i32 {
        let pid = low32(pid_tgid >> 32).cast_signed();
        let pid_data = bpf_map_lookup_elem(pidmap, (&raw const pid).cast());
        if pid_data.is_null() {
            return 0;
        }
        let zero: i32 = 0;
        let event = bpf_map_lookup_elem(eventmap, (&raw const zero).cast());
        if event.is_null() {
            return 0;
        }
        store32(event, 0, u64::from(pid.cast_unsigned()));
        store32(event, 4, pid_tgid);
        bpf_get_current_comm(event.wrapping_add(8), 16);
        store32(event, 28, bpf_get_stackid(ctx.cast(), stackmap, 256));
        store32(event, 24, bpf_get_stackid(ctx.cast(), stackmap, 0));
        let mut thread_state_current: u64 = 0;
        bpf_probe_read_user(
            (&raw mut thread_state_current).cast(),
            8,
            ptr::with_exposed_provenance(offset(load64(pid_data, 0))),
        );
        let task = bpf_get_current_task();
        let tls_base = task;
        let thread_state = if load8(pid_data, 52) != 0 {
            get_thread_state(tls_base, pid_data)
        } else {
            thread_state_current
        };
        store8(event, 32, u64::from(thread_state == thread_state_current));
        if load8(pid_data, 52) != 0 {
            let mut pthread_created: u64 = 0;
            let mut pthread_self: u64 = 0;
            bpf_probe_read_user(
                (&raw mut pthread_self).cast(),
                8,
                ptr::with_exposed_provenance(offset(
                    tls_base.wrapping_add(0x10),
                )),
            );
            bpf_probe_read_user(
                (&raw mut pthread_created).cast(),
                8,
                user(thread_state, load32(pid_data, 20)),
            );
            store8(event, 33, u64::from(pthread_created == pthread_self));
        } else {
            store8(event, 33, 1);
        }
        if load8(event, 33) != 0 || load8(pid_data, 52) == 0 {
            let mut frame_ptr: u64 = 0;
            let mut frame = [0_u8; 32];
            let mut sym = [0_u8; 192];
            let cur_cpu = low32(bpf_get_smp_processor_id()).cast_signed();
            bpf_probe_read_user(
                (&raw mut frame_ptr).cast(),
                8,
                user(thread_state, load32(pid_data, 16)),
            );
            let symbol_counter =
                bpf_map_lookup_elem(&raw const SYMBOLMAP, sym.as_ptr());
            if symbol_counter.is_null() {
                return 0;
            }
            let mut ctx = ProcessFrameCtx {
                cur_cpu,
                symbol_counter,
                frame_ptr,
                frame: &raw mut frame,
                pid_data,
                sym: &raw mut sym,
                event,
                done: false,
            };
            bpf_loop(
                u64::from(STACK_MAX_LEN),
                process_frame_callback,
                (&raw mut ctx).cast(),
                0,
            );
            if ctx.done {
                return 0;
            }
            store8(event, 34, u64::from(frame_ptr == 0));
        } else {
            store8(event, 34, 1);
        }
        let stats = bpf_map_lookup_elem(statsmap, (&raw const zero).cast());
        if !stats.is_null() {
            store32(stats, 0, load32(stats, 0).wrapping_add(1));
        }
        store32(event, HAS_META, 0);
        bpf_perf_event_output(ctx.cast(), perfmap, 0, event, METADATA);
        0
    }

    #[inline(never)]
    fn on_event(
        context: &BpfRawTracepointArgs<4, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid_tgid: [u64; 5],
    ) -> u64 {
        let context = core::ptr::from_ref(context);
        let [first, second, third, fourth, fifth] = pid_tgid;
        let mut ret: i32 = 0;
        ret |= __on_event(
            &PIDMAP, &EVENTMAP, &STATSMAP, &PERFMAP, &STACKMAP, context, first,
        );
        ret |= __on_event(
            &PIDMAP, &EVENTMAP, &STATSMAP, &PERFMAP, &STACKMAP, context, second,
        );
        ret |= __on_event(
            &PIDMAP, &EVENTMAP, &STATSMAP, &PERFMAP, &STACKMAP, context, third,
        );
        ret |= __on_event(
            &PIDMAP, &EVENTMAP, &STATSMAP, &PERFMAP, &STACKMAP, context, fourth,
        );
        ret |= __on_event(
            &PIDMAP, &EVENTMAP, &STATSMAP, &PERFMAP, &STACKMAP, context, fifth,
        );
        u64::from(ret.cast_unsigned())
    }

    pending!(on_event => [LinuxSafe, XDP]);
};

/// `progs/pyperf600_iter.c` with `progs/pyperf.h:77` to `:364`
/// (`STACK_MAX_LEN` 600, `SUBPROGS`, `NO_UNROLL`, `USE_ITER`), `on_event`:
/// the program of the first block with `get_thread_state` and `__on_event`
/// as `__noinline` local functions and the unwinding loop spelled
/// `bpf_for(i, 0, STACK_MAX_LEN)` (the loop of `bpf_iter_num_new`,
/// `bpf_iter_num_next` and `bpf_iter_num_destroy`), `i` the `int` each step
/// answers. `prog_tests/bpf_verif_scale.c` states `ASSERT_OK(err,
/// "expect_success")` for `verif_scale_pyperf600_iter`: the kernel loads the
/// program.
const _: () = {
    static PIDMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 48, 1, 0);
    static EVENTMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 2452, 1, 0);
    static SYMBOLMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 192, 4, 1, 0);
    static STATSMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static PERFMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 32, 0);
    static STACKMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK_TRACE, 4, 1016, 1000, 0);

    const STACK_MAX_LEN: i32 = 600;
    const HAS_META: isize = 40 + 4 * 600;
    const METADATA: u64 = 44 + 4 * 600;

    /// `void *` plus an `int` offset of `PidData`, sign-extended.
    #[inline(always)]
    fn user(base: u64, off: u64) -> *const u8 {
        let off = i64::from(low32(off).cast_signed()).cast_unsigned();
        ptr::with_exposed_provenance(offset(base.wrapping_add(off)))
    }

    #[inline(never)]
    fn get_thread_state(tls_base: u64, pid_data: *const u8) -> u64 {
        let mut key: i32 = 0;
        bpf_probe_read_user(
            (&raw mut key).cast(),
            4,
            ptr::with_exposed_provenance(offset(load64(pid_data, 8))),
        );
        let mut thread_state: u64 = 0;
        bpf_probe_read_user(
            (&raw mut thread_state).cast(),
            8,
            ptr::with_exposed_provenance(offset(
                tls_base
                    .wrapping_add(0x310)
                    .wrapping_add(
                        i64::from(key.wrapping_mul(0x10)).cast_unsigned(),
                    )
                    .wrapping_add(0x08),
            )),
        );
        thread_state
    }

    #[inline(never)]
    fn __get_frame_data(
        frame_ptr_: i64,
        pid_data: &[u8; 56],
        frame: &mut [u8; 32],
        symbol: &mut [u8; 192],
    ) -> bool {
        global();
        let frame_ptr = frame_ptr_.cast_unsigned();
        let offsets = pid_data.as_ptr();
        let frame = frame.as_mut_ptr();
        bpf_probe_read_user(frame, 8, user(frame_ptr, load32(offsets, 24)));
        bpf_probe_read_user(
            frame.wrapping_add(8),
            8,
            user(frame_ptr, load32(offsets, 28)),
        );
        let f_code = load64(frame, 8);
        if f_code == 0 {
            return false;
        }
        bpf_probe_read_user(
            frame.wrapping_add(16),
            8,
            user(f_code, load32(offsets, 36)),
        );
        bpf_probe_read_user(
            frame.wrapping_add(24),
            8,
            user(f_code, load32(offsets, 40)),
        );
        let co_filename = load64(frame, 16);
        if co_filename != 0 {
            bpf_probe_read_user_str(
                symbol.as_mut_ptr().wrapping_add(64),
                128,
                user(co_filename, load32(offsets, 44)),
            );
        }
        let co_name = load64(frame, 24);
        if co_name != 0 {
            bpf_probe_read_user_str(
                symbol.as_mut_ptr(),
                64,
                user(co_name, load32(offsets, 44)),
            );
        }
        true
    }

    #[inline(always)]
    fn get_frame_data(
        frame_ptr: u64,
        pid_data: &[u8; 56],
        frame: &mut [u8; 32],
        symbol: &mut [u8; 192],
    ) -> bool {
        __get_frame_data(frame_ptr.cast_signed(), pid_data, frame, symbol)
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn __on_event(
        pidmap: &'static BpfMap,
        eventmap: &'static BpfMap,
        symbolmap: &'static BpfMap,
        statsmap: &'static BpfMap,
        perfmap: &'static BpfMap,
        stackmap: &'static BpfMap,
        ctx: *const BpfRawTracepointArgs<4, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid_tgid: u64,
    ) -> i32 {
        let pid = low32(pid_tgid >> 32).cast_signed();
        let pid_data = bpf_map_lookup_elem(pidmap, (&raw const pid).cast());
        if pid_data.is_null() {
            return 0;
        }
        let zero: i32 = 0;
        let event = bpf_map_lookup_elem(eventmap, (&raw const zero).cast());
        if event.is_null() {
            return 0;
        }
        store32(event, 0, u64::from(pid.cast_unsigned()));
        store32(event, 4, pid_tgid);
        bpf_get_current_comm(event.wrapping_add(8), 16);
        store32(event, 28, bpf_get_stackid(ctx.cast(), stackmap, 256));
        store32(event, 24, bpf_get_stackid(ctx.cast(), stackmap, 0));
        let mut thread_state_current: u64 = 0;
        bpf_probe_read_user(
            (&raw mut thread_state_current).cast(),
            8,
            ptr::with_exposed_provenance(offset(load64(pid_data, 0))),
        );
        let task = bpf_get_current_task();
        let tls_base = task;
        let thread_state = if load8(pid_data, 52) != 0 {
            get_thread_state(tls_base, pid_data)
        } else {
            thread_state_current
        };
        store8(event, 32, u64::from(thread_state == thread_state_current));
        if load8(pid_data, 52) != 0 {
            let mut pthread_created: u64 = 0;
            let mut pthread_self: u64 = 0;
            bpf_probe_read_user(
                (&raw mut pthread_self).cast(),
                8,
                ptr::with_exposed_provenance(offset(
                    tls_base.wrapping_add(0x10),
                )),
            );
            bpf_probe_read_user(
                (&raw mut pthread_created).cast(),
                8,
                user(thread_state, load32(pid_data, 20)),
            );
            store8(event, 33, u64::from(pthread_created == pthread_self));
        } else {
            store8(event, 33, 1);
        }
        if load8(event, 33) != 0 || load8(pid_data, 52) == 0 {
            let mut frame_ptr: u64 = 0;
            let mut frame = [0_u8; 32];
            let mut sym = [0_u8; 192];
            let cur_cpu = low32(bpf_get_smp_processor_id()).cast_signed();
            bpf_probe_read_user(
                (&raw mut frame_ptr).cast(),
                8,
                user(thread_state, load32(pid_data, 16)),
            );
            let symbol_counter = bpf_map_lookup_elem(symbolmap, sym.as_ptr());
            if symbol_counter.is_null() {
                return 0;
            }
            let mut it = MaybeUninit::<u64>::uninit();
            let it = it.as_mut_ptr().cast::<u8>();
            bpf_iter_num_new(it, 0, i64::from(STACK_MAX_LEN).cast_unsigned());
            loop {
                let t = bpf_iter_num_next(it);
                if t.is_null() {
                    break;
                }
                let i = low32(load32(t, 0)).cast_signed();
                if !(0..STACK_MAX_LEN).contains(&i) {
                    break;
                }
                // SAFETY: `pid_data` names the 56-byte value of `pidmap`, past
                // its null check.
                let pid_data_ref = unsafe { &*pid_data.cast::<[u8; 56]>() };
                if frame_ptr != 0
                    && get_frame_data(
                        frame_ptr,
                        pid_data_ref,
                        &mut frame,
                        &mut sym,
                    )
                {
                    let new_symbol_id = low32(load32(symbol_counter, 0))
                        .cast_signed()
                        .wrapping_mul(64)
                        .wrapping_add(cur_cpu);
                    let mut symbol_id =
                        bpf_map_lookup_elem(symbolmap, sym.as_ptr());
                    if symbol_id.is_null() {
                        bpf_map_update_elem(
                            symbolmap,
                            sym.as_ptr(),
                            (&raw const zero).cast(),
                            0,
                        );
                        symbol_id =
                            bpf_map_lookup_elem(symbolmap, sym.as_ptr());
                        if symbol_id.is_null() {
                            bpf_iter_num_destroy(it);
                            return 0;
                        }
                    }
                    if low32(load32(symbol_id, 0)).cast_signed()
                        == new_symbol_id
                    {
                        store32(
                            symbol_counter,
                            0,
                            load32(symbol_counter, 0).wrapping_add(1),
                        );
                    }
                    store32(
                        event.wrapping_add(40).wrapping_add(
                            4 * offset(i64::from(i).cast_unsigned()),
                        ),
                        0,
                        load32(symbol_id, 0),
                    );
                    store16(
                        event,
                        36,
                        u64::from(i.wrapping_add(1).cast_unsigned()),
                    );
                    frame_ptr = load64(frame.as_ptr(), 0);
                }
            }
            bpf_iter_num_destroy(it);
            store8(event, 34, u64::from(frame_ptr == 0));
        } else {
            store8(event, 34, 1);
        }
        let stats = bpf_map_lookup_elem(statsmap, (&raw const zero).cast());
        if !stats.is_null() {
            store32(stats, 0, load32(stats, 0).wrapping_add(1));
        }
        store32(event, HAS_META, 0);
        bpf_perf_event_output(ctx.cast(), perfmap, 0, event, METADATA);
        0
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn on_event(
        context: &BpfRawTracepointArgs<4, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid_tgid: [u64; 5],
    ) -> u64 {
        let context = core::ptr::from_ref(context);
        let [first, second, third, fourth, fifth] = pid_tgid;
        let mut ret: i32 = 0;
        ret |= __on_event(
            &PIDMAP, &EVENTMAP, &SYMBOLMAP, &STATSMAP, &PERFMAP, &STACKMAP,
            context, first,
        );
        ret |= __on_event(
            &PIDMAP, &EVENTMAP, &SYMBOLMAP, &STATSMAP, &PERFMAP, &STACKMAP,
            context, second,
        );
        ret |= __on_event(
            &PIDMAP, &EVENTMAP, &SYMBOLMAP, &STATSMAP, &PERFMAP, &STACKMAP,
            context, third,
        );
        ret |= __on_event(
            &PIDMAP, &EVENTMAP, &SYMBOLMAP, &STATSMAP, &PERFMAP, &STACKMAP,
            context, fourth,
        );
        ret |= __on_event(
            &PIDMAP, &EVENTMAP, &SYMBOLMAP, &STATSMAP, &PERFMAP, &STACKMAP,
            context, fifth,
        );
        u64::from(ret.cast_unsigned())
    }

    pending!(on_event => [LinuxSafe, XDP]);
};

/// `progs/strobemeta.c`, `progs/strobemeta_nounroll1.c`,
/// `progs/strobemeta_nounroll2.c` and `progs/strobemeta_subprogs.c` with
/// `progs/strobemeta.h:278` to `:633`, `on_event` of each
/// (`STROBE_MAX_INTS` 2, `STROBE_MAX_STRS` 25, `STROBE_MAX_MAP_ENTRIES` 20,
/// `STROBE_MAX_STR_LEN` 1, and `STROBE_MAX_MAPS` 100, 13, 30 and 13): the
/// `raw_tracepoint/kfree_skb` program takes the value of `sample_heap` (a
/// per-CPU array, the `struct strobelight_bpf_sample` of 13872, 1952, 4280
/// and 1952 bytes) at 0, returning 0 at null; stores the pid (24), the name
/// of the task (8, 16 bytes) and the `bpf_ktime_get_ns()` answer (0); runs
/// `read_strobe_meta(task, &sample->metadata)` (40) for the address
/// `bpf_get_current_task()` answers; stores `has_meta` (36); takes the
/// kernel and user stack ids (32, 28) of `stacks_1` where bit 20
/// (`STACK_TABLE_EPOCH_SHIFT`) of the time stands set and of `stacks_0`
/// otherwise; and outputs `1 + sample_size` bytes of the sample to `samples`
/// where `sample_size`, the distance from the sample to the end
/// `read_strobe_meta` answers (or to `&sample->metadata` at null), stays
/// below the size of the sample. `read_strobe_meta` takes the value of
/// `strobemeta_cfgs` (a per-CPU array of 32 `struct strobemeta_cfg` of `440
/// + 16 * STROBE_MAX_MAPS` bytes) at the pid, answering null at null; zeroes
/// `int_vals_set_mask` (16) and `req_meta_valid` (8); and runs
/// `read_int_var` for each `i` below 2, `read_str_var` for each `i` below
/// 25 and `read_map_var` for each `i` below `STROBE_MAX_MAPS`, threading
/// `payload_off` through the last two, and answers `&data->payload
/// [payload_off]` (`payload` at `96 + 96 * STROBE_MAX_MAPS`, `25 + 41 *
/// STROBE_MAX_MAPS` bytes). `calc_location` answers `(tls_mode + 1) *
/// (tls_base + offset)` for a `tls_mode` (0 of the 16-byte `struct
/// strobe_value_loc`) at 0 and below, and otherwise reads the 16-byte
/// `struct tls_index` at `offset` (8), the `dtv` pointer at `tls_base + 8`
/// moved by `module` entries of 16 bytes where `module` stands positive
/// (null otherwise), the TLS pointer at `dtv`, and answers null for a null
/// or `-1` pointer and the pointer plus the offset of the index otherwise.
/// `read_int_var` reads the 16-byte `struct strobe_value_generic` at the
/// location of `int_locs[idx]` (8 + 16 idx) into the zeroed frame `value`,
/// stores its `val` (8) into `int_vals[idx]` (24 + 8 idx) and sets bit
/// `idx` of the mask where its 16-bit `len` (0) stands nonzero.
/// `read_str_var` zeroes `str_lens[idx]` (40 + 2 idx), answers 0 at a null
/// location of `str_locs[idx]` (40 + 16 idx), reads the value and the user
/// string at its `ptr` into `payload[off]` through
/// `bpf_probe_read_user_str(.., STROBE_MAX_STR_LEN, ..)`, answers 0 where
/// the length passes 1, and otherwise stores the length and answers `off +
/// len`. `read_map_var` takes `map_descrs[idx]` (96 + 96 idx), zeroes
/// `tag_len` (8) and stores -1 into `cnt` (10), answers `off` at a null
/// location of `map_locs[idx]` (440 + 16 idx) or where reading the 344-byte
/// `struct strobe_map_raw` at the `ptr` of the value fails, stores `id` (0)
/// and `cnt` (8), copies `id` into `req_id` and sets `req_meta_valid` where
/// `req_meta_idx` (0) equals `idx`, reads `tag` (16) and, for each `i` below
/// 20 and below `cnt`, `entries[i].key` and `.val` (24 + 16 i, 32 + 16 i)
/// into the payload, storing `key_lens[i]` and `val_lens[i]` (12 + 2 i, 52 +
/// 2 i) and adding each length of 1 and below to `off`, and answers `off`.
/// The loops unroll (`__pragma_loop_unroll`) in `strobemeta.c` and stay
/// loops (`NO_UNROLL`) in the other three; `strobemeta_subprogs.c`
/// (`SUBPROGS`) keeps `calc_location`, `read_int_var` and `read_strobe_meta`
/// as `__noinline` local functions, `__always_inline` elsewhere.
/// `prog_tests/bpf_verif_scale.c` states `ASSERT_OK(err, "expect_success")`
/// for `verif_scale_strobemeta`, `verif_scale_strobemeta_nounroll1`,
/// `verif_scale_strobemeta_nounroll2` and `verif_scale_strobemeta_subprogs`,
/// each loaded as `BPF_PROG_TYPE_RAW_TRACEPOINT`: the kernel loads the four
/// programs.
const _: () = {
    static SAMPLES: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 32, 0);
    static STACKS_0: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK_TRACE, 4, 1016, 16, 0);
    static STACKS_1: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK_TRACE, 4, 1016, 16, 0);

    #[rustc_macro_transparency = "semiopaque"]
    macro strobemeta([$($inline:tt)*] $maps:literal) {
        const _: () = {
            const STROBE_MAX_MAPS: u64 = $maps;
            const PAYLOAD: usize = 96 + 96 * $maps;
            const METADATA_SIZE: usize = (121 + 137 * $maps + 7) / 8 * 8;
            const SAMPLE: usize = (40 + METADATA_SIZE + 1 + 7) / 8 * 8;
            const CFG: usize = 440 + 16 * $maps;

            #[$($inline)*]
            fn calc_location(loc: *const u8, tls_base: u64) -> u64 {
                let tls_mode = load64(loc, 0).cast_signed();
                if tls_mode <= 0 {
                    let addr = tls_base.wrapping_add(load64(loc, 8));
                    return tls_mode
                        .wrapping_add(1)
                        .wrapping_mul(addr.cast_signed())
                        .cast_unsigned();
                }
                let mut tls_index = [0_u64; 2];
                bpf_probe_read_user(
                    tls_index.as_mut_ptr().cast(),
                    16,
                    ptr::with_exposed_provenance(offset(load64(loc, 8))),
                );
                let dtv = if tls_index[0] > 0 {
                    let mut dtv: u64 = 0;
                    bpf_probe_read_user(
                        (&raw mut dtv).cast(),
                        8,
                        ptr::with_exposed_provenance(offset(tls_base.wrapping_add(8))),
                    );
                    dtv.wrapping_add(tls_index[0].wrapping_mul(16))
                } else {
                    0
                };
                let mut tls_ptr: u64 = 0;
                bpf_probe_read_user(
                    (&raw mut tls_ptr).cast(),
                    8,
                    ptr::with_exposed_provenance(offset(dtv)),
                );
                if tls_ptr == 0 || tls_ptr == u64::MAX {
                    return 0;
                }
                tls_ptr.wrapping_add(tls_index[1])
            }

            #[$($inline)*]
            fn read_int_var(
                cfg: *const u8,
                idx: u64,
                tls_base: u64,
                value: *mut u8,
                data: *mut u8,
            ) {
                let location = calc_location(
                    cfg.wrapping_add(8).wrapping_add(offset(idx).wrapping_mul(16)),
                    tls_base,
                );
                if location == 0 {
                    return;
                }
                bpf_probe_read_user(value, 16, ptr::with_exposed_provenance(offset(location)));
                store64(
                    data.wrapping_add(24).wrapping_add(offset(idx).wrapping_mul(8)),
                    0,
                    load64(value, 8),
                );
                if load16(value, 0) != 0 {
                    store64(
                        data,
                        16,
                        load64(data, 16) | i64::from(1_i32 << idx).cast_unsigned(),
                    );
                }
            }

            #[inline(always)]
            fn read_str_var(
                cfg: *const u8,
                idx: u64,
                tls_base: u64,
                value: *mut u8,
                data: *mut u8,
                off: u64,
            ) -> u64 {
                let str_len = data.wrapping_add(40).wrapping_add(offset(idx).wrapping_mul(2));
                store16(str_len, 0, 0);
                let location = calc_location(
                    cfg.wrapping_add(40).wrapping_add(offset(idx).wrapping_mul(16)),
                    tls_base,
                );
                if location == 0 {
                    return 0;
                }
                bpf_probe_read_user(value, 16, ptr::with_exposed_provenance(offset(location)));
                let len = bpf_probe_read_user_str(
                    data.wrapping_add(PAYLOAD).wrapping_add(offset(off)),
                    1,
                    ptr::with_exposed_provenance(offset(load64(value, 8))),
                ).cast_signed()
                .cast_unsigned();
                if len > 1 {
                    return 0;
                }
                store16(str_len, 0, len);
                off.wrapping_add(len)
            }

            #[inline(always)]
            fn read_map_var(
                cfg: *const u8,
                idx: u64,
                tls_base: u64,
                value: *mut u8,
                data: *mut u8,
                off: u64,
            ) -> u64 {
                let descr = data.wrapping_add(96).wrapping_add(offset(idx).wrapping_mul(96));
                let mut off = off;
                store16(descr, 8, 0);
                store16(descr, 10, (-1_i64).cast_unsigned());
                let location = calc_location(
                    cfg.wrapping_add(440).wrapping_add(offset(idx).wrapping_mul(16)),
                    tls_base,
                );
                if location == 0 {
                    return off;
                }
                bpf_probe_read_user(value, 16, ptr::with_exposed_provenance(offset(location)));
                let mut map = [0_u8; 344];
                if bpf_probe_read_user(
                    map.as_mut_ptr(),
                    344,
                    ptr::with_exposed_provenance(offset(load64(value, 8))),
                ).cast_signed() != 0
                {
                    return off;
                }
                let map = map.as_ptr();
                store64(descr, 0, load64(map.cast(), 0));
                store16(descr, 10, load64(map.cast(), 8));
                if load64(cfg, 0) == idx {
                    store64(data, 0, load64(map.cast(), 0));
                    store8(data, 8, 1);
                }
                let len = bpf_probe_read_user_str(
                    data.wrapping_add(PAYLOAD).wrapping_add(offset(off)),
                    1,
                    ptr::with_exposed_provenance(offset(load64(map.cast(), 16))),
                ).cast_signed()
                .cast_unsigned();
                if len <= 1 {
                    store16(descr, 8, len);
                    off = off.wrapping_add(len);
                }
                let mut i: i32 = 0;
                while i < 20 {
                    if i64::from(i) >= load64(map.cast(), 8).cast_signed() {
                        break;
                    }
                    let entry = offset(u64::from(i.cast_unsigned()));
                    let key_len = descr.wrapping_add(12).wrapping_add(entry.wrapping_mul(2));
                    store16(key_len, 0, 0);
                    let len = bpf_probe_read_user_str(
                        data.wrapping_add(PAYLOAD).wrapping_add(offset(off)),
                        1,
                        ptr::with_exposed_provenance(offset(load64(
                            map.cast::<u8>().wrapping_add(24).wrapping_add(entry.wrapping_mul(16)),
                            0,
                        ))),
                    ).cast_signed()
                    .cast_unsigned();
                    if len <= 1 {
                        store16(key_len, 0, len);
                        off = off.wrapping_add(len);
                    }
                    let val_len = descr.wrapping_add(52).wrapping_add(entry.wrapping_mul(2));
                    store16(val_len, 0, 0);
                    let len = bpf_probe_read_user_str(
                        data.wrapping_add(PAYLOAD).wrapping_add(offset(off)),
                        1,
                        ptr::with_exposed_provenance(offset(load64(
                            map.cast::<u8>().wrapping_add(32).wrapping_add(entry.wrapping_mul(16)),
                            0,
                        ))),
                    ).cast_signed()
                    .cast_unsigned();
                    if len <= 1 {
                        store16(val_len, 0, len);
                        off = off.wrapping_add(len);
                    }
                    i += 1;
                }
                off
            }

            #[$($inline)*]
            fn read_strobe_meta(task: u64, data: *mut u8, cfg: Option<&[u8; CFG]>) -> *mut u8 {
                let mut value = [0_u8; 16];
                let Some(cfg) = cfg else {
                    return ptr::null_mut();
                };
                let cfg = cfg.as_ptr();
                store64(data, 16, 0);
                store8(data, 8, 0);
                let mut payload_off: u64 = 0;
                let tls_base = task;
                let mut i: i32 = 0;
                while i < 2 {
                    read_int_var(
                        cfg,
                        i64::from(i).cast_unsigned(),
                        tls_base,
                        value.as_mut_ptr(),
                        data,
                    );
                    i += 1;
                }
                let mut i: i32 = 0;
                while i < 25 {
                    payload_off = read_str_var(
                        cfg,
                        i64::from(i).cast_unsigned(),
                        tls_base,
                        value.as_mut_ptr(),
                        data,
                        payload_off,
                    );
                    i += 1;
                }
                let mut i: i32 = 0;
                while i64::from(i).cast_unsigned() < STROBE_MAX_MAPS {
                    payload_off = read_map_var(
                        cfg,
                        i64::from(i).cast_unsigned(),
                        tls_base,
                        value.as_mut_ptr(),
                        data,
                        payload_off,
                    );
                    i += 1;
                }
                data.wrapping_add(PAYLOAD).wrapping_add(offset(payload_off))
            }

            #[inline(never)]
            #[allow(clippy::too_many_arguments)]
            fn on_event(context: &BpfRawTracepointArgs<4, BPF_PROG_TYPE_RAW_TRACEPOINT>, sample: Option<&mut [u8; SAMPLE]>, cfg: Option<&[u8; CFG]>, pid_tgid: u64, ktime_ns: u64) -> u64 {
                let context = ptr::from_ref(context).cast::<u8>();
                let samples = &raw const SAMPLES;
                let stacks_0 = &raw const STACKS_0;
                let stacks_1 = &raw const STACKS_1;
                let pid = low32(pid_tgid >> 32);
                let Some(sample) = sample else {
                    return 0;
                };
                let sample = sample.as_mut_ptr();
                store32(sample, 24, u64::from(pid));
                bpf_get_current_comm(sample.wrapping_add(8), 16);
                store64(sample, 0, ktime_ns);
                let task = bpf_get_current_task();
                let mut sample_end = read_strobe_meta(task, sample.wrapping_add(40), cfg);
                store32(sample, 36, u64::from(!sample_end.is_null()));
                if sample_end.is_null() {
                    sample_end = sample.wrapping_add(40);
                }
                if (ktime_ns >> 20) & 1 != 0 {
                    store32(sample, 32, bpf_get_stackid(context, stacks_1, 0));
                    store32(sample, 28, bpf_get_stackid(context, stacks_1, 256));
                } else {
                    store32(sample, 32, bpf_get_stackid(context, stacks_0, 0));
                    store32(sample, 28, bpf_get_stackid(context, stacks_0, 256));
                }
                let sample_size = address(sample_end).wrapping_sub(address(sample));
                if offset(sample_size) < SAMPLE {
                    bpf_perf_event_output(context, samples, 0, sample, 1 + sample_size);
                }
                0
            }

            pending!(on_event => [LinuxSafe, XDP]);
        };
    }

    strobemeta!([inline(always)] 100);
    strobemeta!([inline(always)] 13);
    strobemeta!([inline(always)] 30);
    strobemeta!([inline(never)] 13);
};

/// `progs/strobemeta_bpf_loop.c` with `progs/strobemeta.h:278` to `:633`
/// (`USE_BPF_LOOP`, `STROBE_MAX_MAPS` 100), `on_event`: the program of the
/// block above with the three reading loops handed to `bpf_loop` over the
/// frame `struct read_var_ctx` (`data` 0, `tls_base` 8, `cfg` 16,
/// `payload_off` 24, `value` 32, `type` 40): `read_strobe_meta` sets `type`
/// to `READ_INT_VAR` (0), `READ_STR_VAR` (2) and `READ_MAP_VAR` (1) in turn,
/// answers null where `bpf_loop(2, ...)`, `bpf_loop(25, ...)` or
/// `bpf_loop(100, ...)` answers another count, and bounds the final
/// `payload_off` by the 4125 bytes of the payload. `read_var_callback` xors
/// `payload_off` with `index` twice around `barrier_var` (the kernel loses
/// its range there), then by `type` returns 1 at `index >= 2` before
/// `read_int_var`; at `index >= 100` or `payload_off > 4125 - 41`
/// (`READ_MAP_VAR_PAYLOAD_CAP`) before `read_map_var`; and at `index >= 25`
/// or `payload_off > 4125 - 1` before `read_str_var`, storing the offset each
/// answers into `payload_off`, and returns 0. `prog_tests/bpf_verif_scale.c`
/// states `ASSERT_OK(err, "expect_success")` for
/// `verif_scale_strobemeta_bpf_loop`: the kernel loads the program.
const _: () = {
    static SAMPLES: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 32, 0);
    static STACKS_0: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK_TRACE, 4, 1016, 16, 0);
    static STACKS_1: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK_TRACE, 4, 1016, 16, 0);

    const PAYLOAD: usize = 96 + 96 * 100;
    const PAYLOAD_SIZE: u64 = 25 + 41 * 100;
    const SAMPLE: usize = 13872;
    const CFG: usize = 440 + 16 * 100;

    #[repr(C)]
    struct ReadVarCtx {
        data: *mut u8,
        tls_base: u64,
        cfg: *const u8,
        payload_off: u64,
        value: *mut u8,
        r#type: u32,
    }

    #[inline(always)]
    fn calc_location(loc: *const u8, tls_base: u64) -> u64 {
        let tls_mode = load64(loc, 0).cast_signed();
        if tls_mode <= 0 {
            let addr = tls_base.wrapping_add(load64(loc, 8));
            return tls_mode
                .wrapping_add(1)
                .wrapping_mul(addr.cast_signed())
                .cast_unsigned();
        }
        let mut tls_index = [0_u64; 2];
        bpf_probe_read_user(
            tls_index.as_mut_ptr().cast(),
            16,
            ptr::with_exposed_provenance(offset(load64(loc, 8))),
        );
        let dtv = if tls_index[0] > 0 {
            let mut dtv: u64 = 0;
            bpf_probe_read_user(
                (&raw mut dtv).cast(),
                8,
                ptr::with_exposed_provenance(offset(tls_base.wrapping_add(8))),
            );
            dtv.wrapping_add(tls_index[0].wrapping_mul(16))
        } else {
            0
        };
        let mut tls_ptr: u64 = 0;
        bpf_probe_read_user(
            (&raw mut tls_ptr).cast(),
            8,
            ptr::with_exposed_provenance(offset(dtv)),
        );
        if tls_ptr == 0 || tls_ptr == u64::MAX {
            return 0;
        }
        tls_ptr.wrapping_add(tls_index[1])
    }

    #[inline(always)]
    fn read_int_var(
        cfg: *const u8,
        idx: u64,
        tls_base: u64,
        value: *mut u8,
        data: *mut u8,
    ) {
        let location = calc_location(
            cfg.wrapping_add(8)
                .wrapping_add(offset(idx).wrapping_mul(16)),
            tls_base,
        );
        if location == 0 {
            return;
        }
        bpf_probe_read_user(
            value,
            16,
            ptr::with_exposed_provenance(offset(location)),
        );
        store64(
            data.wrapping_add(24)
                .wrapping_add(offset(idx).wrapping_mul(8)),
            0,
            load64(value, 8),
        );
        if load16(value, 0) != 0 {
            store64(
                data,
                16,
                load64(data, 16) | i64::from(1_i32 << idx).cast_unsigned(),
            );
        }
    }

    #[inline(always)]
    fn read_str_var(
        cfg: *const u8,
        idx: u64,
        tls_base: u64,
        value: *mut u8,
        data: *mut u8,
        off: u64,
    ) -> u64 {
        let str_len = data
            .wrapping_add(40)
            .wrapping_add(offset(idx).wrapping_mul(2));
        store16(str_len, 0, 0);
        let location = calc_location(
            cfg.wrapping_add(40)
                .wrapping_add(offset(idx).wrapping_mul(16)),
            tls_base,
        );
        if location == 0 {
            return 0;
        }
        bpf_probe_read_user(
            value,
            16,
            ptr::with_exposed_provenance(offset(location)),
        );
        let len = bpf_probe_read_user_str(
            data.wrapping_add(PAYLOAD).wrapping_add(offset(off)),
            1,
            ptr::with_exposed_provenance(offset(load64(value, 8))),
        )
        .cast_signed()
        .cast_unsigned();
        if len > 1 {
            return 0;
        }
        store16(str_len, 0, len);
        off.wrapping_add(len)
    }

    #[inline(always)]
    fn read_map_var(
        cfg: *const u8,
        idx: u64,
        tls_base: u64,
        value: *mut u8,
        data: *mut u8,
        off: u64,
    ) -> u64 {
        let descr = data
            .wrapping_add(96)
            .wrapping_add(offset(idx).wrapping_mul(96));
        let mut off = off;
        store16(descr, 8, 0);
        store16(descr, 10, (-1_i64).cast_unsigned());
        let location = calc_location(
            cfg.wrapping_add(440)
                .wrapping_add(offset(idx).wrapping_mul(16)),
            tls_base,
        );
        if location == 0 {
            return off;
        }
        bpf_probe_read_user(
            value,
            16,
            ptr::with_exposed_provenance(offset(location)),
        );
        let mut map = [0_u8; 344];
        if bpf_probe_read_user(
            map.as_mut_ptr(),
            344,
            ptr::with_exposed_provenance(offset(load64(value, 8))),
        )
        .cast_signed()
            != 0
        {
            return off;
        }
        let map = map.as_ptr();
        store64(descr, 0, load64(map.cast(), 0));
        store16(descr, 10, load64(map.cast(), 8));
        if load64(cfg, 0) == idx {
            store64(data, 0, load64(map.cast(), 0));
            store8(data, 8, 1);
        }
        let len = bpf_probe_read_user_str(
            data.wrapping_add(PAYLOAD).wrapping_add(offset(off)),
            1,
            ptr::with_exposed_provenance(offset(load64(map.cast(), 16))),
        )
        .cast_signed()
        .cast_unsigned();
        if len <= 1 {
            store16(descr, 8, len);
            off = off.wrapping_add(len);
        }
        let mut i: i32 = 0;
        while i < 20 {
            if i64::from(i) >= load64(map.cast(), 8).cast_signed() {
                break;
            }
            let entry = offset(u64::from(i.cast_unsigned()));
            let key_len =
                descr.wrapping_add(12).wrapping_add(entry.wrapping_mul(2));
            store16(key_len, 0, 0);
            let len = bpf_probe_read_user_str(
                data.wrapping_add(PAYLOAD).wrapping_add(offset(off)),
                1,
                ptr::with_exposed_provenance(offset(load64(
                    map.cast::<u8>()
                        .wrapping_add(24)
                        .wrapping_add(entry.wrapping_mul(16)),
                    0,
                ))),
            )
            .cast_signed()
            .cast_unsigned();
            if len <= 1 {
                store16(key_len, 0, len);
                off = off.wrapping_add(len);
            }
            let val_len =
                descr.wrapping_add(52).wrapping_add(entry.wrapping_mul(2));
            store16(val_len, 0, 0);
            let len = bpf_probe_read_user_str(
                data.wrapping_add(PAYLOAD).wrapping_add(offset(off)),
                1,
                ptr::with_exposed_provenance(offset(load64(
                    map.cast::<u8>()
                        .wrapping_add(32)
                        .wrapping_add(entry.wrapping_mul(16)),
                    0,
                ))),
            )
            .cast_signed()
            .cast_unsigned();
            if len <= 1 {
                store16(val_len, 0, len);
                off = off.wrapping_add(len);
            }
            i += 1;
        }
        off
    }

    #[inline(never)]
    extern "C" fn read_var_callback(index: u64, ctx: *mut u8) -> i64 {
        let ctx = ctx.cast::<ReadVarCtx>();
        // SAFETY: `ctx` names the `struct read_var_ctx` of the frame of the
        // main program, which hands it to `bpf_loop`.
        let (data, tls_base, cfg, payload_off, value, kind) = unsafe {
            (*ctx).payload_off ^= index;
            (*ctx).payload_off ^= index;
            (
                (*ctx).data,
                (*ctx).tls_base,
                (*ctx).cfg,
                (*ctx).payload_off,
                (*ctx).value,
                (*ctx).r#type,
            )
        };
        match kind {
            0 => {
                if index >= 2 {
                    return 1;
                }
                read_int_var(cfg, index, tls_base, value, data);
            }
            1 => {
                if index >= 100 {
                    return 1;
                }
                if payload_off > PAYLOAD_SIZE - 41 {
                    return 1;
                }
                let off = read_map_var(
                    cfg,
                    index,
                    tls_base,
                    value,
                    data,
                    payload_off,
                );
                // SAFETY: `ctx` names the `struct read_var_ctx` the main
                // program hands to `bpf_loop`.
                unsafe { (*ctx).payload_off = off };
            }
            2 => {
                if index >= 25 {
                    return 1;
                }
                if payload_off > PAYLOAD_SIZE - 1 {
                    return 1;
                }
                let off = read_str_var(
                    cfg,
                    index,
                    tls_base,
                    value,
                    data,
                    payload_off,
                );
                // SAFETY: `ctx` names the `struct read_var_ctx` the main
                // program hands to `bpf_loop`.
                unsafe { (*ctx).payload_off = off };
            }
            _ => {}
        }
        0
    }

    #[inline(always)]
    fn read_strobe_meta(
        task: u64,
        data: *mut u8,
        cfg: Option<&[u8; CFG]>,
    ) -> *mut u8 {
        let mut value = [0_u8; 16];
        let Some(cfg) = cfg else {
            return ptr::null_mut();
        };
        let cfg = cfg.as_ptr();
        store64(data, 16, 0);
        store8(data, 8, 0);
        let tls_base = task;
        let mut ctx = ReadVarCtx {
            data,
            tls_base,
            cfg,
            payload_off: 0,
            value: value.as_mut_ptr(),
            r#type: 0,
        };
        ctx.r#type = 0;
        let err = low32(
            bpf_loop(2, read_var_callback, (&raw mut ctx).cast(), 0)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        if err != 2 {
            return ptr::null_mut();
        }
        ctx.r#type = 2;
        let err = low32(
            bpf_loop(25, read_var_callback, (&raw mut ctx).cast(), 0)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        if err != 25 {
            return ptr::null_mut();
        }
        ctx.r#type = 1;
        let err = low32(
            bpf_loop(100, read_var_callback, (&raw mut ctx).cast(), 0)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        if err != 100 {
            return ptr::null_mut();
        }
        let mut payload_off = ctx.payload_off;
        if payload_off > PAYLOAD_SIZE {
            payload_off = PAYLOAD_SIZE;
        }
        data.wrapping_add(PAYLOAD).wrapping_add(offset(payload_off))
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn on_event(
        context: &BpfRawTracepointArgs<4, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        sample: Option<&mut [u8; SAMPLE]>,
        cfg: Option<&[u8; CFG]>,
        pid_tgid: u64,
        ktime_ns: u64,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let samples = &raw const SAMPLES;
        let stacks_0 = &raw const STACKS_0;
        let stacks_1 = &raw const STACKS_1;
        let pid = low32(pid_tgid >> 32);
        let Some(sample) = sample else {
            return 0;
        };
        let sample = sample.as_mut_ptr();
        store32(sample, 24, u64::from(pid));
        bpf_get_current_comm(sample.wrapping_add(8), 16);
        store64(sample, 0, ktime_ns);
        let task = bpf_get_current_task();
        let mut sample_end =
            read_strobe_meta(task, sample.wrapping_add(40), cfg);
        store32(sample, 36, u64::from(!sample_end.is_null()));
        if sample_end.is_null() {
            sample_end = sample.wrapping_add(40);
        }
        if (ktime_ns >> 20) & 1 != 0 {
            store32(sample, 32, bpf_get_stackid(context, stacks_1, 0));
            store32(sample, 28, bpf_get_stackid(context, stacks_1, 256));
        } else {
            store32(sample, 32, bpf_get_stackid(context, stacks_0, 0));
            store32(sample, 28, bpf_get_stackid(context, stacks_0, 256));
        }
        let sample_size = address(sample_end).wrapping_sub(address(sample));
        if offset(sample_size) < SAMPLE {
            bpf_perf_event_output(context, samples, 0, sample, 1 + sample_size);
        }
        0
    }

    pending!(on_event => [LinuxSafe, XDP]);
};

/// `progs/bpf_nop_bench.c:10` with `progs/bench_bpf_timing.bpf.h`,
/// `bench_nop`: the `syscall` program runs `BENCH_BPF_LOOP(0, ({}))`: it takes
/// the time `bpf_ktime_get_ns()` answers, runs the empty body while `i`
/// stays below the `volatile` global `batch_iters` and `can_loop` lets it
/// on, records the elapsed time through `bench_record_sample` (where the
/// `volatile` `timing_enabled` holds: for the processor
/// `bpf_get_smp_processor_id() & 255`, the sample index `timing_idx[cpu]`
/// below `BENCH_NR_SAMPLES` (4096) takes the time in `timing_samples[cpu]
/// [idx]` and steps by 1), and returns 0. `benchs/bench_bpf_nop.c` calls
/// `exit(1)` past a failing `bpf_nop_bench__load`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn bench_nop(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        batch_iters: &u32,
        timing_enabled: &u32,
        timing_samples: &mut [[u64; 4096]; 256],
        timing_idx: &mut [u32; 256],
        start_ns: u64,
        end_ns: u64,
        count: u64,
    ) -> u64 {
        sleepable();
        let mut count = count;
        let bench_start = start_ns;
        let mut bench_i: u32 = 0;
        // SAFETY: the `volatile` read of the 4 bytes of the global.
        while bench_i < unsafe { ptr::from_ref(batch_iters).read_volatile() }
            && !may_goto(&mut count)
        {
            bench_i += 1;
        }
        let elapsed_ns = end_ns.wrapping_sub(bench_start);
        // SAFETY: the `volatile` read of the 4 bytes of the global.
        if unsafe { ptr::from_ref(timing_enabled).read_volatile() } != 0 {
            let cpu =
                offset(u64::from(low32(bpf_get_smp_processor_id()) & 255));
            let idx = timing_idx[cpu];
            if idx < 4096 {
                timing_samples[cpu][offset(u64::from(idx))] = elapsed_ns;
                timing_idx[cpu] = idx + 1;
            }
        }
        0
    }

    pending!(bench_nop => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/mul-loop.data` and `mul-loop-memory-iterations.data`: the
/// loop clang compiles from `-- c`, `n = (uintptr_t)ctx + 10` iterations of
/// `a *= 7` (`add %r1, 0xa; lsh %r1, 0x20; rsh %r1, 0x20; jeq %r1, 0x0, +4`,
/// then `mul %r0, 0x7; add %r1, 0xffffffff; jne %r1, 0x0, -3`), run with no
/// `-- mem`, so `r1` holds 0 and the loop runs 10 times (`-- result
/// 0x75db9c97`); and the loop whose count `ldxw %r1, [%r1]` loads from the 4
/// bytes of `-- mem` and raises by 2 (`-- result 0x157`, two iterations over
/// the zero bytes). The `add` of `0xffffffff` sign-extends to the decrement
/// by 1. uBPF loads both programs.
const _: () = {
    #[inline(never)]
    fn mul_loop() -> u64 {
        let mut r1: u64 = 0;
        let mut r0: u64 = 0x7;
        r1 = r1.wrapping_add(0xa);
        r1 <<= 0x20;
        r1 >>= 0x20;
        if r1 == 0x0 {
            return r0;
        }
        r0 = 0x7;
        loop {
            r0 = r0.wrapping_mul(0x7);
            r1 = r1.wrapping_add(
                i64::from(0xffffffff_u32.cast_signed()).cast_unsigned(),
            );
            if r1 == 0x0 {
                break;
            }
        }
        r0
    }

    #[inline(never)]
    fn mul_loop_memory_iterations(mem: &[u8; 4]) -> u64 {
        let mut r0: u64 = 0x7;
        let mut r1 = load32(mem.as_ptr(), 0);
        r1 = r1.wrapping_add(0x2);
        loop {
            r0 = r0.wrapping_mul(0x7);
            r1 = r1.wrapping_add(
                i64::from(0xffffffff_u32.cast_signed()).cast_unsigned(),
            );
            if r1 == 0x0 {
                break;
            }
        }
        r0
    }

    pending!(mul_loop, mul_loop_memory_iterations => [EBPF]);
};
