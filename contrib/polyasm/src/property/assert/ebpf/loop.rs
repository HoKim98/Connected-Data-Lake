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
//!
//! A `tracepoint` program returns any value, and a `socket` program runs
//! under the unprivileged loader only where its source states a verdict
//! for it.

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
    fn bounded_loop_count_to_4() -> u64 {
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
    fn bounded_loop_count_to_20() -> u64 {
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
    fn from_positive_unknown_to_4(random: u32) -> u64 {
        let mut r0 = u64::from(random);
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
    fn from_totally_unknown_to_4(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        loop {
            r0 = r0.wrapping_add(1);
            if r0 >= 4 {
                break;
            }
        }
        r0
    }

    #[inline(never)]
    fn count_to_4_with_equality() -> u64 {
        let mut r0: u64 = 0;
        loop {
            r0 = r0.wrapping_add(1);
            if r0 == 4 {
                break;
            }
        }
        r0
    }

    holds!(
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
const _: () = {
    #[inline(never)]
    fn loop_start_in_the_middle() -> u64 {
        let mut r0: u64 = 0;
        while r0 < 4 {
            r0 = r0.wrapping_add(1);
        }
        r0
    }

    #[inline(never)]
    fn loop_containing_a_forward_jump() -> u64 {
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
    fn jumps_out_rather_than_in() -> u64 {
        let mut r6: u64 = 0;
        let mut r0: u64 = 0;
        loop {
            r6 = r6.wrapping_add(1);
            if r6 > 10000 {
                break;
            }
            r0 = u64::from(bpf_get_prandom_u32());
        }
        r0
    }

    holds!(
        loop_containing_a_forward_jump,
        jumps_out_rather_than_in,
        => [LinuxSafe, XDP]
    );
    breaks!(loop_start_in_the_middle => [LinuxSafe, XDP]);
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
    fn loop_after_a_conditional_jump() -> u64 {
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
    fn bounded_recursion() -> u64 {
        let r1: u64 = 0;
        bounded_recursion__1(r1)
    }

    #[inline(never)]
    fn infinite_loop_in_two_jumps() -> u64 {
        let r0: u64 = 0;
        while r0 < 4 {}
        r0
    }

    #[inline(never)]
    fn infinite_loop_three_jump_trick() -> u64 {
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
    fn back_jump_to_1st_insn_1() -> u64 {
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
    fn back_jump_to_1st_insn_2() -> u64 {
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
    fn jump_to_1st_insn_2() -> u64 {
        let r1: u64 = 10;
        let r2: u64 = 0;
        jump_to_1st_insn_2__1(r1, r2)
    }

    holds!(
        back_jump_to_1st_insn_1,
        back_jump_to_1st_insn_2,
        jump_to_1st_insn_2,
        => [LinuxSafe, XDP]
    );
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
const _: () = {
    #[inline(never)]
    fn not_an_inifinite_loop(random: u32) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = u64::from(random);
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
    fn maybe_exit_scc_bug1() -> u64 {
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
    fn bounded_loop_stack_frames_reg() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        loop_stack_frames_reg(r1)
    }

    holds!(
        not_an_inifinite_loop,
        maybe_exit_scc_bug1,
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
        if bpf_probe_read_user(buf, 8, source) != 0 {
            return 1;
        }
        0
    }

    #[inline(never)]
    fn unsafe_on_2nd_iter() -> u64 {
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
    fn unsafe_on_zero_iter(choice_arr: &[u8; 2]) -> u64 {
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
    fn widening(choice_arr: &[u8; 2]) -> u64 {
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
    fn loop_detection() -> u64 {
        let mut loop_ctx = NumContext { i: 0, j: 0 };
        let ctx = ptr::from_mut(&mut loop_ctx).cast();
        bpf_loop(100, loop_detection_cb, ctx, 0);
        0
    }

    holds!(widening => [LinuxSafe, XDP]);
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
        _map: *const u8,
        _key: *const u8,
        _val: *mut u8,
        data: *mut u8,
    ) -> i64 {
        oob_state_machine(data.cast()).cast_signed()
    }

    #[inline(never)]
    fn unsafe_for_each_map_elem(map: *const u8, choice_arr: &[u8; 2]) -> u64 {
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
    fn unsafe_ringbuf_drain(ringbuf: *const u8, choice_arr: &[u8; 2]) -> u64 {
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
    fn unsafe_find_vma(choice_arr: &[u8; 2]) -> u64 {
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
    fn bpf_loop_reject_pointer(context: *const u8) -> u64 {
        let r1 = context;
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(low32(address(r1)), iter_limit_cb, r3, r4).cast_unsigned()
    }

    #[inline(never)]
    fn bpf_loop_iter_limit_ok(choice_arr: &[u8; 2]) -> u64 {
        let mut ctx = NumContext { i: 0, j: 0 };
        bpf_loop(1, iter_limit_cb, ptr::from_mut(&mut ctx).cast(), 0);
        u64::from(choice_arr[offset(ctx.i)])
    }

    #[inline(never)]
    fn bpf_loop_iter_limit_overflow(choice_arr: &[u8; 2]) -> u64 {
        let mut ctx = NumContext { i: 0, j: 0 };
        bpf_loop(2, iter_limit_cb, ptr::from_mut(&mut ctx).cast(), 0);
        u64::from(choice_arr[offset(ctx.i)])
    }

    holds!(bpf_loop_iter_limit_ok => [LinuxSafe, XDP]);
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
    fn bpf_loop_iter_limit_nested(choice_arr: &[u8; 2]) -> u64 {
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

    holds!(bpf_loop_iter_limit_nested => [LinuxSafe, XDP]);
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
    fn jgt_imm64_and_may_goto(tmp_var: &i32, mut count: u64) -> u64 {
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
    fn may_goto_self(mut count: u64) -> u64 {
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
    fn may_goto_neg_off(mut count: u64) -> u64 {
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

    holds!(may_goto_neg_off => [LinuxSafe, XDP]);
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
    fn iter_limit_bug() -> u64 {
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
    fn ja_and_may_goto(mut count: u64) -> u64 {
        loop {
            if may_goto(&mut count) {
                break;
            }
        }
        0
    }

    #[inline(never)]
    fn ja_and_may_goto2(mut count: u64) -> u64 {
        loop {
            let _r0: u64 = 0;
            if may_goto(&mut count) {
                break;
            }
        }
        0
    }

    #[inline(never)]
    fn jlt_and_may_goto(mut count: u64) -> u64 {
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
    fn gotol_and_may_goto(mut count: u64) -> u64 {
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
    fn ja_and_may_goto_subprog(count: u64) -> u64 {
        subprog_with_may_goto(count)
    }

    holds!(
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
    fn cond_break1(zero: &i32, arr: &[u8; 1000000], mut count: u64) -> u64 {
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
    fn cond_break2(zero: &i32, mut count: u64) -> u64 {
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
    fn cond_break3(zero: &i32, count: u64) -> u64 {
        u64::from(r#loop(zero, count).cast_unsigned())
    }

    #[inline(never)]
    fn cond_break4(zero: &i32, mut count: u64) -> u64 {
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
    fn cond_break5(zero: &i32, mut count: u64, subprog_count: u64) -> u64 {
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

    holds!(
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
    fn loop_inside_iter(arr2: &[u8; 1000]) -> u64 {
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
    fn loop_inside_iter_signed(arr2: &[u8; 1000]) -> u64 {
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
    fn loop_inside_iter_volatile_limit(arr2: &[u8; 1000]) -> u64 {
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

    holds!(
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
    fn test1(arr_long: &mut [i64; 1000], mut count: u64) -> u64 {
        let mut i: i64 = 0;
        while i < ARR_LONG_SZ && !may_goto(&mut count) {
            arr_long[offset(i.cast_unsigned())] = i;
            i = i.wrapping_add(1);
        }
        0
    }

    #[inline(never)]
    fn test2(zero: &i32, arr_long: &mut [i64; 1000], mut count: u64) -> u64 {
        let mut i = i64::from(*zero).cast_unsigned();
        while i < ARR_LONG_SZ.cast_unsigned() && !may_goto(&mut count) {
            arr_long[offset(i)] = i.cast_signed();
            i = i.wrapping_add(1);
        }
        0
    }

    #[inline(never)]
    fn test3(zero: &i32, arr_foo: &mut [Foo; 1000], mut count: u64) -> u64 {
        let mut i = i64::from(*zero).cast_unsigned();
        while i < ARR_LONG_SZ.cast_unsigned() && !may_goto(&mut count) {
            arr_foo[offset(i)].a = low32(i).cast_signed();
            arr_foo[offset(i)].b = low32(i).cast_signed();
            i = i.wrapping_add(1);
        }
        0
    }

    #[inline(never)]
    fn test4(zero: &i32, arr_foo: &mut [Foo; 1000], mut count: u64) -> u64 {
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

    holds!(test1, test2, test3, test4 => [LinuxSafe, XDP]);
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
    fn check_add_const(buf: &[u8; 10], ns: u64, mut count: u64) -> u64 {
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
    fn check_add_const_3regs(buf: &mut [u8; 10], ns: u64) -> u64 {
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
    fn check_add_const_3regs_2if(buf: &mut [u8; 10], ns: u64) -> u64 {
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

    holds!(check_add_const => [LinuxSafe, XDP]);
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
    fn may_goto_simple(mut count: u64) -> u64 {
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
    fn may_goto_batch_0(mut count: u64) -> u64 {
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
    fn may_goto_batch_1(mut count: u64) -> u64 {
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
    fn may_goto_batch_2(mut count: u64) -> u64 {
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
    fn timed_may_goto_preserves_regs(random: u32, mut count: u64) -> u64 {
        let r6 = u64::from(random);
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

    holds!(timed_may_goto_preserves_regs => [LinuxSafe, XDP]);
};

/// `progs/verifier_may_goto_2.c:11`, "C code with may_goto 0": a `raw_tp`
/// program writes 0 into `tmp[i]` of its local `int tmp[3]`, then `gvar -
/// i`, then adds `tmp[i]` to the global `gvar`, each for `i < 3 && can_loop`,
/// and returns 0. `__success`: the kernel loads the program, the privileged
/// loader reading frame bytes a short loop leaves unwritten.
const _: () = {
    #[inline(never)]
    fn may_goto_c_code(gvar: &mut i32, mut count: u64) -> u64 {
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

    holds!(may_goto_c_code => [LinuxSafe, XDP]);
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
    fn inline_simple_bpf_loop_call(jiffies: u64) -> u64 {
        let r0 = jiffies;
        let r1: u64 = if r0 == 777 { 2 } else { 1 };
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(low32(r1), callback_12, r3, r4);
        0
    }

    #[inline(never)]
    extern "C" fn callback_16(_i: u64, _ctx: *mut u8) -> i64 {
        1
    }

    #[inline(never)]
    fn don_t_inline_bpf_loop_call_flags_non_zero(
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
        bpf_loop(low32(r1), callback_16, r3, r4);
        0
    }

    #[inline(never)]
    extern "C" fn callback_14(_i: u64, _ctx: *mut u8) -> i64 {
        1
    }

    #[inline(never)]
    fn don_t_inline_bpf_loop_call_callback_non_constant(jiffies: u64) -> u64 {
        let r0 = jiffies;
        let r1: u64 = 1;
        let r2: extern "C" fn(u64, *mut u8) -> i64 =
            if r0 == 777 { callback_16 } else { callback_14 };
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(low32(r1), r2, r3, r4);
        0
    }

    #[inline(never)]
    extern "C" fn callback_10(_i: u64, _ctx: *mut u8) -> i64 {
        1
    }

    #[inline(never)]
    fn bpf_loop_inline_and_a_dead_func() -> u64 {
        let _r2: extern "C" fn(u64, *mut u8) -> i64 = callback_10;
        let r1: u64 = 1;
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(low32(r1), callback_12, r3, r4);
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
    fn bpf_loop_inline_stack_locations_for_loop_vars() -> u64 {
        let mut frame = [0_u8; 12];
        let r10 = frame.as_mut_ptr().wrapping_add(12);
        store32(r10, -12, 0x77);
        bpf_loop(1, callback_25, ptr::null_mut(), 0);
        bpf_loop(2, callback_25, ptr::null_mut(), 0);
        subprog_16();
        0
    }

    holds!(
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
    fn inline_bpf_loop_call_in_a_big_program() -> u64 {
        let r1: u64 = 1;
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(low32(r1), callback_4069, r3, r4);
        let mut r0: u64;
        rept!([0 1 1 1 1 0 1 1 1 1 1 1]
            r0 = 0;
        );
        r0
    }

    holds!(inline_bpf_loop_call_in_a_big_program => [LinuxSafe, XDP]);
};
