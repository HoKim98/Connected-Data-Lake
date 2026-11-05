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
    fn from_positive_unknown_to_4(random: u64) -> u64 {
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
    fn from_totally_unknown_to_4(random: u64) -> u64 {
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
        count_to_4_with_equality     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_loops1.c:78`.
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
    fn jumps_out_rather_than_in(scalars: &mut &[u64]) -> u64 {
        let mut r6: u64 = 0;
        let mut r0: u64 = 0;
        loop {
            r6 = r6.wrapping_add(1);
            if r6 > 10000 {
                break;
            }
            r0 = next_scalar(scalars);
        }
        r0
    }

    holds!(
        loop_containing_a_forward_jump,
        loop_start_in_the_middle     => [LinuxSafe, XDP]
    );
    holds!(jumps_out_rather_than_in      => [LinuxSafe, XDP]);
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
        infinite_loop_three_jump_trick     => [LinuxSafe, XDP]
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

    holds!(back_jump_to_1st_insn_1      => [LinuxSafe, XDP]);
    holds!(back_jump_to_1st_insn_2, jump_to_1st_insn_2      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_loops1.c:252`.
const _: () = {
    #[inline(never)]
    fn not_an_inifinite_loop(random: u64) -> u64 {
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
        maybe_exit_scc_bug1     => [LinuxSafe, XDP]
    );
    holds!(
        not_an_inifinite_loop,
        bounded_loop_stack_frames_reg     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from
/// `progs/verifier_iterating_callbacks.c:284`.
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

    holds!(may_goto_neg_off      => [LinuxSafe, XDP]);
    breaks!(jgt_imm64_and_may_goto, may_goto_self      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from
/// `progs/verifier_iterating_callbacks.c:384`.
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
    fn jlt_and_may_goto(mut count: u64, scalars: &mut &[u64]) -> u64 {
        loop {
            let r0 = next_scalar(scalars);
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
        ja_and_may_goto_subprog     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from
/// `progs/verifier_iterating_callbacks.c:466`.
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
        cond_break5     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from
/// `progs/verifier_iterating_callbacks.c:552`.
const _: () = {
    const ARR2_SZ: u64 = 1000;
    const LIMIT: i32 = 1000;

    #[inline(never)]
    fn loop_inside_iter(arr2: &[u8; 1000]) -> u64 {
        let mut sum: i32 = 0;
        let mut i: u64 = 0;
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(1000).cast_signed();
        let mut numbers_0_value: i32 = 0;
        loop {
            let v = next_number(&mut numbers_0, &mut numbers_0_value);
            if v.is_null() {
                break;
            }
            if i < ARR2_SZ {
                sum =
                    sum.wrapping_add(i32::from(arr2[offset(i)].cast_signed()));
                i = i.wrapping_add(1);
            }
        }

        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn loop_inside_iter_signed(arr2: &[u8; 1000]) -> u64 {
        let mut sum: i32 = 0;
        let mut i: i64 = 0;
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(1000).cast_signed();
        let mut numbers_0_value: i32 = 0;
        loop {
            let v = next_number(&mut numbers_0, &mut numbers_0_value);
            if v.is_null() {
                break;
            }
            if i < 1000 && i >= 0 {
                let element = arr2[offset(i.cast_unsigned())].cast_signed();
                sum = sum.wrapping_add(i32::from(element));
                i = i.wrapping_add(1);
            }
        }

        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn loop_inside_iter_volatile_limit(arr2: &[u8; 1000]) -> u64 {
        let mut sum: i32 = 0;
        let mut i: u64 = 0;
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(1000).cast_signed();
        let mut numbers_0_value: i32 = 0;
        loop {
            let v = next_number(&mut numbers_0, &mut numbers_0_value);
            if v.is_null() {
                break;
            }
            if i < i64::from(LIMIT).cast_unsigned() {
                sum =
                    sum.wrapping_add(i32::from(arr2[offset(i)].cast_signed()));
                i = i.wrapping_add(1);
            }
        }

        u64::from(sum.cast_unsigned())
    }

    holds!(
        loop_inside_iter,
        loop_inside_iter_signed,
        loop_inside_iter_volatile_limit     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from
/// `progs/verifier_iterating_callbacks.c:602`.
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

    holds!(test2, test3      => [LinuxSafe, XDP]);
    holds!(test1, test4      => [LinuxSafe, XDP]);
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

    holds!(check_add_const      => [LinuxSafe, XDP]);
    breaks!(
        check_add_const_3regs,
        check_add_const_3regs_2if,
        check_add_const_regsafe_off     => [LinuxSafe, XDP]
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
        may_goto_batch_2     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_may_goto_1.c:87`.
const _: () = {
    #[inline(never)]
    fn timed_may_goto_preserves_regs(random: u64, mut count: u64) -> u64 {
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

    holds!(timed_may_goto_preserves_regs      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_may_goto_2.c:11`.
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

    holds!(may_goto_c_code      => [LinuxSafe, XDP]);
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
    fn nested_loops(context: &[u64; 12]) -> u64 {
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
    fn while_true(context: &[u64; 12]) -> u64 {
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

    holds!(nested_loops      => [LinuxSafe, XDP]);
    holds!(while_true      => [LinuxSafe, XDP]);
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
    fn while_true(context: &[u64; 12]) -> u64 {
        let ctx = core::ptr::from_ref(context).cast::<u8>();
        let mut i: u64 = 0;
        let mut sum: u64 = 0;
        let i = ptr::from_mut(&mut i);
        let sum = ptr::from_mut(&mut sum);
        // SAFETY: both pointers name initialized, aligned local u64 slots.
        unsafe {
            loop {
                i.write_volatile(i.read_volatile().wrapping_add(1));
                sum.write_volatile(
                    sum.read_volatile().wrapping_add(load64(ctx, 80)),
                );
                if i.read_volatile() >= 0x100000000 {
                    break;
                }
            }
            sum.read_volatile()
        }
    }

    breaks!(while_true      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/loop4.c:9`, `progs/loop5.c:9`,
/// `prog_tests/bpf_verif_scale.c`.
const _: () = {
    #[inline(never)]
    fn combinations(context: &[u64; 24]) -> u64 {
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
    fn while_true(context: &[u64; 24]) -> u64 {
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

    holds!(while_true, combinations      => [LinuxSafe, XDP]);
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
            fn balancer_ingress(context: &mut [u64; 24], packet: &[u8]) -> u64 {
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

            holds!(balancer_ingress => [LinuxSafe, XDP]);
        };
    }

    verif_scale!([inline(never)] 14);
    verif_scale!([inline(always)] 14);
    verif_scale!([inline(never)] 32);
};

/// Scalar and memory operations from `progs/bpf_nop_bench.c:10`,
/// `progs/bench_bpf_timing.bpf.h`.
const _: () = {
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn bench_nop(
        batch_iters: &u32,
        timing_enabled: &u32,
        timing_samples: &mut [[u64; 4096]; 256],
        timing_idx: &mut [u32; 256],
        start_ns: u64,
        end_ns: u64,
        count: u64,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut count = count;
        let bench_start = start_ns;
        let mut bench_i: u32 = 0;
        // SAFETY: the `volatile` read of the 4 bytes of the global.
        while bench_i < unsafe { ptr::from_ref(batch_iters).read_volatile() }
            && !may_goto(&mut count)
        {
            bench_i = bench_i.wrapping_add(1);
        }
        let elapsed_ns = end_ns.wrapping_sub(bench_start);
        // SAFETY: the `volatile` read of the 4 bytes of the global.
        if unsafe { ptr::from_ref(timing_enabled).read_volatile() } != 0 {
            let cpu = offset(u64::from(low32(next_scalar(scalars)) & 255));
            let idx = timing_idx[cpu];
            if idx < 4096 {
                timing_samples[cpu][offset(u64::from(idx))] = elapsed_ns;
                timing_idx[cpu] = idx.wrapping_add(1);
            }
        }
        0
    }

    holds!(bench_nop      => [LinuxSafe, XDP]);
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

    holds!(mul_loop      => [EBPF]);
    holds!(mul_loop_memory_iterations      => [EBPF]);
};
