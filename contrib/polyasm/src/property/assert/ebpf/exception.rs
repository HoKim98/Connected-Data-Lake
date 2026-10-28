//! Exceptions: `bpf_throw`, which unwinds every frame of the program and
//! returns its cookie, or the answer of the exception callback the program
//! tags (`__exception_cb`), from the main program; the kernel checks the
//! value against the return range of the program type, ends a throw that
//! leaves a reference unreleased, a throw under a spin lock, an RCU,
//! preemption or interrupt region, and a throw from a callback, and checks
//! the exception callback as a root of its own (one integer argument, a
//! scalar return, no throw and no direct call); and `bpf_assert`, the
//! `bpf_throw(0)` on the side where a condition fails, whose other side
//! keeps the bounds the condition proves.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/exceptions_assert.c`: the seventeen `check_assert` programs
//!   (`check_assert_eq_int_min`, `check_assert_eq_int_max`,
//!   `check_assert_eq_zero`, `check_assert_eq_llong_min`,
//!   `check_assert_eq_llong_max`, `check_assert_lt_pos`,
//!   `check_assert_lt_zero`, `check_assert_lt_neg`, `check_assert_le_pos`,
//!   `check_assert_le_zero`, `check_assert_le_neg`, `check_assert_gt_pos`,
//!   `check_assert_gt_zero`, `check_assert_gt_neg`, `check_assert_ge_pos`,
//!   `check_assert_ge_zero`, `check_assert_ge_neg`), `check_assert_range_s64`,
//!   `check_assert_range_u64`, `check_assert_single_range_s64`,
//!   `check_assert_single_range_u64`, `check_assert_generic`,
//!   `check_assert_with_return`.
//! - `progs/exceptions_fail.c`: `reject_exception_cb_type_1` to
//!   `reject_exception_cb_type_5`, `reject_async_callback_throw`,
//!   `reject_with_lock`, `reject_subprog_with_lock`,
//!   `reject_with_rcu_read_lock`, `reject_subprog_with_rcu_read_lock`,
//!   `reject_with_rbtree_add_throw`, `reject_with_reference`,
//!   `reject_global_subprog_throw_with_reference`, `reject_with_cb_reference`,
//!   `reject_with_cb`, `reject_with_subprog_reference`,
//!   `reject_throwing_exception_cb`, `reject_exception_cb_call_global_func`,
//!   `reject_exception_cb_call_static_func`, `reject_multiple_exception_cb`,
//!   `reject_set_exception_cb_bad_ret1`, `reject_set_exception_cb_bad_ret2`,
//!   `reject_exception_throw_cb`, `reject_exception_throw_cb_diff`,
//!   `reject_out_of_range_global_throw`, `reject_subprog_rcu_lock_throw`,
//!   `reject_subprog_throw_preempt_lock`, `reject_subprog_throw_irq_lock`.
//!
//! `bpf_assert(cond)` reads as `if !cond { bpf_throw(0) }`,
//! `bpf_assert_with(cond, value)` as the same throw of `value`, and
//! `bpf_assert_range(x, beg, end)` as the two asserts `x >= beg` and `x <=
//! end`. A throw of a program type that bounds its return value reads as
//! [`bpf_throw`] of [`bounded`] on the cookie with the range of the type
//! (`[0, 0]` for `fentry`). The kernel walks the exception callback of a
//! program as a root of its own with an unknown cookie, so a callback the
//! program tags reads as a function of the block the body calls at entry
//! with its argument `cookie`; a callback the kernel ends from its
//! prototype or its tags (`return value not void or scalar`, `exception cb
//! only supports single integer argument`, `exception cb cannot return
//! void`, `multiple exception callback tags`) and a direct call of it
//! (`cannot call exception cb directly`) read as [`ended`]. A throw from a
//! callback (`cannot be called from callback`) or inside a region the
//! kernel keeps (`function calls are not allowed while holding a lock`,
//! `bpf_throw cannot be used inside bpf_rcu_read_lock-ed region`, `...
//! bpf_preempt_disable-ed region`, `... bpf_local_irq_save-ed region`)
//! reads as [`ended`] in the block that reaches it there. `struct
//! __sk_buff` holds `len` 0, `protocol` 16, `data` 76, `data_end` 80,
//! `tstamp` 152 and `sk` 168 in 192 bytes, and `struct bpf_sock` holds
//! `rx_queue_mapping` at 76.

use core::ptr;

use super::*;

/// `progs/exceptions_assert.c:13` to `:59`, the `check_assert(type, op,
/// name, value)` programs: `num` the `s64` that `bpf_ktime_get_ns()`
/// answers, `bpf_assert(bpf_cmp_unlikely(num, op, value))`, and a load of
/// 8 bytes through `num`, a scalar; one row per program, its comparison and
/// its bound (`INT_MIN`, `INT_MAX`, 0, `LLONG_MIN`, `LLONG_MAX`).
/// `SEC("?tc") __log_level(2) __failure` with the `__msg` of the range each
/// assert leaves (`R{{.}}=0xffffffff80000000` to `R{{.}}=scalar(id=1,
/// smin=0xffffffff80000000`): the kernel ends the seventeen loads.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro check_assert($($name:ident: |$num:ident| $cond:expr;)+) {
        $(
            #[inline(never)]
            fn $name($num: i64) -> u64 {
                if !($cond) {
                    bpf_throw(0);
                }
                ended()
            }
        )+

        breaks!($($name,)+ => [LinuxSafe, XDP]);
    }

    check_assert!(
        check_assert_eq_int_min: |num| num == i64::from(i32::MIN);
        check_assert_eq_int_max: |num| num == i64::from(i32::MAX);
        check_assert_eq_zero: |num| num == 0;
        check_assert_eq_llong_min: |num| num == i64::MIN;
        check_assert_eq_llong_max: |num| num == i64::MAX;
        check_assert_lt_pos: |num| num < i64::from(i32::MAX);
        check_assert_lt_zero: |num| num < 0;
        check_assert_lt_neg: |num| num < i64::from(i32::MIN);
        check_assert_le_pos: |num| num <= i64::from(i32::MAX);
        check_assert_le_zero: |num| num <= 0;
        check_assert_le_neg: |num| num <= i64::from(i32::MIN);
        check_assert_gt_pos: |num| num > i64::from(i32::MAX);
        check_assert_gt_zero: |num| num > 0;
        check_assert_gt_neg: |num| num > i64::from(i32::MIN);
        check_assert_ge_pos: |num| num >= i64::from(i32::MAX);
        check_assert_ge_zero: |num| num >= 0;
        check_assert_ge_neg: |num| num >= i64::from(i32::MIN);
    );
};

/// `progs/exceptions_assert.c:76` to `:133`: `bpf_assert_range` of the
/// `s32` `rx_queue_mapping` of `ctx->sk` past its null check over
/// `[INT_MIN + 2, INT_MAX - 2]` and over `[4096, 4096]`, and of `ctx->len`
/// over `[4096, 8192]` and over `[4096, 4096]`, each followed by a load of
/// the byte at the context plus the number; `bpf_assert(data + 64 <=
/// data_end)` followed by a load of `data[128]`; and
/// `bpf_assert_with(!ctx, 64)` in an `fentry/bpf_check` program, whose
/// context stands nonnull. `__log_level(2) __failure` with the `__msg` of
/// the state each assert leaves and `__failure __msg("At program exit the
/// register R1 has smin=64 smax=64")`: the kernel ends the six programs.
const _: () = {
    #[inline(never)]
    fn check_assert_range_s64(context: &[u8; 192], sk: *const u8) -> u64 {
        if sk.is_null() {
            return 0;
        }
        let num = i64::from(low32(load32(sk, 76)).cast_signed());
        if !(num >= i64::from(i32::MIN + 2)) {
            bpf_throw(0);
        }
        if !(num <= i64::from(i32::MAX - 2)) {
            bpf_throw(0);
        }
        load8(
            context.as_ptr().wrapping_add(offset(num.cast_unsigned())),
            0,
        )
    }

    #[inline(never)]
    fn check_assert_range_u64(context: &[u8; 192]) -> u64 {
        let num = load32(context.as_ptr(), 0);
        if !(num >= 4096) {
            bpf_throw(0);
        }
        if !(num <= 8192) {
            bpf_throw(0);
        }
        load8(context.as_ptr().wrapping_add(offset(num)), 0)
    }

    #[inline(never)]
    fn check_assert_single_range_s64(
        context: &[u8; 192],
        sk: *const u8,
    ) -> u64 {
        if sk.is_null() {
            return 0;
        }
        let num = i64::from(low32(load32(sk, 76)).cast_signed());
        if !(num >= 4096) {
            bpf_throw(0);
        }
        if !(num <= 4096) {
            bpf_throw(0);
        }
        load8(
            context.as_ptr().wrapping_add(offset(num.cast_unsigned())),
            0,
        )
    }

    #[inline(never)]
    fn check_assert_single_range_u64(context: &[u8; 192]) -> u64 {
        let num = load32(context.as_ptr(), 0);
        if !(num >= 4096) {
            bpf_throw(0);
        }
        if !(num <= 4096) {
            bpf_throw(0);
        }
        load8(context.as_ptr().wrapping_add(offset(num)), 0)
    }

    #[inline(never)]
    fn check_assert_generic(packet: &[u8]) -> u64 {
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        if !(data.wrapping_add(64) <= data_end) {
            bpf_throw(0);
        }
        load8(data, 128)
    }

    #[inline(never)]
    fn check_assert_with_return(context: *const u8) -> u64 {
        if !context.is_null() {
            bpf_throw(bounded(64, 0, 0));
        }
        0
    }

    breaks!(
        check_assert_range_s64,
        check_assert_range_u64,
        check_assert_single_range_s64,
        check_assert_single_range_u64,
        check_assert_generic,
        check_assert_with_return,
        => [LinuxSafe, XDP]
    );
};

/// `progs/exceptions_fail.c:33` to `:103`, a `bpf_throw(0)` of a `?tc`
/// program whose exception callback returns a pointer, takes no argument,
/// takes two, takes one `int`, and returns `void`. `__failure
/// __msg("Global function exception_cb_bad_ret_type1() return value not
/// void or scalar.")`, `__failure __msg("exception cb only supports single
/// integer argument")` twice, `__success` and `__failure __msg("exception
/// cb cannot return void")`: the kernel loads the fourth program and ends
/// the other four.
const _: () = {
    #[inline(never)]
    fn reject_exception_cb_type_1() -> u64 {
        ended();
        bpf_throw(0)
    }

    #[inline(never)]
    fn reject_exception_cb_type_2() -> u64 {
        ended();
        bpf_throw(0)
    }

    #[inline(never)]
    fn reject_exception_cb_type_3() -> u64 {
        ended();
        bpf_throw(0)
    }

    #[inline(never)]
    fn exception_cb_ok_arg_small(_a: i32) -> i32 {
        0
    }

    #[inline(never)]
    fn reject_exception_cb_type_4(cookie: u64) -> u64 {
        exception_cb_ok_arg_small(low32(cookie).cast_signed());
        bpf_throw(0)
    }

    #[inline(never)]
    fn reject_exception_cb_type_5() -> u64 {
        ended();
        bpf_throw(0)
    }

    holds!(reject_exception_cb_type_4 => [LinuxSafe, XDP]);
    breaks!(
        reject_exception_cb_type_1,
        reject_exception_cb_type_2,
        reject_exception_cb_type_3,
        reject_exception_cb_type_5,
        => [LinuxSafe, XDP]
    );
};

/// `progs/exceptions_fail.c:105` to `:195`: a timer callback throwing,
/// armed on the value of `hmap`; a throw under `bpf_spin_lock` of the
/// `.bss.A` global `lock`, directly and in the static `subprog_lock` where
/// `ctx->len` reads nonzero; a throw inside `bpf_rcu_read_lock`, directly
/// and in the static `throwing_subprog`; and a throw in the less callback
/// of `bpf_rbtree_add` under the lock. `SEC("?tc") __failure` with
/// `__msg("cannot be called from callback subprog")`, `__msg("function
/// calls are not allowed while holding a lock")` twice, `__msg("bpf_throw
/// cannot be used inside bpf_rcu_read_lock-ed region")` twice and
/// `__msg("function calls are not allowed while holding a lock")`: the
/// kernel ends the six throws.
const _: () = {
    #[inline(never)]
    extern "C" fn timer_cb(
        _map: *const u8,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        ended();
        0
    }

    #[inline(never)]
    fn reject_async_callback_throw(hmap: *const u8) -> u64 {
        let key: i32 = 0;
        let elem = bpf_map_lookup_elem(hmap, (&raw const key).cast());
        if elem.is_null() {
            return 0;
        }
        bpf_timer_set_callback(elem, timer_cb).cast_unsigned()
    }

    #[inline(never)]
    fn reject_with_lock(lock: &mut [u8; 4]) -> u64 {
        bpf_spin_lock(lock.as_mut_ptr());
        ended();
        0
    }

    #[inline(never)]
    fn subprog_lock(context: &[u8; 192], lock: &mut [u8; 4]) -> i32 {
        let ret: i32 = 0;
        bpf_spin_lock(lock.as_mut_ptr());
        if load32(context.as_ptr(), 0) != 0 {
            ended();
        }
        ret
    }

    #[inline(never)]
    fn reject_subprog_with_lock(
        context: &[u8; 192],
        lock: &mut [u8; 4],
    ) -> u64 {
        i64::from(subprog_lock(context, lock)).cast_unsigned()
    }

    #[inline(never)]
    fn reject_with_rcu_read_lock() -> u64 {
        bpf_rcu_read_lock();
        ended();
        0
    }

    #[inline(never)]
    fn throwing_subprog(context: &[u8; 192]) -> i32 {
        if load32(context.as_ptr(), 0) != 0 {
            ended();
        }
        0
    }

    #[inline(never)]
    fn reject_subprog_with_rcu_read_lock(context: &[u8; 192]) -> u64 {
        bpf_rcu_read_lock();
        throwing_subprog(context);
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    extern "C" fn rbless(_n1: *mut u8, _n2: *const u8) -> bool {
        ended();
        true
    }

    #[inline(never)]
    fn reject_with_rbtree_add_throw(
        local_type_id: u64,
        lock: &mut [u8; 4],
        rbtree: &mut [u8; 16],
    ) -> u64 {
        let f = bpf_obj_new(local_type_id);
        if f.is_null() {
            return 0;
        }
        bpf_spin_lock(lock.as_mut_ptr());
        bpf_rbtree_add(rbtree.as_mut_ptr(), f, rbless);
        bpf_spin_unlock(lock.as_mut_ptr());
        0
    }

    breaks!(
        reject_async_callback_throw,
        reject_with_lock,
        reject_subprog_with_lock,
        reject_with_rcu_read_lock,
        reject_subprog_with_rcu_read_lock,
        reject_with_rbtree_add_throw,
        => [LinuxSafe, XDP]
    );
};

/// `progs/exceptions_fail.c:198` to `:276`, throws past `bpf_obj_new` of a
/// `struct foo` with the object held: in the program; in the global
/// `global_subprog_may_throw` where `ctx->len` reads nonzero, called where
/// `ctx->protocol` reads nonzero before the drop; in a `bpf_loop` callback
/// before the drop; and in the static `subprog_ref`, which allocates the
/// object itself; and a `bpf_loop` callback that throws with no object.
/// `SEC("?tc") __failure` with `__msg("Unreleased reference")` four times
/// and `__msg("cannot be called from callback")`: the kernel ends the five
/// programs.
const _: () = {
    #[inline(never)]
    fn reject_with_reference(local_type_id: u64) -> u64 {
        let f = bpf_obj_new(local_type_id);
        if f.is_null() {
            return 0;
        }
        bpf_throw(0)
    }

    #[inline(never)]
    fn global_subprog_may_throw(context: &[u8; 192]) -> i32 {
        if load32(context.as_ptr(), 0) != 0 {
            bpf_throw(0);
        }
        0
    }

    #[inline(never)]
    fn reject_global_subprog_throw_with_reference(
        context: &[u8; 192],
        local_type_id: u64,
    ) -> u64 {
        let f = bpf_obj_new(local_type_id);
        if f.is_null() {
            return 0;
        }
        if load32(context.as_ptr(), 16) != 0 {
            global_subprog_may_throw(context);
        }
        bpf_obj_drop(f);
        0
    }

    #[inline(never)]
    extern "C" fn subprog_cb_ref(_i: u64, _ctx: *mut u8) -> i64 {
        ended();
        0
    }

    #[inline(never)]
    fn reject_with_cb_reference(local_type_id: u64) -> u64 {
        let f = bpf_obj_new(local_type_id);
        if f.is_null() {
            return 0;
        }
        bpf_loop(5, subprog_cb_ref, ptr::null_mut(), 0);
        bpf_obj_drop(f);
        0
    }

    #[inline(never)]
    fn reject_with_cb() -> u64 {
        bpf_loop(5, subprog_cb_ref, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn subprog_ref(local_type_id: u64) -> i32 {
        let f = bpf_obj_new(local_type_id);
        if f.is_null() {
            return 0;
        }
        bpf_throw(0)
    }

    #[inline(never)]
    fn reject_with_subprog_reference(local_type_id: u64) -> u64 {
        i64::from(subprog_ref(local_type_id).wrapping_add(1)).cast_unsigned()
    }

    breaks!(
        reject_with_reference,
        reject_global_subprog_throw_with_reference,
        reject_with_cb_reference,
        reject_with_cb,
        reject_with_subprog_reference,
        => [LinuxSafe, XDP]
    );
};

/// `progs/exceptions_fail.c:278` to `:357`, the exception callbacks of
/// `?tc` and `?fentry/bpf_check` programs: a callback that throws; a
/// program calling `exception_cb1` through the global `global_func` and
/// through the static `static_func`, each handing it `ctx->tstamp`; two
/// callback tags on one program; a callback returning its unknown cookie
/// for an `fentry` program, whose range holds 0 alone; and
/// `bpf_throw(64)` of an `fentry` program. `__failure` with
/// `__msg("cannot be called from callback subprog")`, `__msg("cannot call
/// exception cb directly")` twice, `__msg("multiple exception callback tags
/// for main subprog")`, `__msg("At program exit the register R0 has unknown
/// scalar value should")` and `__msg("At program exit the register R1 has
/// smin=64 smax=64 should")`: the kernel ends the six programs.
const _: () = {
    #[inline(never)]
    fn throwing_exception_cb(_c: u64) -> i32 {
        ended();
        0
    }

    #[inline(never)]
    fn reject_throwing_exception_cb(cookie: u64) -> u64 {
        throwing_exception_cb(cookie);
        0
    }

    #[inline(never)]
    fn global_func(_context: &[u8; 192]) -> i32 {
        ended();
        0
    }

    #[inline(never)]
    fn reject_exception_cb_call_global_func(context: &[u8; 192]) -> u64 {
        i64::from(global_func(context)).cast_unsigned()
    }

    #[inline(never)]
    fn static_func(_context: &[u8; 192]) -> i32 {
        ended();
        0
    }

    #[inline(never)]
    fn reject_exception_cb_call_static_func(context: &[u8; 192]) -> u64 {
        i64::from(static_func(context)).cast_unsigned()
    }

    #[inline(never)]
    fn reject_multiple_exception_cb() -> u64 {
        ended();
        bpf_throw(0)
    }

    #[inline(never)]
    fn exception_cb_bad_ret(c: u64) -> i32 {
        low32(bounded(
            i64::from(low32(c).cast_signed()).cast_unsigned(),
            0,
            0,
        ))
        .cast_signed()
    }

    #[inline(never)]
    fn reject_set_exception_cb_bad_ret1(cookie: u64) -> u64 {
        exception_cb_bad_ret(cookie);
        0
    }

    #[inline(never)]
    fn reject_set_exception_cb_bad_ret2() -> u64 {
        bpf_throw(bounded(64, 0, 0))
    }

    breaks!(
        reject_throwing_exception_cb,
        reject_exception_cb_call_global_func,
        reject_exception_cb_call_static_func,
        reject_multiple_exception_cb,
        reject_set_exception_cb_bad_ret1,
        reject_set_exception_cb_bad_ret2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/exceptions_fail.c:359` to `:447`: `bpf_loop(5, loop_cb1, NULL,
/// 0)`, whose callback throws; the same with `loop_cb1` or `loop_cb2` by
/// `ctx->protocol`; the `__weak` global `foo`, which throws 1, called from
/// an `fentry/bpf_check` program; and throws in the static
/// `rcu_lock_then_throw`, which takes `bpf_rcu_read_lock` first, and in the
/// static `always_throws` called under `bpf_preempt_disable` and under
/// `bpf_local_irq_save`. `__failure` with `__msg("cannot be called from
/// callback")` twice, `__msg("At program exit the register R1 has smin=1
/// smax=1 should")`, `__msg("bpf_throw cannot be used inside
/// bpf_rcu_read_lock-ed region")`, `__msg("bpf_throw cannot be used inside
/// bpf_preempt_disable-ed region")` and `__msg("bpf_throw cannot be used
/// inside bpf_local_irq_save-ed region")`: the kernel ends the six
/// programs.
const _: () = {
    #[inline(never)]
    extern "C" fn loop_cb1(_index: u64, _ctx: *mut u8) -> i64 {
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn loop_cb2(_index: u64, _ctx: *mut u8) -> i64 {
        ended();
        0
    }

    #[inline(never)]
    fn reject_exception_throw_cb() -> u64 {
        bpf_loop(5, loop_cb1, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn reject_exception_throw_cb_diff(context: &[u8; 192]) -> u64 {
        if load32(context.as_ptr(), 16) != 0 {
            bpf_loop(5, loop_cb1, ptr::null_mut(), 0);
        } else {
            bpf_loop(5, loop_cb2, ptr::null_mut(), 0);
        }
        0
    }

    #[inline(never)]
    fn foo() {
        bpf_throw(bounded(1, 0, 0));
    }

    #[inline(never)]
    fn reject_out_of_range_global_throw() -> u64 {
        foo();
        0
    }

    #[inline(never)]
    fn rcu_lock_then_throw() -> i32 {
        bpf_rcu_read_lock();
        ended();
        0
    }

    #[inline(never)]
    fn reject_subprog_rcu_lock_throw() -> u64 {
        rcu_lock_then_throw();
        0
    }

    #[inline(never)]
    fn always_throws() -> i32 {
        ended();
        0
    }

    #[inline(never)]
    fn reject_subprog_throw_preempt_lock() -> u64 {
        bpf_preempt_disable();
        always_throws();
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn reject_subprog_throw_irq_lock() -> u64 {
        let mut flags: u64 = 0;
        bpf_local_irq_save(&raw mut flags);
        always_throws();
        bpf_local_irq_restore(&raw mut flags);
        0
    }

    breaks!(
        reject_exception_throw_cb,
        reject_exception_throw_cb_diff,
        reject_out_of_range_global_throw,
        reject_subprog_rcu_lock_throw,
        reject_subprog_throw_preempt_lock,
        reject_subprog_throw_irq_lock,
        => [LinuxSafe, XDP]
    );
};
