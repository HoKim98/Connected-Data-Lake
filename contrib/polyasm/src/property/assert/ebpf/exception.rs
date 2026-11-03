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
            fn $name(
                $num: i64,) -> u64 {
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
    fn check_assert_range_u64(context: &[u64; 24]) -> u64 {
        let num = load32(core::ptr::from_ref(context).cast::<u8>(), 0);
        if !(num >= 4096) {
            bpf_throw(0);
        }
        if !(num <= 8192) {
            bpf_throw(0);
        }
        load8(
            core::ptr::from_ref(context)
                .cast::<u8>()
                .wrapping_add(offset(num)),
            0,
        )
    }

    #[inline(never)]
    fn check_assert_single_range_u64(context: &[u64; 24]) -> u64 {
        let num = load32(core::ptr::from_ref(context).cast::<u8>(), 0);
        if !(num >= 4096) {
            bpf_throw(0);
        }
        if !(num <= 4096) {
            bpf_throw(0);
        }
        load8(
            core::ptr::from_ref(context)
                .cast::<u8>()
                .wrapping_add(offset(num)),
            0,
        )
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
    fn check_assert_with_return(context: &[u64; 4]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        if !context.is_null() {
            bpf_throw(bounded(64, 0, 0));
        }
        0
    }

    breaks!(
        check_assert_range_u64,
        check_assert_single_range_u64,
        check_assert_generic,
        check_assert_with_return     => [LinuxSafe, XDP]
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
        global();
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

    holds!(reject_exception_cb_type_4      => [LinuxSafe, XDP]);
    breaks!(
        reject_exception_cb_type_1,
        reject_exception_cb_type_2,
        reject_exception_cb_type_3,
        reject_exception_cb_type_5     => [LinuxSafe, XDP]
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
    extern "C" fn subprog_cb_ref(_i: u64, _ctx: *mut u8) -> i64 {
        ended();
        0
    }

    #[inline(never)]
    fn reject_with_cb() -> u64 {
        bpf_loop(5, subprog_cb_ref, ptr::null_mut(), 0);
        0
    }

    breaks!(
        reject_with_cb     => [LinuxSafe, XDP]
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
        global();
        ended();
        0
    }

    #[inline(never)]
    fn reject_throwing_exception_cb(cookie: u64) -> u64 {
        throwing_exception_cb(cookie);
        0
    }

    #[inline(never)]
    fn global_func() -> i32 {
        global();
        ended();
        0
    }

    #[inline(never)]
    fn reject_exception_cb_call_global_func() -> u64 {
        i64::from(global_func()).cast_unsigned()
    }

    #[inline(never)]
    fn static_func() -> i32 {
        ended();
        0
    }

    #[inline(never)]
    fn reject_exception_cb_call_static_func() -> u64 {
        i64::from(static_func()).cast_unsigned()
    }

    #[inline(never)]
    fn reject_multiple_exception_cb() -> u64 {
        ended();
        bpf_throw(0)
    }

    #[inline(never)]
    fn exception_cb_bad_ret(c: u64) -> i32 {
        global();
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
        reject_set_exception_cb_bad_ret2     => [LinuxSafe, XDP]
    );
};

/// Operations from `progs/exceptions_fail.c:359`.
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
    fn reject_exception_throw_cb_diff(context: &[u64; 24]) -> u64 {
        if load32(core::ptr::from_ref(context).cast::<u8>(), 16) != 0 {
            bpf_loop(5, loop_cb1, ptr::null_mut(), 0);
        } else {
            bpf_loop(5, loop_cb2, ptr::null_mut(), 0);
        }
        0
    }

    #[inline(never)]
    fn foo() {
        global();
        bpf_throw(bounded(1, 0, 0));
    }

    #[inline(never)]
    fn reject_out_of_range_global_throw() -> u64 {
        foo();
        0
    }

    breaks!(
        reject_exception_throw_cb,
        reject_exception_throw_cb_diff,
        reject_out_of_range_global_throw     => [LinuxSafe, XDP]
    );
};

/// `progs/exceptions.c:46` to `:203`, thirteen `tc` programs over the
/// 4-slot program array `jmp_table` and the throwing local functions:
/// `static_func(i)` throws 32; the global `global2static_simple(i)` calls
/// `static_func(i + 2)` and returns `i - 1`; the global `global2static(i)`
/// throws 16 where `i` equals `ETH_P_IP` (`0x0800`) and returns
/// `static_func(i)`; `static2global(i)` returns `global2static(i) + i`.
/// `exception_throw_always_1` throws 64; `exception_throw_always_2` returns
/// `global2static_simple(ctx->protocol)` (16); `exception_throw_unwind_1`
/// and `_2` return `static2global` of `bpf_ntohs(ctx->protocol)` and of one
/// less; `exception_throw_default` and `exception_throw_default_value` throw
/// 0 and 5 before `return 1`; `exception_tail_call_target` throws 16;
/// `exception_tail_call` returns 8 more than the `volatile int ret = 10` of
/// `exception_tail_call_subprog`, which tail-calls the slot 0 first;
/// `exception_throw_from_void_global` calls the `__weak` global `throw_11`,
/// which throws 11; `exception_ext` returns `exception_ext_static(ctx)`, the
/// `volatile int ret = 0` of the global `exception_ext_global`;
/// `exception_ext_mod_cb_runtime` throws 25 under the exception callback
/// `exception_cb_mod(cookie)`, which returns
/// `exception_cb_mod_global(cookie) + cookie + 10` (the global answers its
/// `volatile int ret = 0`); `exception_throw_subprog` returns, for
/// `ctx->protocol` 1 to 4, `bpf_ktime_get_ns()` from the static `subprog`,
/// the global `global_subprog`, the static `throwing_subprog` and the global
/// `throwing_global_subprog` (the last two throw 0 where `ctx->tstamp`, 152,
/// holds nonzero), and throws 1 otherwise; `exception_throw_subprog_stack_cb`
/// returns the answer of the static `throwing_subprog_stack`, which throws
/// the first of its zeroed `volatile u64 pad[4]`, under the exception
/// callback `exception_cb_stack(cookie)`, which reads the 8 bytes of the
/// `.data` global `exception_cb_stack_src` (`0x1234`) into its `volatile u64
/// val = 0xdead` with `bpf_probe_read_kernel` and returns `val`.
/// `prog_tests/exceptions.c` states `ASSERT_OK(ret, "exceptions__load")`:
/// the kernel loads the thirteen programs.
const _: () = {
    static mut EXCEPTION_CB_STACK_SRC: u64 = 0x1234;

    #[inline(never)]
    fn static_func(_i: u64) -> i32 {
        bpf_throw(32)
    }

    #[inline(never)]
    fn global2static_simple(i: u64) -> i32 {
        global();
        static_func(i.wrapping_add(2));
        low32(i.wrapping_sub(1)).cast_signed()
    }

    #[inline(never)]
    fn global2static(i: u64) -> i32 {
        global();
        if i == 0x0800 {
            bpf_throw(16);
        }
        static_func(i)
    }

    #[inline(never)]
    fn static2global(i: u64) -> i32 {
        global2static(i).wrapping_add(low32(i).cast_signed())
    }

    #[inline(never)]
    fn exception_throw_always_1(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _ = context;
        bpf_throw(64)
    }

    #[inline(never)]
    fn exception_throw_always_2(context: &[u64; 24]) -> u64 {
        let protocol = load32(core::ptr::from_ref(context).cast::<u8>(), 16);
        i64::from(global2static_simple(protocol)).cast_unsigned()
    }

    #[inline(never)]
    fn exception_throw_unwind_1(context: &[u64; 24]) -> u64 {
        let protocol =
            low16(load32(core::ptr::from_ref(context).cast::<u8>(), 16))
                .swap_bytes();
        i64::from(static2global(u64::from(protocol))).cast_unsigned()
    }

    #[inline(never)]
    fn exception_throw_unwind_2(context: &[u64; 24]) -> u64 {
        let protocol =
            low16(load32(core::ptr::from_ref(context).cast::<u8>(), 16))
                .swap_bytes();
        let i = i64::from(i32::from(protocol) - 1).cast_unsigned();
        i64::from(static2global(i)).cast_unsigned()
    }

    #[inline(never)]
    fn exception_throw_default(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _ = context;
        bpf_throw(0)
    }

    #[inline(never)]
    fn exception_throw_default_value(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _ = context;
        bpf_throw(5)
    }

    #[inline(never)]
    fn exception_tail_call_target(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _ = context;
        bpf_throw(16)
    }

    #[inline(never)]
    fn throw_11() {
        global();
        bpf_throw(11)
    }

    #[inline(never)]
    fn exception_throw_from_void_global(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _ = context;
        throw_11();
        0
    }

    #[inline(never)]
    fn exception_ext_global(ctx: *const [u64; 24]) -> i32 {
        global();
        let _ = ctx;
        let ret: i32 = 0;
        ret
    }

    #[inline(never)]
    fn exception_ext_static(ctx: *const [u64; 24]) -> i32 {
        exception_ext_global(ctx)
    }

    #[inline(never)]
    fn exception_ext(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context);
        i64::from(exception_ext_static(context)).cast_unsigned()
    }

    #[inline(never)]
    fn exception_cb_mod_global(_cookie: u64) -> i32 {
        global();
        let ret: i32 = 0;
        ret
    }

    #[inline(never)]
    fn exception_cb_mod(cookie: u64) -> i32 {
        global();
        exception_cb_mod_global(cookie)
            .wrapping_add(low32(cookie).cast_signed())
            .wrapping_add(10)
    }

    #[inline(never)]
    fn exception_ext_mod_cb_runtime(context: &[u64; 24], cookie: u64) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _ = context;
        exception_cb_mod(cookie);
        bpf_throw(25)
    }

    #[inline(never)]
    fn subprog(ctx: *const [u64; 24], scalars: &mut &[u64]) -> i32 {
        let _ = ctx;
        low32(next_scalar(scalars)).cast_signed()
    }

    #[inline(never)]
    fn throwing_subprog(ctx: &[u64; 24], scalars: &mut &[u64]) -> i32 {
        if load64(core::ptr::from_ref(ctx).cast::<u8>(), 152) != 0 {
            bpf_throw(0);
        }
        low32(next_scalar(scalars)).cast_signed()
    }

    #[inline(never)]
    fn global_subprog(ctx: *const [u64; 24], scalars: &mut &[u64]) -> i32 {
        let ctx = ctx.cast::<u8>();
        global();
        let _ = ctx;
        low32(next_scalar(scalars)).cast_signed()
    }

    #[inline(never)]
    fn throwing_global_subprog(
        ctx: *const [u64; 24],
        scalars: &mut &[u64],
    ) -> i32 {
        global();
        if load64(ctx.cast::<u8>(), 152) != 0 {
            bpf_throw(0);
        }
        low32(next_scalar(scalars)).cast_signed()
    }

    #[inline(never)]
    fn exception_throw_subprog(
        context: &[u64; 24],
        scalars: &mut &[u64],
    ) -> u64 {
        let ret = match load32(core::ptr::from_ref(context).cast::<u8>(), 16) {
            1 => subprog(core::ptr::from_ref(context), scalars),
            2 => global_subprog(core::ptr::from_ref(context), scalars),
            3 => throwing_subprog(context, scalars),
            4 => throwing_global_subprog(core::ptr::from_ref(context), scalars),
            _ => bpf_throw(1),
        };
        i64::from(ret).cast_unsigned()
    }
    holds!(
        exception_throw_always_1,
        exception_throw_always_2,
        exception_throw_unwind_1,
        exception_throw_unwind_2,
        exception_throw_default,
        exception_throw_default_value,
        exception_tail_call_target,
        exception_throw_from_void_global,
        exception_ext_mod_cb_runtime,
        exception_throw_subprog     => [LinuxSafe, XDP]
    );
    holds!(exception_ext      => [LinuxSafe, XDP]);
};

/// `progs/exceptions.c:243` to `:363`, the twenty-four `check_assert(name,
/// cookie, tag)` programs: each `tc` program `exception<tag><name>` returns
/// `name(cookie) + 1`, `name` a global function that copies its argument
/// into a `volatile` local `cookie` and asserts on it, `bpf_assert` throwing
/// 0 and `bpf_assert_with` throwing `cookie + 100` where the condition fails:
/// `cookie != 0` (`assert_nz_gfunc`), `cookie == 0` (`assert_zero_gfunc`),
/// and on the `s64` cookie `cookie < 0`, `cookie > 0`, `cookie <= -1`,
/// `cookie >= 1` (`assert_neg_gfunc`, `assert_pos_gfunc`,
/// `assert_negeq_gfunc`, `assert_poseq_gfunc`), each with its `_with` twin.
/// Each row spells the program, its global function and the cookie: the
/// `_` tag with a cookie that passes and the `_bad_` tag with one that
/// fails. `prog_tests/exceptions.c` states `ASSERT_OK(ret,
/// "exceptions__load")`: the kernel loads the twenty-four programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro gfunc($(
        $name:ident: |$cookie:ident: $ty:ty| $cond:expr, $value:expr;
    )+) {
        $(
            #[inline(never)]
            fn $name(c: $ty) -> i32 {
                let $cookie: $ty = c;
                if !($cond) {
                    bpf_throw($value);
                }
                0
            }
        )+
    }

    gfunc! {
        assert_nz_gfunc: |cookie: u64| cookie != 0, 0;
        assert_zero_gfunc: |cookie: u64| cookie == 0, 0;
        assert_neg_gfunc: |cookie: i64| cookie < 0, 0;
        assert_pos_gfunc: |cookie: i64| cookie > 0, 0;
        assert_negeq_gfunc: |cookie: i64| cookie <= -1, 0;
        assert_poseq_gfunc: |cookie: i64| cookie >= 1, 0;
        assert_nz_gfunc_with: |cookie: u64| cookie != 0,
            cookie.wrapping_add(100);
        assert_zero_gfunc_with: |cookie: u64| cookie == 0,
            cookie.wrapping_add(100);
        assert_neg_gfunc_with: |cookie: i64| cookie < 0,
            cookie.wrapping_add(100).cast_unsigned();
        assert_pos_gfunc_with: |cookie: i64| cookie > 0,
            cookie.wrapping_add(100).cast_unsigned();
        assert_negeq_gfunc_with: |cookie: i64| cookie <= -1,
            cookie.wrapping_add(100).cast_unsigned();
        assert_poseq_gfunc_with: |cookie: i64| cookie >= 1,
            cookie.wrapping_add(100).cast_unsigned();
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro check_assert($($name:ident: $gfunc:ident($cookie:literal);)+) {
        $(
            #[inline(never)]
            fn $name(context: &[u64; 24]) -> u64 {
                let _ = context;
                i64::from($gfunc($cookie).wrapping_add(1)).cast_unsigned()
            }
        )+
    }

    check_assert! {
        exception_assert_nz_gfunc: assert_nz_gfunc(5);
        exception_assert_zero_gfunc: assert_zero_gfunc(0);
        exception_assert_neg_gfunc: assert_neg_gfunc(-100);
        exception_assert_pos_gfunc: assert_pos_gfunc(100);
        exception_assert_negeq_gfunc: assert_negeq_gfunc(-1);
        exception_assert_poseq_gfunc: assert_poseq_gfunc(1);
        exception_assert_nz_gfunc_with: assert_nz_gfunc_with(5);
        exception_assert_zero_gfunc_with: assert_zero_gfunc_with(0);
        exception_assert_neg_gfunc_with: assert_neg_gfunc_with(-100);
        exception_assert_pos_gfunc_with: assert_pos_gfunc_with(100);
        exception_assert_negeq_gfunc_with: assert_negeq_gfunc_with(-1);
        exception_assert_poseq_gfunc_with: assert_poseq_gfunc_with(1);
        exception_bad_assert_nz_gfunc: assert_nz_gfunc(0);
        exception_bad_assert_zero_gfunc: assert_zero_gfunc(5);
        exception_bad_assert_neg_gfunc: assert_neg_gfunc(100);
        exception_bad_assert_pos_gfunc: assert_pos_gfunc(-100);
        exception_bad_assert_negeq_gfunc: assert_negeq_gfunc(1);
        exception_bad_assert_poseq_gfunc: assert_poseq_gfunc(-1);
        exception_bad_assert_nz_gfunc_with: assert_nz_gfunc_with(0);
        exception_bad_assert_zero_gfunc_with: assert_zero_gfunc_with(5);
        exception_bad_assert_neg_gfunc_with: assert_neg_gfunc_with(100);
        exception_bad_assert_pos_gfunc_with: assert_pos_gfunc_with(-100);
        exception_bad_assert_negeq_gfunc_with: assert_negeq_gfunc_with(1);
        exception_bad_assert_poseq_gfunc_with: assert_poseq_gfunc_with(-1);
    }

    holds!(
        exception_assert_nz_gfunc,
        exception_assert_zero_gfunc,
        exception_assert_neg_gfunc,
        exception_assert_pos_gfunc,
        exception_assert_negeq_gfunc,
        exception_assert_poseq_gfunc,
        exception_assert_nz_gfunc_with,
        exception_assert_zero_gfunc_with,
        exception_assert_neg_gfunc_with,
        exception_assert_pos_gfunc_with,
        exception_assert_negeq_gfunc_with,
        exception_assert_poseq_gfunc_with     => [LinuxSafe, XDP]
    );
    holds!(
        exception_bad_assert_nz_gfunc,
        exception_bad_assert_zero_gfunc,
        exception_bad_assert_neg_gfunc,
        exception_bad_assert_pos_gfunc,
        exception_bad_assert_negeq_gfunc,
        exception_bad_assert_poseq_gfunc,
        exception_bad_assert_nz_gfunc_with,
        exception_bad_assert_zero_gfunc_with,
        exception_bad_assert_neg_gfunc_with,
        exception_bad_assert_pos_gfunc_with,
        exception_bad_assert_negeq_gfunc_with,
        exception_bad_assert_poseq_gfunc_with     => [LinuxSafe, XDP]
    );
};

/// `progs/exceptions.c:365` to `:395`, `exception_assert_range`,
/// `exception_assert_range_with`, `exception_bad_assert_range` and
/// `exception_bad_assert_range_with`: each `tc` program takes the `u64`
/// `bpf_ktime_get_ns()` answers (`time`), asserts it in a range with
/// `bpf_assert_range` (throwing 0) or `bpf_assert_range_with` (throwing 10),
/// two unsigned comparisons whose 4-byte bounds the jump sign-extends, and
/// returns 1: `[0, ~0ULL]` twice, `[-100, 100]` and `[-1000, 1000]`.
/// `prog_tests/exceptions.c` states `ASSERT_OK(ret, "exceptions__load")`:
/// the kernel loads the four programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro range($($name:ident: $beg:literal, $end:expr, $value:literal;)+) {
        $(
            #[inline(never)]
            fn $name(
                time: u64,) -> u64 {
                if time < i64::cast_unsigned($beg) {
                    bpf_throw($value);
                }
                if time > $end {
                    bpf_throw($value);
                }
                1
            }
        )+
    }

    range! {
        exception_assert_range: 0, !0_u64, 0;
        exception_assert_range_with: 0, !0_u64, 10;
        exception_bad_assert_range: -100, 100, 0;
        exception_bad_assert_range_with: -1000, 1000, 10;
    }

    holds!(
        exception_assert_range,
        exception_assert_range_with     => [LinuxSafe, XDP]
    );
    holds!(
        exception_bad_assert_range,
        exception_bad_assert_range_with     => [LinuxSafe, XDP]
    );
};

/// `progs/exceptions.c:401` to `:470`, the four programs of a compiler with
/// `__BPF_FEATURE_STACK_ARGUMENT` on x86-64 (`has_stack_arg`), over the
/// `long` globals `arg1` to `arg10` (1 to 10) and the exception callback
/// `exception_cb_sa(cookie)`, which returns `cookie + 1` (the ten globals,
/// adjacent in `.data`, read as the array argument `args`): the static
/// `throwing_many_args` of ten arguments throws their sum, the static
/// `no_throw_many_args` returns it. `exception_throw_stack_arg` calls the
/// first with `arg1` to `arg10`; `exception_throw_after_stack_arg` throws
/// the answer of the second where it holds positive;
/// `exception_throw_subprog_stack_arg` calls the static
/// `subprog_throw_sa(arg1)`, which calls `throwing_many_args(val, val + 1,
/// ..., val + 9)`; `exception_throw_subprog_after_stack_arg` calls the static
/// `subprog_throw_after_sa(arg1)`, which throws the positive sum of
/// `no_throw_many_args(val, ..., val + 9)`; each returns 0.
/// `prog_tests/exceptions.c` states `ASSERT_OK(ret, "exceptions__load")`:
/// the kernel loads the four programs.
const _: () = {
    #[inline(never)]
    fn exception_cb_sa(cookie: u64) -> i32 {
        global();
        low32(cookie.wrapping_add(1)).cast_signed()
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn throwing_many_args(
        a: i64,
        b: i64,
        c: i64,
        d: i64,
        e: i64,
        f: i64,
        g: i64,
        h: i64,
        i: i64,
        j: i64,
    ) -> i64 {
        let sum = a
            .wrapping_add(b)
            .wrapping_add(c)
            .wrapping_add(d)
            .wrapping_add(e)
            .wrapping_add(f)
            .wrapping_add(g)
            .wrapping_add(h)
            .wrapping_add(i)
            .wrapping_add(j);
        bpf_throw(sum.cast_unsigned())
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn no_throw_many_args(
        a: i64,
        b: i64,
        c: i64,
        d: i64,
        e: i64,
        f: i64,
        g: i64,
        h: i64,
        i: i64,
        j: i64,
    ) -> i64 {
        a.wrapping_add(b)
            .wrapping_add(c)
            .wrapping_add(d)
            .wrapping_add(e)
            .wrapping_add(f)
            .wrapping_add(g)
            .wrapping_add(h)
            .wrapping_add(i)
            .wrapping_add(j)
    }

    #[inline(never)]
    fn exception_throw_stack_arg(args: &[i64; 10], cookie: u64) -> u64 {
        exception_cb_sa(cookie);
        throwing_many_args(
            args[0], args[1], args[2], args[3], args[4], args[5], args[6],
            args[7], args[8], args[9],
        );
        0
    }

    #[inline(never)]
    fn exception_throw_after_stack_arg(args: &[i64; 10], cookie: u64) -> u64 {
        exception_cb_sa(cookie);
        let ret = no_throw_many_args(
            args[0], args[1], args[2], args[3], args[4], args[5], args[6],
            args[7], args[8], args[9],
        );
        if ret > 0 {
            bpf_throw(ret.cast_unsigned());
        }
        0
    }

    #[inline(never)]
    fn subprog_throw_sa(val: i64) -> i64 {
        throwing_many_args(
            val,
            val.wrapping_add(1),
            val.wrapping_add(2),
            val.wrapping_add(3),
            val.wrapping_add(4),
            val.wrapping_add(5),
            val.wrapping_add(6),
            val.wrapping_add(7),
            val.wrapping_add(8),
            val.wrapping_add(9),
        );
        0
    }

    #[inline(never)]
    fn exception_throw_subprog_stack_arg(arg1: &i64, cookie: u64) -> u64 {
        exception_cb_sa(cookie);
        subprog_throw_sa(*arg1);
        0
    }

    #[inline(never)]
    fn subprog_throw_after_sa(val: i64) -> i64 {
        let ret = no_throw_many_args(
            val,
            val.wrapping_add(1),
            val.wrapping_add(2),
            val.wrapping_add(3),
            val.wrapping_add(4),
            val.wrapping_add(5),
            val.wrapping_add(6),
            val.wrapping_add(7),
            val.wrapping_add(8),
            val.wrapping_add(9),
        );
        if ret > 0 {
            bpf_throw(ret.cast_unsigned());
        }
        0
    }

    #[inline(never)]
    fn exception_throw_subprog_after_stack_arg(arg1: &i64, cookie: u64) -> u64 {
        exception_cb_sa(cookie);
        subprog_throw_after_sa(*arg1);
        0
    }

    holds!(
        exception_throw_stack_arg,
        exception_throw_after_stack_arg,
        exception_throw_subprog_stack_arg,
        exception_throw_subprog_after_stack_arg     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/exceptions_ext.c:1`,
/// `prog_tests/exceptions.c`.
const _: () = {
    #[inline(never)]
    fn exception_cb(cookie: u64) -> i32 {
        global();
        low32(cookie.wrapping_add(64)).cast_signed()
    }

    #[inline(never)]
    fn throwing_extension_global_func_in_exception_cb(
        cookie: u64,
        cb_cookie: u64,
    ) -> u64 {
        let _ = cookie;
        exception_cb(cb_cookie);
        bpf_throw(32)
    }

    holds!(throwing_extension_global_func_in_exception_cb      => [LinuxSafe, XDP]);
};
