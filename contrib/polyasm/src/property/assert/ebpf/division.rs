//! Division: the values the unsigned and signed divisions and remainders
//! answer for a zero divisor, for `-1` and for the overflowing `MIN s/ -1`,
//! and the ranges the kernel tracks through a division by a constant.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_div0.c`: `by_0_zero_check_1_1`, `by_0_zero_check_2_1`,
//!   `div64_by_0_zero_check`, `by_0_zero_check_1_2`, `by_0_zero_check_2_2`,
//!   `mod64_by_0_zero_check`, `_0_zero_check_ok_cls_1`,
//!   `_0_zero_check_1_cls_1`, `_0_zero_check_2_cls_1`, `by_0_zero_check_cls`,
//!   `_0_zero_check_ok_cls_2`, `_0_zero_check_1_cls_2`,
//!   `_0_zero_check_2_cls_2`, `_0_zero_check_1_cls_3`, `_0_zero_check_2_cls_3`.
//! - `progs/verifier_div_overflow.c`: `div32_overflow_check_1`,
//!   `div32_overflow_check_2`, `div64_overflow_check_1`,
//!   `div64_overflow_check_2`, `mod32_overflow_check_1`,
//!   `mod32_overflow_check_2`, `mod64_overflow_check_1`,
//!   `mod64_overflow_check_2`.
//! - `progs/verifier_sdiv.c`: the 56 constant programs (`sdiv32_non_zero_imm_1`
//!   to `smod64_non_zero_reg_8`), the four zero divisors
//!   (`sdiv32_zero_divisor`, `sdiv64_zero_divisor`, `smod32_zero_divisor`,
//!   `smod64_zero_divisor`), the sixteen overflow and `-1` programs
//!   (`sdiv64_overflow_rr` to `smod32_ri_divisor_neg_1`), the four `INT_MIN`
//!   programs (`sdiv32_int_min_div_2_imm`, `sdiv32_int_min_div_2_reg`,
//!   `smod32_int_min_mod_2_imm`, `smod32_int_min_mod_neg2_imm`) and the
//!   `dummy_test` of compilers without the cpuv4 instructions.
//! - `progs/verifier_div_mod_bounds.c`: the 50 range programs
//!   (`udiv32_pos_divisor` to `smod64_overflow_2`).
//! - `verifier/jit.c`: "jit: various div tests".
//! - `progs/twfw.c`, with the verdict `prog_tests/bpf_verif_scale.c` states
//!   through `scale_test`: `twfw_verifier`.

use super::*;

/// `progs/verifier_div0.c:8` to `:78`, the six programs that divide or
/// take the remainder of 1 by a zero `w1` or `r1` and return the 42 of `w0`
/// ("DIV32 by 0, zero check 1", "DIV32 by 0, zero check 2", "DIV64 by 0,
/// zero check", "MOD32 by 0, zero check 1", "MOD32 by 0, zero check 2",
/// "MOD64 by 0, zero check"); the second program of each width loads
/// `r1 = 0xffffffff00000000`, whose `w1` reads zero. `__success
/// __success_unpriv __retval(42)`: the kernel loads each program for both
/// loaders.
const _: () = {
    #[inline(never)]
    fn by_0_zero_check_1_1() -> u64 {
        let r0 = u64::from(42_u32);
        let r1 = u64::from(0_u32);
        let r2 = u64::from(1_u32);
        let r2 = u64::from(div32(low32(r2), low32(r1)));
        let _ = r2;
        r0
    }

    #[inline(never)]
    fn by_0_zero_check_2_1() -> u64 {
        let r0 = u64::from(42_u32);
        let r1: u64 = 0xffffffff00000000;
        let r2 = u64::from(1_u32);
        let r2 = u64::from(div32(low32(r2), low32(r1)));
        let _ = r2;
        r0
    }

    #[inline(never)]
    fn div64_by_0_zero_check() -> u64 {
        let r0 = u64::from(42_u32);
        let r1 = u64::from(0_u32);
        let r2 = u64::from(1_u32);
        let r2 = div64(r2, r1);
        let _ = r2;
        r0
    }

    #[inline(never)]
    fn by_0_zero_check_1_2() -> u64 {
        let r0 = u64::from(42_u32);
        let r1 = u64::from(0_u32);
        let r2 = u64::from(1_u32);
        let r2 = u64::from(mod32(low32(r2), low32(r1)));
        let _ = r2;
        r0
    }

    #[inline(never)]
    fn by_0_zero_check_2_2() -> u64 {
        let r0 = u64::from(42_u32);
        let r1: u64 = 0xffffffff00000000;
        let r2 = u64::from(1_u32);
        let r2 = u64::from(mod32(low32(r2), low32(r1)));
        let _ = r2;
        r0
    }

    #[inline(never)]
    fn mod64_by_0_zero_check() -> u64 {
        let r0 = u64::from(42_u32);
        let r1 = u64::from(0_u32);
        let r2 = u64::from(1_u32);
        let r2 = mod64(r2, r1);
        let _ = r2;
        r0
    }

    holds!(
        by_0_zero_check_1_1,
        by_0_zero_check_2_1,
        div64_by_0_zero_check,
        by_0_zero_check_1_2,
        by_0_zero_check_2_2,
        mod64_by_0_zero_check,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_div0.c:92` to `:200`, the nine `tc` programs that return
/// the quotient or the remainder ("DIV32 by 0, zero check ok, cls", "DIV32
/// by 0, zero check 1, cls", "DIV32 by 0, zero check 2, cls", "DIV64 by 0,
/// zero check, cls", "MOD32 by 0, zero check ok, cls", "MOD32 by 0, zero
/// check 1, cls", "MOD32 by 0, zero check 2, cls", "MOD64 by 0, zero check
/// 1, cls", "MOD64 by 0, zero check 2, cls"): 16 / 2 answers 8, a zero
/// divisor answers 0 for the quotient and keeps the dividend for the
/// remainder, and 5 % 3 answers 2. `__success` with `__retval(8)`,
/// `__retval(0)` three times, `__retval(2)`, `__retval(1)` twice,
/// `__retval(2)` and `__retval(-1)`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn _0_zero_check_ok_cls_1() -> u64 {
        let _r0 = u64::from(42_u32);
        let r1 = u64::from(2_u32);
        let mut r2 = u64::from(16_u32);
        r2 = u64::from(div32(low32(r2), low32(r1)));
        r2
    }

    #[inline(never)]
    fn _0_zero_check_1_cls_1() -> u64 {
        let r1 = u64::from(0_u32);
        let mut r0 = u64::from(1_u32);
        r0 = u64::from(div32(low32(r0), low32(r1)));
        r0
    }

    #[inline(never)]
    fn _0_zero_check_2_cls_1() -> u64 {
        let r1: u64 = 0xffffffff00000000;
        let mut r0 = u64::from(1_u32);
        r0 = u64::from(div32(low32(r0), low32(r1)));
        r0
    }

    #[inline(never)]
    fn by_0_zero_check_cls() -> u64 {
        let r1 = u64::from(0_u32);
        let mut r0 = u64::from(1_u32);
        r0 = div64(r0, r1);
        r0
    }

    #[inline(never)]
    fn _0_zero_check_ok_cls_2() -> u64 {
        let _r0 = u64::from(42_u32);
        let r1 = u64::from(3_u32);
        let mut r2 = u64::from(5_u32);
        r2 = u64::from(mod32(low32(r2), low32(r1)));
        r2
    }

    #[inline(never)]
    fn _0_zero_check_1_cls_2() -> u64 {
        let r1 = u64::from(0_u32);
        let mut r0 = u64::from(1_u32);
        r0 = u64::from(mod32(low32(r0), low32(r1)));
        r0
    }

    #[inline(never)]
    fn _0_zero_check_2_cls_2() -> u64 {
        let r1: u64 = 0xffffffff00000000;
        let mut r0 = u64::from(1_u32);
        r0 = u64::from(mod32(low32(r0), low32(r1)));
        r0
    }

    #[inline(never)]
    fn _0_zero_check_1_cls_3() -> u64 {
        let r1 = u64::from(0_u32);
        let mut r0 = u64::from(2_u32);
        r0 = mod64(r0, r1);
        r0
    }

    #[inline(never)]
    fn _0_zero_check_2_cls_3() -> u64 {
        let r1 = u64::from(0_u32);
        let mut r0 = u64::from((-1_i32).cast_unsigned());
        r0 = mod64(r0, r1);
        r0
    }

    holds!(
        _0_zero_check_ok_cls_1,
        _0_zero_check_1_cls_1,
        _0_zero_check_2_cls_1,
        by_0_zero_check_cls,
        _0_zero_check_ok_cls_2,
        _0_zero_check_1_cls_2,
        _0_zero_check_2_cls_2,
        _0_zero_check_1_cls_3,
        _0_zero_check_2_cls_3,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_div_overflow.c:14` to `:126`, the unsigned divisions and
/// remainders of `INT_MIN` and `LLONG_MIN` by `-1` ("DIV32 overflow, check
/// 1", "DIV32 overflow, check 2", "DIV64 overflow, check 1", "DIV64
/// overflow, check 2", "MOD32 overflow, check 1", "MOD32 overflow, check
/// 2", "MOD64 overflow, check 1", "MOD64 overflow, check 2"): the unsigned
/// reading of `-1` is the largest divisor, so the quotient answers 0 and the
/// remainder keeps the dividend. `__success` with `__retval(0)` four times,
/// `__retval(_INT_MIN)` twice and `__retval(1)` twice: the kernel loads each
/// `tc` program.
const _: () = {
    #[inline(never)]
    fn div32_overflow_check_1() -> u64 {
        let r1 = u64::from((-1_i32).cast_unsigned());
        let mut r0 = u64::from(i32::MIN.cast_unsigned());
        r0 = u64::from(div32(low32(r0), low32(r1)));
        r0
    }

    #[inline(never)]
    fn div32_overflow_check_2() -> u64 {
        let mut r0 = u64::from(i32::MIN.cast_unsigned());
        r0 = u64::from(div32(low32(r0), (-1_i32).cast_unsigned()));
        r0
    }

    #[inline(never)]
    fn div64_overflow_check_1() -> u64 {
        let r1 = (-1_i64).cast_unsigned();
        let mut r2 = i64::MIN.cast_unsigned();
        r2 = div64(r2, r1);
        let mut r0 = u64::from(0_u32);
        if r0 != r2 {
            r0 = u64::from(1_u32);
        }
        r0
    }

    #[inline(never)]
    fn div64_overflow_check_2() -> u64 {
        let mut r1 = i64::MIN.cast_unsigned();
        r1 = div64(r1, (-1_i64).cast_unsigned());
        let mut r0 = u64::from(0_u32);
        if r0 != r1 {
            r0 = u64::from(1_u32);
        }
        r0
    }

    #[inline(never)]
    fn mod32_overflow_check_1() -> u64 {
        let r1 = u64::from((-1_i32).cast_unsigned());
        let mut r0 = u64::from(i32::MIN.cast_unsigned());
        r0 = u64::from(mod32(low32(r0), low32(r1)));
        r0
    }

    #[inline(never)]
    fn mod32_overflow_check_2() -> u64 {
        let mut r0 = u64::from(i32::MIN.cast_unsigned());
        r0 = u64::from(mod32(low32(r0), (-1_i32).cast_unsigned()));
        r0
    }

    #[inline(never)]
    fn mod64_overflow_check_1() -> u64 {
        let r1 = (-1_i64).cast_unsigned();
        let mut r2 = i64::MIN.cast_unsigned();
        let r3 = r2;
        r2 = mod64(r2, r1);
        let mut r0 = u64::from(0_u32);
        if r3 == r2 {
            r0 = u64::from(1_u32);
        }
        r0
    }

    #[inline(never)]
    fn mod64_overflow_check_2() -> u64 {
        let mut r2 = i64::MIN.cast_unsigned();
        let r3 = r2;
        r2 = mod64(r2, (-1_i64).cast_unsigned());
        let mut r0 = u64::from(0_u32);
        if r3 == r2 {
            r0 = u64::from(1_u32);
        }
        r0
    }

    holds!(
        div32_overflow_check_1,
        div32_overflow_check_2,
        div64_overflow_check_1,
        div64_overflow_check_2,
        mod32_overflow_check_1,
        mod32_overflow_check_2,
        mod64_overflow_check_1,
        mod64_overflow_check_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sdiv.c:14` to `:701`, the 56 signed divisions and
/// remainders of one constant by a nonzero constant ("SDIV32, non-zero imm
/// divisor, check 1" to "SMOD64, non-zero reg divisor, check 8"). Each row
/// spells one program: its line, its name, the dividend, the operation and
/// the divisor, an immediate (`w0 s/= 2`) or a register (`w1 = 2;
/// w0 s/= w1`), then its `__retval`. `__success __success_unpriv`: the
/// kernel loads each program for both loaders.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro w($(
        $line:literal $name:ident:
            w0 = $lhs:literal $(, $w1:ident = $reg:literal)?;
            w0 $operation:ident $rhs:tt => $retval:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let mut r0 = u64::from(i32::cast_unsigned($lhs));
                $(let $w1 = u64::from(i32::cast_unsigned($reg));)?
                r0 = u64::from(
                    $operation(low32(r0).cast_signed(), divisor32!($rhs))
                        .cast_unsigned(),
                );
                r0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro r($(
        $line:literal $name:ident:
            r0 = $lhs:literal $(, $r1:ident = $reg:literal)?;
            r0 $operation:ident $rhs:tt => $retval:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let mut r0 = i64::cast_unsigned($lhs);
                $(let $r1 = i64::cast_unsigned($reg);)?
                r0 = $operation(r0.cast_signed(), divisor64!($rhs))
                    .cast_unsigned();
                r0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    w! {
        14 sdiv32_non_zero_imm_1: w0 = -41; w0 sdiv32 2 => -20;
        26 sdiv32_non_zero_imm_2: w0 = 41; w0 sdiv32 (-2) => -20;
        38 sdiv32_non_zero_imm_3: w0 = -41; w0 sdiv32 (-2) => 20;
        50 sdiv32_non_zero_imm_4: w0 = -42; w0 sdiv32 2 => -21;
        62 sdiv32_non_zero_imm_5: w0 = 42; w0 sdiv32 (-2) => -21;
        74 sdiv32_non_zero_imm_6: w0 = -42; w0 sdiv32 (-2) => 21;
        86 sdiv32_non_zero_imm_7: w0 = 42; w0 sdiv32 2 => 21;
        98 sdiv32_non_zero_imm_8: w0 = 41; w0 sdiv32 2 => 20;
        110 sdiv32_non_zero_reg_1: w0 = -41, w1 = 2; w0 sdiv32 w1 => -20;
        123 sdiv32_non_zero_reg_2: w0 = 41, w1 = -2; w0 sdiv32 w1 => -20;
        136 sdiv32_non_zero_reg_3: w0 = -41, w1 = -2; w0 sdiv32 w1 => 20;
        149 sdiv32_non_zero_reg_4: w0 = -42, w1 = 2; w0 sdiv32 w1 => -21;
        162 sdiv32_non_zero_reg_5: w0 = 42, w1 = -2; w0 sdiv32 w1 => -21;
        175 sdiv32_non_zero_reg_6: w0 = -42, w1 = -2; w0 sdiv32 w1 => 21;
        188 sdiv32_non_zero_reg_7: w0 = 42, w1 = 2; w0 sdiv32 w1 => 21;
        201 sdiv32_non_zero_reg_8: w0 = 41, w1 = 2; w0 sdiv32 w1 => 20;
        364 smod32_non_zero_imm_1: w0 = -41; w0 smod32 2 => -1;
        376 smod32_non_zero_imm_2: w0 = 41; w0 smod32 (-2) => 1;
        388 smod32_non_zero_imm_3: w0 = -41; w0 smod32 (-2) => -1;
        400 smod32_non_zero_imm_4: w0 = -42; w0 smod32 2 => 0;
        412 smod32_non_zero_imm_5: w0 = 42; w0 smod32 (-2) => 0;
        424 smod32_non_zero_imm_6: w0 = -42; w0 smod32 (-2) => 0;
        436 smod32_non_zero_reg_1: w0 = -41, w1 = 2; w0 smod32 w1 => -1;
        449 smod32_non_zero_reg_2: w0 = 41, w1 = -2; w0 smod32 w1 => 1;
        462 smod32_non_zero_reg_3: w0 = -41, w1 = -2; w0 smod32 w1 => -1;
        475 smod32_non_zero_reg_4: w0 = -42, w1 = 2; w0 smod32 w1 => 0;
        488 smod32_non_zero_reg_5: w0 = 42, w1 = -2; w0 smod32 w1 => 0;
        501 smod32_non_zero_reg_6: w0 = -42, w1 = -2; w0 smod32 w1 => 0;
    }

    r! {
        214 sdiv64_non_zero_imm_1: r0 = -41; r0 sdiv64 2 => -20;
        226 sdiv64_non_zero_imm_2: r0 = 41; r0 sdiv64 (-2) => -20;
        238 sdiv64_non_zero_imm_3: r0 = -41; r0 sdiv64 (-2) => 20;
        250 sdiv64_non_zero_imm_4: r0 = -42; r0 sdiv64 2 => -21;
        262 sdiv64_non_zero_imm_5: r0 = 42; r0 sdiv64 (-2) => -21;
        274 sdiv64_non_zero_imm_6: r0 = -42; r0 sdiv64 (-2) => 21;
        286 sdiv64_non_zero_reg_1: r0 = -41, r1 = 2; r0 sdiv64 r1 => -20;
        299 sdiv64_non_zero_reg_2: r0 = 41, r1 = -2; r0 sdiv64 r1 => -20;
        312 sdiv64_non_zero_reg_3: r0 = -41, r1 = -2; r0 sdiv64 r1 => 20;
        325 sdiv64_non_zero_reg_4: r0 = -42, r1 = 2; r0 sdiv64 r1 => -21;
        338 sdiv64_non_zero_reg_5: r0 = 42, r1 = -2; r0 sdiv64 r1 => -21;
        351 sdiv64_non_zero_reg_6: r0 = -42, r1 = -2; r0 sdiv64 r1 => 21;
        514 smod64_non_zero_imm_1: r0 = -41; r0 smod64 2 => -1;
        526 smod64_non_zero_imm_2: r0 = 41; r0 smod64 (-2) => 1;
        538 smod64_non_zero_imm_3: r0 = -41; r0 smod64 (-2) => -1;
        550 smod64_non_zero_imm_4: r0 = -42; r0 smod64 2 => 0;
        562 smod64_non_zero_imm_5: r0 = 42; r0 smod64 (-2) => -0;
        574 smod64_non_zero_imm_6: r0 = -42; r0 smod64 (-2) => 0;
        586 smod64_non_zero_imm_7: r0 = 42; r0 smod64 2 => 0;
        598 smod64_non_zero_imm_8: r0 = 41; r0 smod64 2 => 1;
        610 smod64_non_zero_reg_1: r0 = -41, r1 = 2; r0 smod64 r1 => -1;
        623 smod64_non_zero_reg_2: r0 = 41, r1 = -2; r0 smod64 r1 => 1;
        636 smod64_non_zero_reg_3: r0 = -41, r1 = -2; r0 smod64 r1 => -1;
        649 smod64_non_zero_reg_4: r0 = -42, r1 = 2; r0 smod64 r1 => 0;
        662 smod64_non_zero_reg_5: r0 = 42, r1 = -2; r0 smod64 r1 => 0;
        675 smod64_non_zero_reg_6: r0 = -42, r1 = -2; r0 smod64 r1 => 0;
        688 smod64_non_zero_reg_7: r0 = 42, r1 = 2; r0 smod64 r1 => 0;
        701 smod64_non_zero_reg_8: r0 = 41, r1 = 2; r0 smod64 r1 => 1;
    }
};

/// `progs/verifier_sdiv.c:714` to `:759`, the signed division and remainder
/// of `-1` by a zero register ("SDIV32, zero divisor", "SDIV64, zero
/// divisor", "SMOD32, zero divisor", "SMOD64, zero divisor"): the quotient
/// answers 0 and the remainder keeps `-1`. `__success __success_unpriv`
/// with `__retval(0)`, `__retval(0)`, `__retval(-1)` and `__retval(-1)`: the
/// kernel loads each program for both loaders.
const _: () = {
    #[inline(never)]
    fn sdiv32_zero_divisor() -> u64 {
        let _r0 = u64::from(42_u32);
        let r1 = u64::from(0_u32);
        let mut r2 = u64::from((-1_i32).cast_unsigned());
        r2 = u64::from(
            sdiv32(low32(r2).cast_signed(), low32(r1).cast_signed())
                .cast_unsigned(),
        );
        u64::from(low32(r2))
    }

    #[inline(never)]
    fn sdiv64_zero_divisor() -> u64 {
        let _r0: u64 = 42;
        let r1: u64 = 0;
        let mut r2 = (-1_i64).cast_unsigned();
        r2 = sdiv64(r2.cast_signed(), r1.cast_signed()).cast_unsigned();
        r2
    }

    #[inline(never)]
    fn smod32_zero_divisor() -> u64 {
        let _r0 = u64::from(42_u32);
        let r1 = u64::from(0_u32);
        let mut r2 = u64::from((-1_i32).cast_unsigned());
        r2 = u64::from(
            smod32(low32(r2).cast_signed(), low32(r1).cast_signed())
                .cast_unsigned(),
        );
        u64::from(low32(r2))
    }

    #[inline(never)]
    fn smod64_zero_divisor() -> u64 {
        let _r0: u64 = 42;
        let r1: u64 = 0;
        let mut r2 = (-1_i64).cast_unsigned();
        r2 = smod64(r2.cast_signed(), r1.cast_signed()).cast_unsigned();
        r2
    }

    holds!(
        sdiv32_zero_divisor,
        sdiv64_zero_divisor,
        smod32_zero_divisor,
        smod64_zero_divisor,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sdiv.c:774` to `:978`, the signed divisions by `-1`
/// ("SDIV64, overflow r/r, LLONG_MIN/-1", "SDIV64, r/r, small_val/-1",
/// "SDIV64, overflow r/i, LLONG_MIN/-1", "SDIV64, r/i, small_val/-1",
/// "SDIV32, overflow r/r, INT_MIN/-1", "SDIV32, r/r, small_val/-1",
/// "SDIV32, overflow r/i, INT_MIN/-1", "SDIV32, r/i, small_val/-1"):
/// `MIN s/ -1` answers `MIN` and `5 s/ -1` answers `-5`. The kernel
/// translates a register divisor to `r12 = r3; r12 += 1; if r12 > 0x1 goto
/// pc+4; if r12 == 0x0 goto pc+1; r2 = 0; r2 = -r2; goto pc+1; r2 s/= r3`
/// and an immediate `-1` to `r2 = -r2` (`__xlated` on `__arch_x86_64`).
/// `__success` with `__retval(1)`, `__retval(-5)`, `__retval(1)`,
/// `__retval(-5)`, `__retval(1)`, `__retval(5)`, `__retval(1)` and
/// `__retval(-5)`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn sdiv64_overflow_rr() -> u64 {
        let mut r2 = i64::MIN.cast_unsigned();
        let r3 = (-1_i64).cast_unsigned();
        let r4 = r2;
        r2 = sdiv64(r2.cast_signed(), r3.cast_signed()).cast_unsigned();
        let mut r0: u64 = 0;
        if r2 == r4 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn sdiv64_rr_divisor_neg_1() -> u64 {
        let mut r2: u64 = 5;
        let r3 = (-1_i64).cast_unsigned();
        r2 = sdiv64(r2.cast_signed(), r3.cast_signed()).cast_unsigned();
        r2
    }

    #[inline(never)]
    fn sdiv64_overflow_ri() -> u64 {
        let mut r2 = i64::MIN.cast_unsigned();
        let r4 = r2;
        r2 = sdiv64(r2.cast_signed(), -1).cast_unsigned();
        let mut r0: u64 = 0;
        if r2 == r4 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn sdiv64_ri_divisor_neg_1() -> u64 {
        let mut r2: u64 = 5;
        let _r4 = r2;
        r2 = sdiv64(r2.cast_signed(), -1).cast_unsigned();
        r2
    }

    #[inline(never)]
    fn sdiv32_overflow_rr() -> u64 {
        let mut r2 = u64::from(i32::MIN.cast_unsigned());
        let r3 = u64::from((-1_i32).cast_unsigned());
        let r4 = u64::from(low32(r2));
        r2 = u64::from(
            sdiv32(low32(r2).cast_signed(), low32(r3).cast_signed())
                .cast_unsigned(),
        );
        let mut r0: u64 = 0;
        if low32(r2) == low32(r4) {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn sdiv32_rr_divisor_neg_1() -> u64 {
        let mut r2 = u64::from((-5_i32).cast_unsigned());
        let r3 = u64::from((-1_i32).cast_unsigned());
        let _r4 = u64::from(low32(r2));
        r2 = u64::from(
            sdiv32(low32(r2).cast_signed(), low32(r3).cast_signed())
                .cast_unsigned(),
        );
        u64::from(low32(r2))
    }

    #[inline(never)]
    fn sdiv32_overflow_ri() -> u64 {
        let mut r2 = u64::from(i32::MIN.cast_unsigned());
        let r4 = u64::from(low32(r2));
        r2 = u64::from(sdiv32(low32(r2).cast_signed(), -1).cast_unsigned());
        let mut r0: u64 = 0;
        if low32(r2) == low32(r4) {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn sdiv32_ri_divisor_neg_1() -> u64 {
        let mut r2 = u64::from(5_u32);
        let _r4 = u64::from(low32(r2));
        r2 = u64::from(sdiv32(low32(r2).cast_signed(), -1).cast_unsigned());
        u64::from(low32(r2))
    }

    holds!(
        sdiv64_overflow_rr,
        sdiv64_rr_divisor_neg_1,
        sdiv64_overflow_ri,
        sdiv64_ri_divisor_neg_1,
        sdiv32_overflow_rr,
        sdiv32_rr_divisor_neg_1,
        sdiv32_overflow_ri,
        sdiv32_ri_divisor_neg_1,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sdiv.c:1000` to `:1190`, the signed remainders by `-1`
/// ("SMOD64, overflow r/r, LLONG_MIN/-1", "SMOD64, r/r, small_val/-1",
/// "SMOD64, overflow r/i, LLONG_MIN/-1", "SMOD64, r/i, small_val/-1",
/// "SMOD32, overflow r/r, INT_MIN/-1", "SMOD32, r/r, small_val/-1",
/// "SMOD32, overflow r/i, INT_MIN/-1", "SMOD32, r/i, small_val/-1"): each
/// answers 0. The kernel translates a register divisor to `r12 = r3;
/// r12 += 1; if r12 > 0x1 goto pc+3; if r12 == 0x1 goto pc+3; w2 = 0; goto
/// pc+1; r2 s%= r3` and an immediate `-1` to `w2 = 0` (`__xlated` on
/// `__arch_x86_64`). `__success __retval(0)`: the kernel loads each
/// program.
const _: () = {
    #[inline(never)]
    fn smod64_overflow_rr() -> u64 {
        let mut r2 = i64::MIN.cast_unsigned();
        let r3 = (-1_i64).cast_unsigned();
        let _r4 = r2;
        r2 = smod64(r2.cast_signed(), r3.cast_signed()).cast_unsigned();
        r2
    }

    #[inline(never)]
    fn smod64_rr_divisor_neg_1() -> u64 {
        let mut r2: u64 = 5;
        let r3 = (-1_i64).cast_unsigned();
        let _r4 = r2;
        r2 = smod64(r2.cast_signed(), r3.cast_signed()).cast_unsigned();
        r2
    }

    #[inline(never)]
    fn smod64_overflow_ri() -> u64 {
        let mut r2 = i64::MIN.cast_unsigned();
        let _r4 = r2;
        r2 = smod64(r2.cast_signed(), -1).cast_unsigned();
        r2
    }

    #[inline(never)]
    fn smod64_ri_divisor_neg_1() -> u64 {
        let mut r2: u64 = 5;
        let _r4 = r2;
        r2 = smod64(r2.cast_signed(), -1).cast_unsigned();
        r2
    }

    #[inline(never)]
    fn smod32_overflow_rr() -> u64 {
        let mut r2 = u64::from(i32::MIN.cast_unsigned());
        let r3 = u64::from((-1_i32).cast_unsigned());
        let _r4 = u64::from(low32(r2));
        r2 = u64::from(
            smod32(low32(r2).cast_signed(), low32(r3).cast_signed())
                .cast_unsigned(),
        );
        r2
    }

    #[inline(never)]
    fn smod32_rr_divisor_neg_1() -> u64 {
        let mut r2 = u64::from((-5_i32).cast_unsigned());
        let r3 = u64::from((-1_i32).cast_unsigned());
        let _r4 = u64::from(low32(r2));
        r2 = u64::from(
            smod32(low32(r2).cast_signed(), low32(r3).cast_signed())
                .cast_unsigned(),
        );
        r2
    }

    #[inline(never)]
    fn smod32_overflow_ri() -> u64 {
        let mut r2 = u64::from(i32::MIN.cast_unsigned());
        let _r4 = u64::from(low32(r2));
        r2 = u64::from(smod32(low32(r2).cast_signed(), -1).cast_unsigned());
        r2
    }

    #[inline(never)]
    fn smod32_ri_divisor_neg_1() -> u64 {
        let mut r2 = u64::from(5_u32);
        let _r4 = u64::from(low32(r2));
        r2 = u64::from(smod32(low32(r2).cast_signed(), -1).cast_unsigned());
        u64::from(low32(r2))
    }

    holds!(
        smod64_overflow_rr,
        smod64_rr_divisor_neg_1,
        smod64_overflow_ri,
        smod64_ri_divisor_neg_1,
        smod32_overflow_rr,
        smod32_rr_divisor_neg_1,
        smod32_overflow_ri,
        smod32_ri_divisor_neg_1,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sdiv.c:1212` to `:1255`, `INT_MIN` divided by 2 and its
/// remainders by 2 and by `-2` ("SDIV32, INT_MIN divided by 2, imm",
/// "SDIV32, INT_MIN divided by 2, reg", "SMOD32, INT_MIN modulo 2, imm",
/// "SMOD32, INT_MIN modulo -2, imm"). `__success __success_unpriv` with
/// `__retval(-1073741824)` twice and `__retval(0)` twice: the kernel loads
/// each program for both loaders.
const _: () = {
    #[inline(never)]
    fn sdiv32_int_min_div_2_imm() -> u64 {
        let mut r0 = u64::from(i32::MIN.cast_unsigned());
        r0 = u64::from(sdiv32(low32(r0).cast_signed(), 2).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn sdiv32_int_min_div_2_reg() -> u64 {
        let mut r0 = u64::from(i32::MIN.cast_unsigned());
        let r1 = u64::from(2_u32);
        r0 = u64::from(
            sdiv32(low32(r0).cast_signed(), low32(r1).cast_signed())
                .cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn smod32_int_min_mod_2_imm() -> u64 {
        let mut r0 = u64::from(i32::MIN.cast_unsigned());
        r0 = u64::from(smod32(low32(r0).cast_signed(), 2).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn smod32_int_min_mod_neg2_imm() -> u64 {
        let mut r0 = u64::from(i32::MIN.cast_unsigned());
        r0 = u64::from(smod32(low32(r0).cast_signed(), -2).cast_unsigned());
        r0
    }

    holds!(
        sdiv32_int_min_div_2_imm,
        sdiv32_int_min_div_2_reg,
        smod32_int_min_mod_2_imm,
        smod32_int_min_mod_neg2_imm,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sdiv.c:1272`, `dummy_test` ("cpuv4 is not supported by
/// compiler or jit, use a dummy test"): the program a compiler without the
/// cpuv4 instructions builds in place of the file, returning 0.
/// `__success`: the kernel loads it.
const _: () = {
    #[inline(never)]
    fn dummy_test() -> u64 {
        0
    }

    holds!(dummy_test => [LinuxSafe, XDP]);
};

/// `progs/verifier_div_mod_bounds.c:14` to `:626`, the unsigned divisions
/// and remainders of a masked random number (`w1 = w0; w1 &= 8; w1 |= 1`,
/// so `w1` is 1 or 9): "UDIV32, positive divisor", "UDIV32, zero divisor",
/// "UDIV64, positive divisor", "UDIV64, zero divisor", "UMOD32, positive
/// divisor", "UMOD32, positive divisor, small dividend", "UMOD32, zero
/// divisor", "UMOD64, positive divisor", "UMOD64, positive divisor, small
/// dividend", "UMOD64, zero divisor". The kernel tracks the result (`__msg("w1
/// /= 3 {{.*}}; R1=scalar(smin=smin32=0,smax=umax=smax32=umax32=3,
/// var_off=(0x0; 0x3))")`, `__msg("w1 /= w2 {{.*}}; R1=0")`, `__msg("w1 %=
/// 3 {{.*}}; R1=scalar(smin=smin32=0,smax=umax=smax32=umax32=2,
/// var_off=(0x0; 0x3))")`, `__msg("w1 %= 10 {{.*}};
/// R1=scalar(smin=umin=smin32=umin32=1,smax=umax=smax32=umax32=9,
/// var_off=(0x1; 0x8))")` and the `r` forms), so the read through the
/// scalar `r1` stands on a dead path. `if w1 & 1 != 1 goto` reads as the
/// jump on a clear bit 0. `__success __retval(0) __log_level(2)`: the
/// kernel loads each program.
const _: () = {
    #[inline(never)]
    fn udiv32_pos_divisor(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        r1 = u64::from(low32(r1) & 8);
        r1 = u64::from(low32(r1) | 1);
        r1 = u64::from(div32(low32(r1), 3));
        if low32(r1) > 3 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn udiv32_zero_divisor(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        r1 = u64::from(low32(r1) & 8);
        r1 = u64::from(low32(r1) | 1);
        let r2 = u64::from(0_u32);
        r1 = u64::from(div32(low32(r1), low32(r2)));
        if low32(r1) != 0 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn udiv64_pos_divisor(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        r1 &= 8;
        r1 |= 1;
        r1 = div64(r1, 3);
        if r1 > 3 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn udiv64_zero_divisor(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        r1 &= 8;
        r1 |= 1;
        let r2: u64 = 0;
        r1 = div64(r1, r2);
        if r1 != 0 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn umod32_pos_divisor(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        r1 = u64::from(low32(r1) & 8);
        r1 = u64::from(low32(r1) | 1);
        r1 = u64::from(mod32(low32(r1), 3));
        if low32(r1) > 3 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn umod32_pos_divisor_unchanged(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        r1 = u64::from(low32(r1) & 8);
        r1 = u64::from(low32(r1) | 1);
        r1 = u64::from(mod32(low32(r1), 10));
        if low32(r1) < 1 {
            return ended();
        }
        if low32(r1) > 9 {
            return ended();
        }
        if low32(r1) & 1 != 1 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn umod32_zero_divisor(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        r1 = u64::from(low32(r1) & 8);
        r1 = u64::from(low32(r1) | 1);
        let r2 = u64::from(0_u32);
        r1 = u64::from(mod32(low32(r1), low32(r2)));
        if low32(r1) < 1 {
            return ended();
        }
        if low32(r1) > 9 {
            return ended();
        }
        if low32(r1) & 1 != 1 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn umod64_pos_divisor(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        r1 &= 8;
        r1 |= 1;
        r1 = mod64(r1, 3);
        if r1 > 3 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn umod64_pos_divisor_unchanged(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        r1 &= 8;
        r1 |= 1;
        r1 = mod64(r1, 10);
        if r1 < 1 {
            return ended();
        }
        if r1 > 9 {
            return ended();
        }
        if r1 & 1 != 1 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn umod64_zero_divisor(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        r1 &= 8;
        r1 |= 1;
        let r2: u64 = 0;
        r1 = mod64(r1, r2);
        if r1 < 1 {
            return ended();
        }
        if r1 > 9 {
            return ended();
        }
        if r1 & 1 != 1 {
            return ended();
        }
        0
    }

    holds!(
        udiv32_pos_divisor,
        udiv32_zero_divisor,
        udiv64_pos_divisor,
        udiv64_zero_divisor,
        umod32_pos_divisor,
        umod32_pos_divisor_unchanged,
        umod32_zero_divisor,
        umod64_pos_divisor,
        umod64_pos_divisor_unchanged,
        umod64_zero_divisor,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_div_mod_bounds.c:104` to `:1086`, the signed divisions
/// and remainders of a random number the program bounds on both sides. Each
/// row spells one program: `w1 = w0` (or `r1 = r0`), the two guards that
/// leave for `l0` (`r0 = 0; exit`), the operation with its constant
/// divisor or the zero register `w2`, and the two checks that leave for
/// `l1`, the read through the scalar `r1`. The kernel tracks the result
/// inside the checked range (`__msg("w1 s/= 3 {{.*}};
/// R1=scalar(smin=umin=smin32=umin32=2,smax=umax=smax32=umax32=3,
/// var_off=(0x2; 0x1))")` and its siblings, one per program), so the read
/// stands on a dead path. `__success __retval(0) __log_level(2)`: the
/// kernel loads each program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro w($(
        $line:literal $name:ident:
            [$guard1:tt $bound1:literal, $guard2:tt $bound2:literal]
            $operation:ident $divisor:tt
            [$check1:tt $limit1:literal, $check2:tt $limit2:literal];
    )+) {
        $(
            #[inline(never)]
            fn $name(random: u32) -> u64 {
                let mut r1 = u64::from(random);
                if low32(r1).cast_signed() $guard1 $bound1 {
                    return 0;
                }
                if low32(r1).cast_signed() $guard2 $bound2 {
                    return 0;
                }
                r1 = u64::from(
                    $operation(low32(r1).cast_signed(), divisor32!($divisor))
                        .cast_unsigned(),
                );
                if low32(r1).cast_signed() $check1 $limit1 {
                    return ended();
                }
                if low32(r1).cast_signed() $check2 $limit2 {
                    return ended();
                }
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro r($(
        $line:literal $name:ident:
            [$guard1:tt $bound1:literal, $guard2:tt $bound2:literal]
            $operation:ident $divisor:tt
            [$check1:tt $limit1:literal, $check2:tt $limit2:literal];
    )+) {
        $(
            #[inline(never)]
            fn $name(random: u32) -> u64 {
                let mut r1 = u64::from(random);
                if r1.cast_signed() $guard1 $bound1 {
                    return 0;
                }
                if r1.cast_signed() $guard2 $bound2 {
                    return 0;
                }
                r1 = $operation(r1.cast_signed(), divisor64!($divisor))
                    .cast_unsigned();
                if r1.cast_signed() $check1 $limit1 {
                    return ended();
                }
                if r1.cast_signed() $check2 $limit2 {
                    return ended();
                }
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    w! {
        104 sdiv32_pos_divisor_1: [< 8, > 10] sdiv32 3 [< 2, > 3];
        127 sdiv32_pos_divisor_2: [> -8, < -10] sdiv32 3 [< -3, > -2];
        150 sdiv32_pos_divisor_3: [< -8, > 10] sdiv32 3 [< -2, > 3];
        173 sdiv32_neg_divisor_1: [< 8, > 10] sdiv32 (-3) [< -3, > -2];
        196 sdiv32_neg_divisor_2: [> -8, < -10] sdiv32 (-3) [< 2, > 3];
        219 sdiv32_neg_divisor_3: [< -8, > 10] sdiv32 (-3) [< -3, > 2];
        651 smod32_pos_divisor_1: [< 8, > 10] smod32 3 [< 0, > 2];
        674 smod32_pos_divisor_2: [> -8, < -10] smod32 3 [< -2, > 0];
        697 smod32_pos_divisor_3: [< -8, > 10] smod32 3 [< -2, > 2];
        720 smod32_pos_divisor_unchanged:
            [< -8, > 10] smod32 11 [< -8, > 10];
        743 smod32_neg_divisor_1: [< 8, > 10] smod32 (-3) [< 0, > 2];
        766 smod32_neg_divisor_2: [> -8, < -10] smod32 (-3) [< -2, > 0];
        789 smod32_neg_divisor_3: [< -8, > 10] smod32 (-3) [< -2, > 2];
        812 smod32_neg_divisor_unchanged:
            [< -8, > 10] smod32 (-11) [< -8, > 10];
    }

    r! {
        306 sdiv64_pos_divisor_1: [< 8, > 10] sdiv64 3 [< 2, > 3];
        329 sdiv64_pos_divisor_2: [> -8, < -10] sdiv64 3 [< -3, > -2];
        352 sdiv64_pos_divisor_3: [< -8, > 10] sdiv64 3 [< -2, > 3];
        375 sdiv64_neg_divisor_1: [< 8, > 10] sdiv64 (-3) [< -3, > -2];
        398 sdiv64_neg_divisor_2: [> -8, < -10] sdiv64 (-3) [< 2, > 3];
        421 sdiv64_neg_divisor_3: [< -8, > 10] sdiv64 (-3) [< -3, > 2];
        902 smod64_pos_divisor_1: [< 8, > 10] smod64 3 [< 0, > 2];
        925 smod64_pos_divisor_2: [> -8, < -10] smod64 3 [< -2, > 0];
        948 smod64_pos_divisor_3: [< -8, > 10] smod64 3 [< -2, > 2];
        971 smod64_pos_divisor_unchanged:
            [< -8, > 10] smod64 11 [< -8, > 10];
        994 smod64_neg_divisor_1: [< 8, > 10] smod64 (-3) [< 0, > 2];
        1017 smod64_neg_divisor_2: [> -8, < -10] smod64 (-3) [< -2, > 0];
        1040 smod64_neg_divisor_3: [< -8, > 10] smod64 (-3) [< -2, > 2];
        1063 smod64_neg_divisor_unchanged:
            [< -8, > 10] smod64 (-11) [< -8, > 10];
    }
};

/// `progs/verifier_div_mod_bounds.c:242`, `:444`, `:835` and `:1086`,
/// `sdiv32_zero_divisor`, `sdiv64_zero_divisor`, `smod32_zero_divisor` and
/// `smod64_zero_divisor` ("SDIV32, zero divisor", "SDIV64, zero divisor",
/// "SMOD32, zero divisor", "SMOD64, zero divisor"): the signed quotient of
/// the masked `w1` by a zero `w2` answers 0 (`__msg("w1 s/= w2 {{.*}};
/// R1=0")`), and the signed remainder of a `w1` inside `[-8, 10]` keeps it
/// (`__msg("w1 s%= w2 {{.*}}; R1=scalar(smin=0,smax=umax=0xffffffff,
/// smin32=-8,smax32=10,var_off=(0x0; 0xffffffff))")`), so the read through
/// the scalar `r1` stands on a dead path. `__success __retval(0)
/// __log_level(2)`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn sdiv32_zero_divisor(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        r1 = u64::from(low32(r1) & 8);
        r1 = u64::from(low32(r1) | 1);
        let r2 = u64::from(0_u32);
        r1 = u64::from(
            sdiv32(low32(r1).cast_signed(), low32(r2).cast_signed())
                .cast_unsigned(),
        );
        if low32(r1) != 0 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn sdiv64_zero_divisor(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        r1 &= 8;
        r1 |= 1;
        let r2: u64 = 0;
        r1 = sdiv64(r1.cast_signed(), r2.cast_signed()).cast_unsigned();
        if r1 != 0 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn smod32_zero_divisor(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        if low32(r1).cast_signed() < -8 {
            return 0;
        }
        if low32(r1).cast_signed() > 10 {
            return 0;
        }
        let r2 = u64::from(0_u32);
        r1 = u64::from(
            smod32(low32(r1).cast_signed(), low32(r2).cast_signed())
                .cast_unsigned(),
        );
        if low32(r1).cast_signed() < -8 {
            return ended();
        }
        if low32(r1).cast_signed() > 10 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn smod64_zero_divisor(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        if r1.cast_signed() < -8 {
            return 0;
        }
        if r1.cast_signed() > 10 {
            return 0;
        }
        let r2: u64 = 0;
        r1 = smod64(r1.cast_signed(), r2.cast_signed()).cast_unsigned();
        if r1.cast_signed() < -8 {
            return ended();
        }
        if r1.cast_signed() > 10 {
            return ended();
        }
        0
    }

    holds!(
        sdiv32_zero_divisor,
        sdiv64_zero_divisor,
        smod32_zero_divisor,
        smod64_zero_divisor,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_div_mod_bounds.c:265`, `:467`, `:859` and `:1110`,
/// `sdiv32_overflow_1`, `sdiv64_overflow_1`, `smod32_overflow_1` and
/// `smod64_overflow_1` ("SDIV32, overflow (S32_MIN/-1)", "SDIV64, overflow
/// (S64_MIN/-1)", "SMOD32, overflow (S32_MIN%-1)", "SMOD64, overflow
/// (S64_MIN%-1)"): a random number at or below `MIN + 10`, divided by `-1`,
/// reaches past the signed range, so the kernel widens the quotient
/// (`__msg("w1 s/= -1 {{.*}}; R1=scalar(smin=0,smax=umax=0xffffffff,
/// var_off=(0x0; 0xffffffff))")`, `__msg("r1 s/= -1 {{.*}}; R1=scalar()")`)
/// and answers 0 for the remainder (`__msg("w1 s%= -1 {{.*}}; R1=0")`), so
/// the read through the scalar `r1` stands on a dead path. `__success
/// __retval(0) __log_level(2)`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn sdiv32_overflow_1(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        let mut r2 = u64::from(i32::MIN.cast_unsigned());
        r2 = u64::from(low32(r2).wrapping_add(10));
        if low32(r1).cast_signed() <= low32(r2).cast_signed() {
            r1 = u64::from(sdiv32(low32(r1).cast_signed(), -1).cast_unsigned());
            r2 = r1;
        }
        let _ = r2;
        0
    }

    #[inline(never)]
    fn sdiv64_overflow_1(time: u64) -> u64 {
        let mut r1 = time;
        let mut r2 = i64::MIN.cast_unsigned();
        r2 = r2.wrapping_add(10);
        if r1.cast_signed() <= r2.cast_signed() {
            r1 = sdiv64(r1.cast_signed(), -1).cast_unsigned();
            r2 = r1;
        }
        let _ = r2;
        0
    }

    #[inline(never)]
    fn smod32_overflow_1(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        let mut r2 = u64::from(i32::MIN.cast_unsigned());
        r2 = u64::from(low32(r2).wrapping_add(10));
        if low32(r1).cast_signed() <= low32(r2).cast_signed() {
            r1 = u64::from(smod32(low32(r1).cast_signed(), -1).cast_unsigned());
            if low32(r1) != 0 {
                return ended();
            }
        }
        0
    }

    #[inline(never)]
    fn smod64_overflow_1(time: u64) -> u64 {
        let mut r1 = time;
        let mut r2 = i64::MIN.cast_unsigned();
        r2 = r2.wrapping_add(10);
        if r1.cast_signed() <= r2.cast_signed() {
            r1 = smod64(r1.cast_signed(), -1).cast_unsigned();
            if r1 != 0 {
                return ended();
            }
        }
        0
    }

    holds!(
        sdiv32_overflow_1,
        sdiv64_overflow_1,
        smod32_overflow_1,
        smod64_overflow_1,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_div_mod_bounds.c:287`, `:489`, `:883` and `:1134`,
/// `sdiv32_overflow_2`, `sdiv64_overflow_2`, `smod32_overflow_2` and
/// `smod64_overflow_2` ("SDIV32, overflow (S32_MIN/-1), constant dividend",
/// "SDIV64, overflow (S64_MIN/-1), constant dividend", "SMOD32, overflow
/// (S32_MIN%-1), constant dividend", "SMOD64, overflow (S64_MIN%-1),
/// constant dividend"): `MIN s/ -1` answers `MIN` (`__msg("w1 s/= -1 {{.*}};
/// R1=0x80000000")`, `__msg("r1 s/= -1 {{.*}}; R1=0x8000000000000000")`)
/// and `MIN s% -1` answers 0 (`__msg("w1 s%= -1 {{.*}}; R1=0")`), so the
/// read through the scalar `r1` stands on a dead path. `__success
/// __retval(0) __log_level(2)`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn sdiv32_overflow_2() -> u64 {
        let mut r1 = u64::from(i32::MIN.cast_unsigned());
        r1 = u64::from(sdiv32(low32(r1).cast_signed(), -1).cast_unsigned());
        if low32(r1) != i32::MIN.cast_unsigned() {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn sdiv64_overflow_2() -> u64 {
        let mut r1 = i64::MIN.cast_unsigned();
        r1 = sdiv64(r1.cast_signed(), -1).cast_unsigned();
        let r2 = i64::MIN.cast_unsigned();
        if r1 != r2 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn smod32_overflow_2() -> u64 {
        let mut r1 = u64::from(i32::MIN.cast_unsigned());
        r1 = u64::from(smod32(low32(r1).cast_signed(), -1).cast_unsigned());
        if low32(r1) != 0 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn smod64_overflow_2() -> u64 {
        let mut r1 = i64::MIN.cast_unsigned();
        r1 = smod64(r1.cast_signed(), -1).cast_unsigned();
        if r1 != 0 {
            return ended();
        }
        0
    }

    holds!(
        sdiv32_overflow_2,
        sdiv64_overflow_2,
        smod32_overflow_2,
        smod64_overflow_2,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/jit.c:130`, "jit: various div tests": the unsigned divisions
/// and remainders of `0xeeff0d413122` by `0xfefeee`, of `0xfefeee` by
/// `0xbeef` and by `0x2b`, of a register by itself, each compared with its
/// constant answer, the `mov r0 = 1; exit` of a wrong answer standing on a
/// path the kernel walks as dead. `.result = ACCEPT, .retval = 2`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jit_various_div_tests() -> u64 {
        let mut r2: u64 = 0xefeffe;
        let mut r0: u64 = 0xeeff0d413122;
        let mut r1: u64 = 0xfefeee;
        r0 = div64(r0, r1);
        if r0 != r2 {
            return 1;
        }
        let mut r3: u64 = 0xeeff0d413122;
        r3 = div64(r3, 0xfefeee);
        if r3 != r2 {
            return 1;
        }
        r2 = 0xaa93;
        r1 = mod64(r1, 0xbeef);
        if r1 != r2 {
            return 1;
        }
        r1 = 0xfefeee;
        r3 = 0xbeef;
        r1 = mod64(r1, r3);
        if r1 != r2 {
            return 1;
        }
        r2 = 0x5ee1d;
        r1 = 0xfefeee;
        r3 = 0x2b;
        r1 = u64::from(div32(low32(r1), low32(r3)));
        if r1 != r2 {
            return 1;
        }
        r1 = u64::from(div32(low32(r1), low32(r1)));
        if r1 != 1 {
            return 1;
        }
        r2 = mod64(r2, r2);
        if r2 != 0 {
            return 1;
        }
        2
    }

    holds!(jit_various_div_tests => [LinuxSafe, XDP]);
};

/// The divisor of a `w` division row: a register reads its low 32 bits
/// as a signed number, and an immediate reads as the source spells it.
#[rustc_macro_transparency = "semiopaque"]
macro divisor32 {
    (($immediate:literal)) => {
        $immediate
    },
    ($register:ident) => {
        low32($register).cast_signed()
    },
    ($immediate:literal) => {
        $immediate
    },
}

/// The divisor of an `r` division row: a register reads as a signed
/// number, and an immediate reads as the source spells it.
#[rustc_macro_transparency = "semiopaque"]
macro divisor64 {
    (($immediate:literal)) => {
        $immediate
    },
    ($register:ident) => {
        $register.cast_signed()
    },
    ($immediate:literal) => {
        $immediate
    },
}

/// `progs/twfw.c:10` to `:58`, `twfw_verifier` (`cgroup_skb/ingress`): the
/// value of `tiers` (`struct twfw_tier_value`, `unsigned long mask[1]`) and
/// of `rules` (`struct rule`, `uint8_t seqnum`) at the key 0, each
/// returning 1 at a null answer; for `seqnum < TWFW_MAX_TIERS` (64) it
/// reads `tier->mask[rule->seqnum / 64]`, the index the kernel bounds to 0
/// from the division, and returns 0 for a nonzero mask, 1 otherwise.
/// `prog_tests/bpf_verif_scale.c` states `scale_test("twfw.bpf.o",
/// BPF_PROG_TYPE_CGROUP_SKB, false)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn twfw_verifier(
        _skb: *const u8,
        tier: Option<&[u64; 1]>,
        rule: Option<&[u8; 1]>,
    ) -> u64 {
        let Some(tier) = tier else {
            return bounded(1, 0, 1);
        };
        let Some(rule) = rule else {
            return bounded(1, 0, 1);
        };
        if rule[0] < 64 {
            let mask = tier[offset(div64(u64::from(rule[0]), 64))];
            if mask != 0 {
                return bounded(0, 0, 1);
            }
        }
        bounded(1, 0, 1)
    }

    holds!(twfw_verifier => [LinuxSafe, XDP]);
};
