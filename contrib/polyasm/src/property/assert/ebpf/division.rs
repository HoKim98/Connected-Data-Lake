use core::polyasm::ebpf::{execute, instruction};

use super::*;

/// Scalar and memory operations from `progs/verifier_div0.c:8`.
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
        mod64_by_0_zero_check     => [LinuxSafe, XDP]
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
        _0_zero_check_2_cls_3     => [LinuxSafe, XDP]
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
        mod64_overflow_check_2     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_sdiv.c:714`.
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
        smod64_zero_divisor     => [LinuxSafe, XDP]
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
        sdiv32_ri_divisor_neg_1     => [LinuxSafe, XDP]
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
        smod32_ri_divisor_neg_1     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_sdiv.c:1212`.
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
        smod32_int_min_mod_neg2_imm     => [LinuxSafe, XDP]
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

    holds!(dummy_test      => [LinuxSafe, XDP]);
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
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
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
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn udiv64_pos_divisor(random: u64) -> u64 {
        let mut r1 = random;
        r1 &= 8;
        r1 |= 1;
        r1 = div64(r1, 3);
        if r1 > 3 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn udiv64_zero_divisor(random: u64) -> u64 {
        let mut r1 = random;
        r1 &= 8;
        r1 |= 1;
        let r2: u64 = 0;
        r1 = div64(r1, r2);
        if r1 != 0 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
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
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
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
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        if low32(r1) > 9 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        if low32(r1) & 1 != 1 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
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
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        if low32(r1) > 9 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        if low32(r1) & 1 != 1 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn umod64_pos_divisor(random: u64) -> u64 {
        let mut r1 = random;
        r1 &= 8;
        r1 |= 1;
        r1 = mod64(r1, 3);
        if r1 > 3 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn umod64_pos_divisor_unchanged(random: u64) -> u64 {
        let mut r1 = random;
        r1 &= 8;
        r1 |= 1;
        r1 = mod64(r1, 10);
        if r1 < 1 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        if r1 > 9 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        if r1 & 1 != 1 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn umod64_zero_divisor(random: u64) -> u64 {
        let mut r1 = random;
        r1 &= 8;
        r1 |= 1;
        let r2: u64 = 0;
        r1 = mod64(r1, r2);
        if r1 < 1 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        if r1 > 9 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        if r1 & 1 != 1 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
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
        umod64_zero_divisor     => [LinuxSafe, XDP]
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
            fn $name( random: u32,) -> u64 {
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
                    return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
                }
                if low32(r1).cast_signed() $check2 $limit2 {
                    return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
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
            fn $name( random: u64,) -> u64 {
                let mut r1 = random;
                if r1.cast_signed() $guard1 $bound1 {
                    return 0;
                }
                if r1.cast_signed() $guard2 $bound2 {
                    return 0;
                }
                r1 = $operation(r1.cast_signed(), divisor64!($divisor))
                    .cast_unsigned();
                if r1.cast_signed() $check1 $limit1 {
                    return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
                }
                if r1.cast_signed() $check2 $limit2 {
                    return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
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
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn sdiv64_zero_divisor(random: u64) -> u64 {
        let mut r1 = random;
        r1 &= 8;
        r1 |= 1;
        let r2: u64 = 0;
        r1 = sdiv64(r1.cast_signed(), r2.cast_signed()).cast_unsigned();
        if r1 != 0 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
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
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        if low32(r1).cast_signed() > 10 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn smod64_zero_divisor(random: u64) -> u64 {
        let mut r1 = random;
        if r1.cast_signed() < -8 {
            return 0;
        }
        if r1.cast_signed() > 10 {
            return 0;
        }
        let r2: u64 = 0;
        r1 = smod64(r1.cast_signed(), r2.cast_signed()).cast_unsigned();
        if r1.cast_signed() < -8 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        if r1.cast_signed() > 10 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    holds!(
        sdiv32_zero_divisor,
        sdiv64_zero_divisor,
        smod32_zero_divisor,
        smod64_zero_divisor     => [LinuxSafe, XDP]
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
                return load64(
                    core::ptr::with_exposed_provenance(offset(r1)),
                    0,
                );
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
                return load64(
                    core::ptr::with_exposed_provenance(offset(r1)),
                    0,
                );
            }
        }
        0
    }

    holds!(
        sdiv32_overflow_1,
        sdiv64_overflow_1,
        smod32_overflow_1,
        smod64_overflow_1     => [LinuxSafe, XDP]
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
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn sdiv64_overflow_2() -> u64 {
        let mut r1 = i64::MIN.cast_unsigned();
        r1 = sdiv64(r1.cast_signed(), -1).cast_unsigned();
        let r2 = i64::MIN.cast_unsigned();
        if r1 != r2 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn smod32_overflow_2() -> u64 {
        let mut r1 = u64::from(i32::MIN.cast_unsigned());
        r1 = u64::from(smod32(low32(r1).cast_signed(), -1).cast_unsigned());
        if low32(r1) != 0 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn smod64_overflow_2() -> u64 {
        let mut r1 = i64::MIN.cast_unsigned();
        r1 = smod64(r1.cast_signed(), -1).cast_unsigned();
        if r1 != 0 {
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    holds!(
        sdiv32_overflow_2,
        sdiv64_overflow_2,
        smod32_overflow_2,
        smod64_overflow_2     => [LinuxSafe, XDP]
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

    holds!(jit_various_div_tests      => [LinuxSafe, XDP]);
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

    holds!(twfw_verifier      => [LinuxSafe, XDP]);
};

/// Encoded `3rd/ubpf/tests/div-by-zero-imm.data`, `div64-by-zero-imm.data`,
/// `mod-by-zero-imm.data` and `mod64-by-zero-imm.data`.
/// Immediate zero retains its EBPF result and its LinuxSafe/XDP rejection.
/// The positive counterparts distinguish immediate two from register zero.
const _: () = {
    #[inline(never)]
    fn div_by_zero_imm() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0x34, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0);
        result
    }

    #[inline(never)]
    fn div_by_zero_imm_kernel() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0x34, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn div_by_nonzero_imm() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0x34, 0, 0, 0, 2),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0);
        result
    }

    #[inline(never)]
    fn div_by_zero_reg_instruction() -> u64 {
        const PROGRAM: [u64; 4] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0xb4, 1, 0, 0, 0),
            instruction(0x3c, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0);
        result
    }

    #[inline(never)]
    fn div64_by_zero_imm() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0x37, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0);
        result
    }

    #[inline(never)]
    fn div64_by_zero_imm_kernel() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0x37, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn div64_by_nonzero_imm() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0x37, 0, 0, 0, 2),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0);
        result
    }

    #[inline(never)]
    fn div64_by_zero_reg_instruction() -> u64 {
        const PROGRAM: [u64; 4] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0xb4, 1, 0, 0, 0),
            instruction(0x3f, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0);
        result
    }

    #[inline(never)]
    fn mod_by_zero_imm() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0x94, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 1);
        result
    }

    #[inline(never)]
    fn mod_by_zero_imm_kernel() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0x94, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn mod_by_nonzero_imm() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0x94, 0, 0, 0, 2),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 1);
        result
    }

    #[inline(never)]
    fn mod_by_zero_reg_instruction() -> u64 {
        const PROGRAM: [u64; 4] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0xb4, 1, 0, 0, 0),
            instruction(0x9c, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 1);
        result
    }

    #[inline(never)]
    fn mod64_by_zero_imm() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0x97, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 1);
        result
    }

    #[inline(never)]
    fn mod64_by_zero_imm_kernel() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0x97, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn mod64_by_nonzero_imm() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0x97, 0, 0, 0, 2),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 1);
        result
    }

    #[inline(never)]
    fn mod64_by_zero_reg_instruction() -> u64 {
        const PROGRAM: [u64; 4] = [
            instruction(0xb4, 0, 0, 0, 1),
            instruction(0xb4, 1, 0, 0, 0),
            instruction(0x9f, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 1);
        result
    }

    holds!(div_by_zero_imm, div64_by_zero_imm, mod_by_zero_imm, mod64_by_zero_imm => [EBPF]);
    breaks!(div_by_zero_imm_kernel, div64_by_zero_imm_kernel, mod_by_zero_imm_kernel, mod64_by_zero_imm_kernel => [LinuxSafe, XDP]);
    holds!(div_by_nonzero_imm, div_by_zero_reg_instruction, div64_by_nonzero_imm, div64_by_zero_reg_instruction, mod_by_nonzero_imm, mod_by_zero_reg_instruction, mod64_by_nonzero_imm, mod64_by_zero_reg_instruction => [EBPF, LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/div-by-zero-reg.data`, `sdiv32-by-zero.data`,
/// `sdiv64-by-zero.data`, `smod32-by-zero.data` and `smod64-by-zero.data`:
/// `mov32 %r0, 1; mov32 %r1, 0; div32 %r0, %r1`, and `r0 = 10`, `r1 = 0`
/// (`mov32` for the 32-bit forms, `mov` for the 64-bit forms) before
/// `sdiv32 %r0, %r1`, `sdiv %r0, %r1`, `smod32 %r0, %r1` or `smod %r0,
/// %r1`. The run answers 0 for the divisions and keeps the 10 for the
/// remainders (`-- result 0x0`, `0x0`, `0x0`, `0xa`, `0xa`): uBPF loads the
/// five programs. The kernel loads the same form, a division by a register
/// that holds zero (`progs/verifier_div0.c`, "DIV32 by 0, zero check 1";
/// `progs/verifier_sdiv.c`, "SDIV32, zero divisor" to "SMOD64, zero
/// divisor").
const _: () = {
    #[inline(never)]
    fn div_by_zero_reg() -> u64 {
        let mut r0 = u64::from(1_u32);
        let r1 = u64::from(0_u32);
        r0 = u64::from(div32(low32(r0), low32(r1)));
        r0
    }

    #[inline(never)]
    fn div_by_zero_reg_kernel() -> u64 {
        let mut r0 = u64::from(1_u32);
        let r1 = u64::from(0_u32);
        r0 = u64::from(div32(low32(r0), low32(r1)));
        r0
    }

    #[inline(never)]
    fn sdiv32_by_zero() -> u64 {
        let mut r0 = u64::from(10_u32);
        let r1 = u64::from(0_u32);
        r0 = u64::from(
            sdiv32(low32(r0).cast_signed(), low32(r1).cast_signed())
                .cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn sdiv32_by_zero_kernel() -> u64 {
        let mut r0 = u64::from(10_u32);
        let r1 = u64::from(0_u32);
        r0 = u64::from(
            sdiv32(low32(r0).cast_signed(), low32(r1).cast_signed())
                .cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn sdiv64_by_zero() -> u64 {
        let mut r0: u64 = 10;
        let r1: u64 = 0;
        r0 = sdiv64(r0.cast_signed(), r1.cast_signed()).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn sdiv64_by_zero_kernel() -> u64 {
        let mut r0: u64 = 10;
        let r1: u64 = 0;
        r0 = sdiv64(r0.cast_signed(), r1.cast_signed()).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn smod32_by_zero() -> u64 {
        let mut r0 = u64::from(10_u32);
        let r1 = u64::from(0_u32);
        r0 = u64::from(
            smod32(low32(r0).cast_signed(), low32(r1).cast_signed())
                .cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn smod32_by_zero_kernel() -> u64 {
        let mut r0 = u64::from(10_u32);
        let r1 = u64::from(0_u32);
        r0 = u64::from(
            smod32(low32(r0).cast_signed(), low32(r1).cast_signed())
                .cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn smod64_by_zero() -> u64 {
        let mut r0: u64 = 10;
        let r1: u64 = 0;
        r0 = smod64(r0.cast_signed(), r1.cast_signed()).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn smod64_by_zero_kernel() -> u64 {
        let mut r0: u64 = 10;
        let r1: u64 = 0;
        r0 = smod64(r0.cast_signed(), r1.cast_signed()).cast_unsigned();
        r0
    }

    holds!(
        div_by_zero_reg,
        sdiv32_by_zero,
        sdiv64_by_zero,
        smod32_by_zero,
        smod64_by_zero     => [EBPF]
    );
    holds!(
        div_by_zero_reg_kernel,
        sdiv32_by_zero_kernel,
        sdiv64_by_zero_kernel,
        smod32_by_zero_kernel,
        smod64_by_zero_kernel     => [LinuxSafe, XDP]
    );
};

/// `3rd/ubpf/tests/sdiv32.data`, `sdiv32-neg.data`, `sdiv32-overflow.data`,
/// `smod32.data`, `smod32-neg.data` and `smod32-overflow.data`: `mov32 %r0,
/// 15; sdiv32 %r0, 4`, `lddw %r0, 0xfffffff3; sdiv32 %r0, 4`, `mov32 %r0,
/// 0x80000000; sdiv32 %r0, -1`, `mov32 %r0, 13; smod32 %r0, 4`, `lddw %r0,
/// 0xfffffff3; smod32 %r0, 4` and `mov32 %r0, 0x80000000; smod32 %r0, -1`,
/// the signed 32-bit division and remainder of RFC 9669 truncating toward
/// zero (`-- result 0x3`, `0xfffffffd`, `0x80000000`, `0x1`, `0xffffffff`,
/// `0x0`): uBPF loads the six programs. The kernel loads the same forms
/// (`progs/verifier_sdiv.c`, "SDIV32, non-zero imm divisor" and "SMOD32,
/// non-zero imm divisor" rows, "SDIV32, overflow r/i, INT_MIN/-1" and
/// "SMOD32, overflow r/i, INT_MIN/-1").
const _: () = {
    #[inline(never)]
    fn sdiv32() -> u64 {
        let mut r0 = u64::from(15_u32);
        r0 = u64::from(
            super::sdiv32(low32(r0).cast_signed(), 4).cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn sdiv32_kernel() -> u64 {
        let mut r0 = u64::from(15_u32);
        r0 = u64::from(
            super::sdiv32(low32(r0).cast_signed(), 4).cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn sdiv32_neg() -> u64 {
        let mut r0: u64 = 0xfffffff3;
        r0 = u64::from(
            super::sdiv32(low32(r0).cast_signed(), 4).cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn sdiv32_neg_kernel() -> u64 {
        let mut r0: u64 = 0xfffffff3;
        r0 = u64::from(
            super::sdiv32(low32(r0).cast_signed(), 4).cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn sdiv32_overflow() -> u64 {
        let mut r0 = u64::from(0x80000000_u32);
        r0 = u64::from(
            super::sdiv32(low32(r0).cast_signed(), -1).cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn sdiv32_overflow_kernel() -> u64 {
        let mut r0 = u64::from(0x80000000_u32);
        r0 = u64::from(
            super::sdiv32(low32(r0).cast_signed(), -1).cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn smod32() -> u64 {
        let mut r0 = u64::from(13_u32);
        r0 = u64::from(
            super::smod32(low32(r0).cast_signed(), 4).cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn smod32_kernel() -> u64 {
        let mut r0 = u64::from(13_u32);
        r0 = u64::from(
            super::smod32(low32(r0).cast_signed(), 4).cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn smod32_neg() -> u64 {
        let mut r0: u64 = 0xfffffff3;
        r0 = u64::from(
            super::smod32(low32(r0).cast_signed(), 4).cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn smod32_neg_kernel() -> u64 {
        let mut r0: u64 = 0xfffffff3;
        r0 = u64::from(
            super::smod32(low32(r0).cast_signed(), 4).cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn smod32_overflow() -> u64 {
        let mut r0 = u64::from(0x80000000_u32);
        r0 = u64::from(
            super::smod32(low32(r0).cast_signed(), -1).cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn smod32_overflow_kernel() -> u64 {
        let mut r0 = u64::from(0x80000000_u32);
        r0 = u64::from(
            super::smod32(low32(r0).cast_signed(), -1).cast_unsigned(),
        );
        r0
    }

    holds!(
        sdiv32,
        sdiv32_neg,
        sdiv32_overflow,
        smod32,
        smod32_neg,
        smod32_overflow     => [EBPF]
    );
    holds!(
        sdiv32_kernel,
        sdiv32_neg_kernel,
        sdiv32_overflow_kernel,
        smod32_kernel,
        smod32_neg_kernel,
        smod32_overflow_kernel     => [LinuxSafe, XDP]
    );
};

/// `3rd/ubpf/tests/sdiv64.data`, `sdiv64-neg.data`, `sdiv64-overflow.data`,
/// `smod64.data`, `smod64-neg.data` and `smod64-overflow.data`: `lddw %r0,
/// 0x100000000; sdiv %r0, 4`, `lddw %r0, 0xfffffffffffffff3; sdiv %r0, 4`,
/// `lddw %r0, 0x8000000000000000; mov %r1, -1; sdiv %r0, %r1`, `lddw %r0,
/// 0x100000005; smod %r0, 4`, `lddw %r0, 0xfffffffffffffff3; smod %r0, 4`
/// and `lddw %r0, 0x8000000000000000; mov %r1, -1; smod %r0, %r1` (`--
/// result 0x40000000`, `0xfffffffffffffffd`, `0x8000000000000000`, `0x1`,
/// `0xffffffffffffffff`, `0x0`): uBPF loads the six programs. The kernel
/// loads the same forms (`progs/verifier_sdiv.c`, "SDIV64, non-zero imm
/// divisor" and "SMOD64, non-zero imm divisor" rows, "SDIV64, overflow r/r,
/// LLONG_MIN/-1" and "SMOD64, overflow r/r, LLONG_MIN/-1").
const _: () = {
    #[inline(never)]
    fn sdiv64() -> u64 {
        let mut r0: u64 = 0x100000000;
        r0 = super::sdiv64(r0.cast_signed(), 4).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn sdiv64_kernel() -> u64 {
        let mut r0: u64 = 0x100000000;
        r0 = super::sdiv64(r0.cast_signed(), 4).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn sdiv64_neg() -> u64 {
        let mut r0: u64 = 0xfffffffffffffff3;
        r0 = super::sdiv64(r0.cast_signed(), 4).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn sdiv64_neg_kernel() -> u64 {
        let mut r0: u64 = 0xfffffffffffffff3;
        r0 = super::sdiv64(r0.cast_signed(), 4).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn sdiv64_overflow() -> u64 {
        let mut r0: u64 = 0x8000000000000000;
        let r1 = i64::from(-1_i32).cast_unsigned();
        r0 = super::sdiv64(r0.cast_signed(), r1.cast_signed()).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn sdiv64_overflow_kernel() -> u64 {
        let mut r0: u64 = 0x8000000000000000;
        let r1 = i64::from(-1_i32).cast_unsigned();
        r0 = super::sdiv64(r0.cast_signed(), r1.cast_signed()).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn smod64() -> u64 {
        let mut r0: u64 = 0x100000005;
        r0 = super::smod64(r0.cast_signed(), 4).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn smod64_kernel() -> u64 {
        let mut r0: u64 = 0x100000005;
        r0 = super::smod64(r0.cast_signed(), 4).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn smod64_neg() -> u64 {
        let mut r0: u64 = 0xfffffffffffffff3;
        r0 = super::smod64(r0.cast_signed(), 4).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn smod64_neg_kernel() -> u64 {
        let mut r0: u64 = 0xfffffffffffffff3;
        r0 = super::smod64(r0.cast_signed(), 4).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn smod64_overflow() -> u64 {
        let mut r0: u64 = 0x8000000000000000;
        let r1 = i64::from(-1_i32).cast_unsigned();
        r0 = super::smod64(r0.cast_signed(), r1.cast_signed()).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn smod64_overflow_kernel() -> u64 {
        let mut r0: u64 = 0x8000000000000000;
        let r1 = i64::from(-1_i32).cast_unsigned();
        r0 = super::smod64(r0.cast_signed(), r1.cast_signed()).cast_unsigned();
        r0
    }

    holds!(
        sdiv64,
        sdiv64_neg,
        sdiv64_overflow,
        smod64,
        smod64_neg,
        smod64_overflow     => [EBPF]
    );
    holds!(
        sdiv64_kernel,
        sdiv64_neg_kernel,
        sdiv64_overflow_kernel,
        smod64_kernel,
        smod64_neg_kernel,
        smod64_overflow_kernel     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6026`.
const _: () = {
    #[inline(never)]
    fn alu_div_x_6_2_3() -> u64 {
        let r0: u64 = 6;
        let r1 = u64::from(2_u32);
        let r0 = u64::from(div32(low32(r0), low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_div_x_4294967295_4294967295_1() -> u64 {
        let r0: u64 = 0xffffffff;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = u64::from(div32(low32(r0), low32(r1)));
        r0
    }

    holds!(
        alu_div_x_6_2_3,
        alu_div_x_4294967295_4294967295_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6050`.
const _: () = {
    #[inline(never)]
    fn alu64_div_x_6_2_3() -> u64 {
        let r0: u64 = 6;
        let r1 = u64::from(2_u32);
        let r0 = div64(r0, r1);
        r0
    }

    #[inline(never)]
    fn alu64_div_x_2147483647_2147483647_1() -> u64 {
        let r0: u64 = 0x7fffffff;
        let r1 = u64::from(0x7fffffff_u32);
        let r0 = div64(r0, r1);
        r0
    }

    #[inline(never)]
    fn alu64_div_x_0xffffffffffffffff_1_0x0000000000000001() -> u64 {
        let r2: u64 = 0xffffffffffffffff;
        let r4: u64 = 0xffffffffffffffff;
        let r3: u64 = 1;
        let r2 = div64(r2, r4);
        'insn10: {
            if r2 == r3 {
                break 'insn10;
            }
            let r0 = u64::from(2_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        alu64_div_x_6_2_3,
        alu64_div_x_2147483647_2147483647_1,
        alu64_div_x_0xffffffffffffffff_1_0x0000000000000001     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6092`.
const _: () = {
    #[inline(never)]
    fn alu_div_k_6_2_3() -> u64 {
        let r0: u64 = 6;
        let r0 = u64::from(div32(low32(r0), 2));
        r0
    }

    #[inline(never)]
    fn alu_div_k_3_1_3() -> u64 {
        let r0: u64 = 3;
        let r0 = u64::from(div32(low32(r0), 1));
        r0
    }

    #[inline(never)]
    fn alu_div_k_4294967295_4294967295_1() -> u64 {
        let r0: u64 = 0xffffffff;
        let r0 = u64::from(div32(low32(r0), 0xffffffff));
        r0
    }

    #[inline(never)]
    fn alu_div_k_0xffffffffffffffff_1_0x1() -> u64 {
        let r2: u64 = 0xffffffffffffffff;
        let r3: u64 = 1;
        let r2 = u64::from(div32(low32(r2), 0xffffffff));
        'insn8: {
            if r2 == r3 {
                break 'insn8;
            }
            let r0 = u64::from(2_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        alu_div_k_6_2_3,
        alu_div_k_3_1_3,
        alu_div_k_4294967295_4294967295_1,
        alu_div_k_0xffffffffffffffff_1_0x1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6141`.
const _: () = {
    #[inline(never)]
    fn alu64_div_k_6_2_3() -> u64 {
        let r0: u64 = 6;
        let r0 = div64(r0, 2);
        r0
    }

    #[inline(never)]
    fn alu64_div_k_3_1_3() -> u64 {
        let r0: u64 = 3;
        let r0 = div64(r0, 1);
        r0
    }

    #[inline(never)]
    fn alu64_div_k_2147483647_2147483647_1() -> u64 {
        let r0: u64 = 0x7fffffff;
        let r0 = div64(r0, 0x7fffffff);
        r0
    }

    #[inline(never)]
    fn alu64_div_k_0xffffffffffffffff_1_0x0000000000000001() -> u64 {
        let r2: u64 = 0xffffffffffffffff;
        let r3: u64 = 1;
        let r2 = div64(r2, 0xffffffffffffffff);
        'insn8: {
            if r2 == r3 {
                break 'insn8;
            }
            let r0 = u64::from(2_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        alu64_div_k_6_2_3,
        alu64_div_k_3_1_3,
        alu64_div_k_2147483647_2147483647_1,
        alu64_div_k_0xffffffffffffffff_1_0x0000000000000001     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6191`.
const _: () = {
    #[inline(never)]
    fn alu_mod_x_3_2_1() -> u64 {
        let r0: u64 = 3;
        let r1 = u64::from(2_u32);
        let r0 = u64::from(mod32(low32(r0), low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_mod_x_4294967295_4294967293_2() -> u64 {
        let r0: u64 = 0xffffffff;
        let r1 = u64::from(0xfffffffd_u32);
        let r0 = u64::from(mod32(low32(r0), low32(r1)));
        r0
    }

    holds!(
        alu_mod_x_3_2_1,
        alu_mod_x_4294967295_4294967293_2     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6215`.
const _: () = {
    #[inline(never)]
    fn alu64_mod_x_3_2_1() -> u64 {
        let r0: u64 = 3;
        let r1 = u64::from(2_u32);
        let r0 = mod64(r0, r1);
        r0
    }

    #[inline(never)]
    fn alu64_mod_x_2147483647_2147483645_2() -> u64 {
        let r0: u64 = 0x7fffffff;
        let r1 = u64::from(0x7ffffffd_u32);
        let r0 = mod64(r0, r1);
        r0
    }

    holds!(
        alu64_mod_x_3_2_1,
        alu64_mod_x_2147483647_2147483645_2     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6240`.
const _: () = {
    #[inline(never)]
    fn alu_mod_k_3_2_1() -> u64 {
        let r0: u64 = 3;
        let r0 = u64::from(mod32(low32(r0), 2));
        r0
    }

    #[inline(never)]
    fn alu_mod_k_3_1_0() -> u64 {
        let r0: u64 = 3;
        let r0 = u64::from(mod32(low32(r0), 1));
        r0
    }

    #[inline(never)]
    fn alu_mod_k_4294967295_4294967293_2() -> u64 {
        let r0: u64 = 0xffffffff;
        let r0 = u64::from(mod32(low32(r0), 0xfffffffd));
        r0
    }

    holds!(
        alu_mod_k_3_2_1,
        alu_mod_k_3_1_0,
        alu_mod_k_4294967295_4294967293_2     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6273`.
const _: () = {
    #[inline(never)]
    fn alu64_mod_k_3_2_1() -> u64 {
        let r0: u64 = 3;
        let r0 = mod64(r0, 2);
        r0
    }

    #[inline(never)]
    fn alu64_mod_k_3_1_0() -> u64 {
        let r0: u64 = 3;
        let r0 = mod64(r0, 1);
        r0
    }

    #[inline(never)]
    fn alu64_mod_k_2147483647_2147483645_2() -> u64 {
        let r0: u64 = 0x7fffffff;
        let r0 = mod64(r0, 0x7ffffffd);
        r0
    }

    holds!(
        alu64_mod_k_3_2_1,
        alu64_mod_k_3_1_0,
        alu64_mod_k_2147483647_2147483645_2     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6307`.
const _: () = {
    #[inline(never)]
    fn alu_sdiv_x_6_2_3() -> u64 {
        let r0: u64 = 0xfffffffffffffffa;
        let r1 = u64::from(2_u32);
        let r0 = u64::from(
            sdiv32(low32(r0).cast_signed(), low32(r1).cast_signed())
                .cast_unsigned(),
        );
        r0
    }

    holds!(alu_sdiv_x_6_2_3      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:6320`.
const _: () = {
    #[inline(never)]
    fn alu_sdiv_k_6_2_3() -> u64 {
        let r0: u64 = 0xfffffffffffffffa;
        let r0 = u64::from(sdiv32(low32(r0).cast_signed(), 2).cast_unsigned());
        r0
    }

    holds!(alu_sdiv_k_6_2_3      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:6332`.
const _: () = {
    #[inline(never)]
    fn alu64_sdiv_x_6_2_3() -> u64 {
        let r0: u64 = 0xfffffffffffffffa;
        let r1 = u64::from(2_u32);
        let r0 = sdiv64(r0.cast_signed(), r1.cast_signed()).cast_unsigned();
        r0
    }

    holds!(alu64_sdiv_x_6_2_3      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:6345`.
const _: () = {
    #[inline(never)]
    fn alu64_sdiv_k_6_2_3() -> u64 {
        let r0: u64 = 0xfffffffffffffffa;
        let r0 = sdiv64(r0.cast_signed(), 2).cast_unsigned();
        r0
    }

    holds!(alu64_sdiv_k_6_2_3      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:6357`.
const _: () = {
    #[inline(never)]
    fn alu_smod_x_7_2_1() -> u64 {
        let r0: u64 = 0xfffffffffffffff9;
        let r1 = u64::from(2_u32);
        let r0 = u64::from(
            smod32(low32(r0).cast_signed(), low32(r1).cast_signed())
                .cast_unsigned(),
        );
        r0
    }

    holds!(alu_smod_x_7_2_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:6370`.
const _: () = {
    #[inline(never)]
    fn alu_smod_k_7_2_1() -> u64 {
        let r0: u64 = 0xfffffffffffffff9;
        let r0 = u64::from(smod32(low32(r0).cast_signed(), 2).cast_unsigned());
        r0
    }

    holds!(alu_smod_k_7_2_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:6382`.
const _: () = {
    #[inline(never)]
    fn alu64_smod_x_7_2_1() -> u64 {
        let r0: u64 = 0xfffffffffffffff9;
        let r1 = u64::from(2_u32);
        let r0 = smod64(r0.cast_signed(), r1.cast_signed()).cast_unsigned();
        r0
    }

    holds!(alu64_smod_x_7_2_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:6395`.
const _: () = {
    #[inline(never)]
    fn alu64_smod_k_7_2_1() -> u64 {
        let r0: u64 = 0xfffffffffffffff9;
        let r0 = smod64(r0.cast_signed(), 2).cast_unsigned();
        r0
    }

    holds!(alu64_smod_k_7_2_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12240`.
const _: () = {
    #[inline(never)]
    fn alu32_div_x_src_preserved_in_zext() -> u64 {
        let r1: u64 = 0x123456789acbdef;
        let r2: u64 = 0xfedcba9876543210;
        let r0 = r1;
        let _r2 = u64::from(div32(low32(r2), low32(r1)));
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(alu32_div_x_src_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12241`.
const _: () = {
    #[inline(never)]
    fn alu32_mod_x_src_preserved_in_zext() -> u64 {
        let r1: u64 = 0x123456789acbdef;
        let r2: u64 = 0xfedcba9876543210;
        let r0 = r1;
        let _r2 = u64::from(mod32(low32(r2), low32(r1)));
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(alu32_mod_x_src_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12436`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro registers($($line:literal $name:ident: $dst:expr, $op:ident $flags:expr, |$r:ident| $insn:expr;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                fill_registers!(
                    $dst,
                    narrowed(alu_result($dst, 0x01234567, $op, $flags).unwrap(), $flags),
                    |$r| $insn
                )
            }
        )+

        holds!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    /// The value `__bpf_fill_alu_imm_regs` compares with: the whole result,
    /// and its low 32 bits under [`F_ALU32`].
    const fn narrowed(res: u64, flags: u32) -> u64 {
        if flags & F_ALU32 == 0 {
            res
        } else {
            zext32(res)
        }
    }

    registers! {
        12436 alu64_div_k_registers: 0x7edcba9876543210, BPF_DIV 0,
            |r| div64(r, 0x01234567);
        12444 alu64_mod_k_registers: 0x7edcba9876543210, BPF_MOD 0,
            |r| mod64(r, 0x01234567);
        12452 alu64_sdiv_k_registers: (-7654321076543210_i64).cast_unsigned(), BPF_DIV F_SIGNED,
            |r| sdiv64(r.cast_signed(), 0x01234567).cast_unsigned();
        12460 alu64_smod_k_registers: (-7654321076543210_i64).cast_unsigned(), BPF_MOD F_SIGNED,
            |r| smod64(r.cast_signed(), 0x01234567).cast_unsigned();
        12549 alu32_div_k_registers: 0x76543210, BPF_DIV F_ALU32,
            |r| u64::from(div32(low32(r), 0x01234567));
        12557 alu32_mod_k_registers: 0x76543210, BPF_MOD F_ALU32,
            |r| u64::from(mod32(low32(r), 0x01234567));
        12565 alu32_sdiv_k_registers: (-76543210_i64).cast_unsigned(), BPF_DIV F_ALU32 | F_SIGNED,
            |r| u64::from(sdiv32(low32(r).cast_signed(), 0x01234567).cast_unsigned());
        12573 alu32_smod_k_registers: (-76543210_i64).cast_unsigned(), BPF_MOD F_ALU32 | F_SIGNED,
            |r| u64::from(smod32(low32(r).cast_signed(), 0x01234567).cast_unsigned());
    }
};

/// Scalar and memory operations from `lib/test_bpf.c:12662`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro pairs($($line:literal $name:ident: $dst:literal, $src:literal, $op:ident $narrow:ident, |$x:ident, $y:ident| $insn:expr;)+) {
        $(
            #[allow(unused_assignments)]
            #[inline(never)]
            fn $name() -> u64 {
                fill_pairs!(
                    $dst,
                    $src,
                    $narrow(alu_result($dst, $src, $op, 0).unwrap()),
                    $narrow(alu_result($src, $src, $op, 0).unwrap()),
                    |$x, $y| $insn
                )
            }
        )+

        holds!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    /// The 64-bit reference of `__bpf_fill_alu_reg_pairs`, kept whole.
    const fn whole(value: u64) -> u64 {
        value
    }

    pairs! {
        12662 alu64_div_x_register_combinations: 0x7edcba9876543210, 0x0123456789abcdef, BPF_DIV whole,
            |x, y| div64(x, y);
        12670 alu64_mod_x_register_combinations: 0x7edcba9876543210, 0x0123456789abcdef, BPF_MOD whole,
            |x, y| mod64(x, y);
        12759 alu32_div_x_register_combinations: 0x76543210, 0x01234567, BPF_DIV zext32,
            |x, y| u64::from(div32(low32(x), low32(y)));
        12767 alu32_mod_x_register_combinations: 0x76543210, 0x01234567, BPF_MOD zext32,
            |x, y| u64::from(mod32(low32(x), low32(y)));
    }
};
