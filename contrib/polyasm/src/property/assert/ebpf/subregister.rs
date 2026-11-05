use core::{
    mem::MaybeUninit,
    polyasm::ebpf::execute_with,
    sync::atomic::{AtomicU32, Ordering::SeqCst},
};

use super::*;

/// Scalar and memory operations from `progs/verifier_subreg.c:21`.
const _: () = {
    #[inline(never)]
    fn add32_reg_zero_extend_check(random: u64) -> u64 {
        let r1 = random;
        let mut r0: u64 = 0x100000000;
        r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn sub32_reg_zero_extend_check(random: u64) -> u64 {
        let r1 = random;
        let mut r0: u64 = 0x1ffffffff;
        r0 = u64::from(low32(r0).wrapping_sub(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn mul32_reg_zero_extend_check(random: u64) -> u64 {
        let r1 = random;
        let mut r0: u64 = 0x100000001;
        r0 = u64::from(low32(r0).wrapping_mul(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn div32_reg_zero_extend_check(random: u64) -> u64 {
        let r1 = random;
        let mut r0 = (-1_i64).cast_unsigned();
        r0 = u64::from(div32(low32(r0), low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn or32_reg_zero_extend_check(random: u64) -> u64 {
        let r1 = random;
        let mut r0: u64 = 0x100000001;
        r0 = u64::from(low32(r0) | low32(r1));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn and32_reg_zero_extend_check(random: u64) -> u64 {
        let mut r1: u64 = 0x100000000;
        r1 |= random;
        let mut r0: u64 = 0x1ffffffff;
        r0 = u64::from(low32(r0) & low32(r1));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn lsh32_reg_zero_extend_check(random: u64) -> u64 {
        let mut r0 = random;
        let mut r1: u64 = 0x100000000;
        r0 |= r1;
        r1 = 1;
        r0 = u64::from(low32(r0).wrapping_shl(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn rsh32_reg_zero_extend_check(random: u64) -> u64 {
        let mut r0 = random;
        let mut r1: u64 = 0x1000000000;
        r0 |= r1;
        r1 = 1;
        r0 = u64::from(low32(r0).wrapping_shr(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn neg32_reg_zero_extend_check(random: u64) -> u64 {
        let mut r0 = random;
        let r1: u64 = 0x1000000000;
        r0 |= r1;
        r0 = u64::from(low32(r0).wrapping_neg());
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn mod32_reg_zero_extend_check(random: u64) -> u64 {
        let r1 = random;
        let mut r0 = (-1_i64).cast_unsigned();
        r0 = u64::from(mod32(low32(r0), low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn xor32_reg_zero_extend_check(random: u64) -> u64 {
        let r1 = random;
        let mut r0: u64 = 0x100000000;
        r0 = u64::from(low32(r0) ^ low32(r1));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn mov32_reg_zero_extend_check(random: u64) -> u64 {
        let mut r1: u64 = 0x100000000;
        r1 |= random;
        let _r0: u64 = 0x100000000;
        let mut r0 = u64::from(low32(r1));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn arsh32_reg_zero_extend_check(random: u64) -> u64 {
        let mut r0 = random;
        let mut r1: u64 = 0x1000000000;
        r0 |= r1;
        r1 = 1;
        r0 = u64::from(
            low32(r0)
                .cast_signed()
                .wrapping_shr(low32(r1))
                .cast_unsigned(),
        );
        r0 >>= 32;
        r0
    }

    holds!(
        add32_reg_zero_extend_check,
        sub32_reg_zero_extend_check,
        mul32_reg_zero_extend_check,
        div32_reg_zero_extend_check,
        or32_reg_zero_extend_check,
        and32_reg_zero_extend_check,
        lsh32_reg_zero_extend_check,
        rsh32_reg_zero_extend_check,
        neg32_reg_zero_extend_check,
        mod32_reg_zero_extend_check,
        xor32_reg_zero_extend_check,
        mov32_reg_zero_extend_check,
        arsh32_reg_zero_extend_check     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_subreg.c:38`.
const _: () = {
    #[inline(never)]
    fn xor32_imm_zero_extend_check(random: u64) -> u64 {
        let mut r0 = random;
        let r1: u64 = 0x1000000000;
        r0 |= r1;
        r0 = u64::from(low32(r0) ^ 1);
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn mov32_imm_zero_extend_check(first: u64, second: u64) -> u64 {
        let r1: u64 = 0x1000000000;
        let _r0 = first | r1;
        let mut r0 = u64::from(0_u32);
        r0 >>= 32;
        let r6 = r0;
        let r1: u64 = 0x1000000000;
        let _r0 = second | r1;
        let mut r0 = u64::from(1_u32);
        r0 >>= 32;
        r0 |= r6;
        r0
    }

    holds!(
        xor32_imm_zero_extend_check,
        mov32_imm_zero_extend_check     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_subreg.c:534`, `:556` and `:580`, the arithmetic right
/// shift by 32 of a value shifted left by 32 ("arsh32 imm sign positive
/// extend check", "arsh32 imm sign negative extend check", "arsh32 imm sign
/// extend check"): the kernel carries the 32-bit range through both
/// shifts (`__msg("4: (c7) r6 s>>= 32 ; R6=scalar(smin=smin32=0,
/// smax=umax=smax32=umax32=4095,var_off=(0x0; 0xfff))")`, `__msg("5: (c7)
/// r6 s>>= 32 ; R6=scalar(smin=smin32=-4095,smax=smax32=0)")`, `__msg("5:
/// (c7) r6 s>>= 32 ; R6=scalar(smin=smin32=-2047,smax=smax32=2048)")`).
/// `__success __retval(0) __log_level(2)`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn arsh32_imm_sign_extend_positive_check(random: u64) -> u64 {
        let mut r6 = random;
        r6 &= 4095;
        r6 <<= 32;
        r6 = (r6.cast_signed() >> 32).cast_unsigned();
        let _ = r6;
        0
    }

    #[inline(never)]
    fn arsh32_imm_sign_extend_negative_check(random: u64) -> u64 {
        let mut r6 = random;
        r6 &= 4095;
        r6 = r6.wrapping_sub(4095);
        r6 <<= 32;
        r6 = (r6.cast_signed() >> 32).cast_unsigned();
        let _ = r6;
        0
    }

    #[inline(never)]
    fn arsh32_imm_sign_extend_check(random: u64) -> u64 {
        let mut r6 = random;
        r6 &= 4095;
        r6 = r6.wrapping_sub(2047);
        r6 <<= 32;
        r6 = (r6.cast_signed() >> 32).cast_unsigned();
        let _ = r6;
        0
    }

    holds!(
        arsh32_imm_sign_extend_positive_check,
        arsh32_imm_sign_extend_negative_check,
        arsh32_imm_sign_extend_check     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_subreg.c:604`.
const _: () = {
    #[inline(never)]
    fn le_reg_zero_extend_check_1(high: u64, low: u64) -> u64 {
        let mut r6 = high;
        r6 <<= 32;
        let mut r0 = low;
        r0 |= r6;
        r0 = u64::from(low16(r0));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn le_reg_zero_extend_check_2(high: u64, low: u64) -> u64 {
        let mut r6 = high;
        r6 <<= 32;
        let mut r0 = low;
        r0 |= r6;
        r0 = u64::from(low32(r0));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn be_reg_zero_extend_check_1(high: u64, low: u64) -> u64 {
        let mut r6 = high;
        r6 <<= 32;
        let mut r0 = low;
        r0 |= r6;
        r0 = u64::from(low16(r0).swap_bytes());
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn be_reg_zero_extend_check_2(high: u64, low: u64) -> u64 {
        let mut r6 = high;
        r6 <<= 32;
        let mut r0 = low;
        r0 |= r6;
        r0 = u64::from(low32(r0).swap_bytes());
        r0 >>= 32;
        r0
    }

    holds!(
        le_reg_zero_extend_check_1,
        le_reg_zero_extend_check_2,
        be_reg_zero_extend_check_1,
        be_reg_zero_extend_check_2     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_subreg.c:680`.
const _: () = {
    #[inline(never)]
    fn ldx_b_zero_extend_check(random: u64) -> u64 {
        let r7 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        let slot = low32(r7);
        let r1: u64 = 0x1000000000;
        let _r0 = random | r1;
        let mut r0 = u64::from(low8(u64::from(slot)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn ldx_h_zero_extend_check(random: u64) -> u64 {
        let r7 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        let slot = low32(r7);
        let r1: u64 = 0x1000000000;
        let _r0 = random | r1;
        let mut r0 = u64::from(low16(u64::from(slot)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn ldx_w_zero_extend_check(random: u64) -> u64 {
        let r7 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        let slot = low32(r7);
        let r1: u64 = 0x1000000000;
        let _r0 = random | r1;
        let mut r0 = u64::from(slot);
        r0 >>= 32;
        r0
    }

    holds!(
        ldx_b_zero_extend_check,
        ldx_h_zero_extend_check,
        ldx_w_zero_extend_check     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_subreg.c:743`.
const _: () = {
    #[inline(never)]
    fn arsh_31_and(random: u32) -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_0000_0000_02bc,
            0x0000_001f_0000_02c4,
            0xffff_ff7a_0000_0254,
            0xffff_ffff_0002_0266,
            0xffff_ff78_0001_0256,
            0x0000_0000_0000_0034,
            0x0000_0000_0000_00b4,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, u64::from(random), &[])
    }

    #[inline(never)]
    fn arsh_63_and(random: u64) -> u64 {
        const PROGRAM: [u64; 9] = [
            0x0000_0000_0000_02bf,
            0x0000_0020_0000_0267,
            0x0000_003f_0000_02c7,
            0xffff_ff7a_0000_0257,
            0xffff_ffff_0002_0265,
            0xffff_ff78_0001_0255,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 9, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn arsh_31_or(random: u32) -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_0000_0000_02bc,
            0x0000_001f_0000_02c4,
            0x0000_0086_0000_0244,
            0xffff_ffff_0002_0266,
            0xffff_ffff_0001_0216,
            0x0000_0000_0000_0034,
            0x0000_0000_0000_00b4,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, u64::from(random), &[])
    }

    #[inline(never)]
    fn arsh_63_or(random: u64) -> u64 {
        const PROGRAM: [u64; 9] = [
            0x0000_0000_0000_02bf,
            0x0000_0020_0000_0267,
            0x0000_003f_0000_02c7,
            0x0000_0086_0000_0247,
            0xffff_ffff_0002_0265,
            0xffff_ffff_0001_0215,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 9, 0>(&PROGRAM, random, &[])
    }

    holds!(
        arsh_31_and,
        arsh_63_and,
        arsh_31_or,
        arsh_63_or     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_subreg.c:828` to `:976`, the shift values ("arsh32_imm1
/// _value" and its eight siblings): `w1 s>>= 1` of `0x80000000` answers
/// `0xC0000000`, a shift of a `w` register by a zero register clears the
/// upper half, `w1 <<= 31` of 1 answers `0x80000000`, `w1 >>= 31` and
/// `w1 s>>= 31` of `0x80000000` answer 1 and `0xFFFFFFFF`, `(w0 & 3) << 1`
/// stays below 7 and `w0 >>= 28` stays below 16, so each division by the
/// immediate zero stands on a dead path. `__success` with `__retval(42)`,
/// `__retval(1)` three times, `__retval(42)` three times and `__retval(1)`
/// twice: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn arsh32_imm1_value() -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_002a_0000_00b7,
            0x8000_0000_0000_01b7,
            0x0000_0001_0000_01c4,
            0xc000_0000_0000_0218,
            0x0000_0000_0000_0000,
            0x0000_0000_0001_211d,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, 0, &[])
    }

    #[inline(never)]
    fn lsh32_reg0_zero_extend_check(random: u64) -> u64 {
        const PROGRAM: [u64; 11] = [
            0x0000_0001_0000_06b7,
            0x0000_0000_0000_0118,
            0x0000_0010_0000_0000,
            0x0000_0000_0000_104f,
            0x0000_0000_0000_01b4,
            0x0000_0000_0000_106c,
            0x0000_0020_0000_0077,
            0x0000_0000_0001_0015,
            0x0000_0000_0000_0637,
            0x0000_0000_0000_60bf,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 11, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn rsh32_reg0_zero_extend_check(random: u64) -> u64 {
        const PROGRAM: [u64; 11] = [
            0x0000_0001_0000_06b7,
            0x0000_0000_0000_0118,
            0x0000_0010_0000_0000,
            0x0000_0000_0000_104f,
            0x0000_0000_0000_01b4,
            0x0000_0000_0000_107c,
            0x0000_0020_0000_0077,
            0x0000_0000_0001_0015,
            0x0000_0000_0000_0637,
            0x0000_0000_0000_60bf,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 11, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn arsh32_reg0_zero_extend_check(random: u64) -> u64 {
        const PROGRAM: [u64; 11] = [
            0x0000_0001_0000_06b7,
            0x0000_0000_0000_0118,
            0x0000_0010_0000_0000,
            0x0000_0000_0000_104f,
            0x0000_0000_0000_01b4,
            0x0000_0000_0000_10cc,
            0x0000_0020_0000_0077,
            0x0000_0000_0001_0015,
            0x0000_0000_0000_0637,
            0x0000_0000_0000_60bf,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 11, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn lsh32_imm31_value() -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_002a_0000_00b7,
            0x0000_0001_0000_01b7,
            0x0000_001f_0000_0164,
            0x8000_0000_0000_0218,
            0x0000_0000_0000_0000,
            0x0000_0000_0001_211d,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, 0, &[])
    }

    #[inline(never)]
    fn rsh32_imm31_value() -> u64 {
        const PROGRAM: [u64; 6] = [
            0x0000_002a_0000_00b7,
            0x8000_0000_0000_01b7,
            0x0000_001f_0000_0174,
            0x0000_0001_0001_0115,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 6, 0>(&PROGRAM, 0, &[])
    }

    #[inline(never)]
    fn arsh32_imm31_value() -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_002a_0000_00b7,
            0x8000_0000_0000_01b7,
            0x0000_001f_0000_01c4,
            0xffff_ffff_0000_0218,
            0x0000_0000_0000_0000,
            0x0000_0000_0001_211d,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, 0, &[])
    }

    #[inline(never)]
    fn lsh32_unknown_precise_bounds(random: u32) -> u64 {
        const PROGRAM: [u64; 7] = [
            0x0000_0001_0000_06b7,
            0x0000_0003_0000_0054,
            0x0000_0001_0000_0064,
            0x0000_0007_0001_00a6,
            0x0000_0000_0000_0637,
            0x0000_0000_0000_60bf,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 7, 0>(&PROGRAM, u64::from(random), &[])
    }

    #[inline(never)]
    fn rsh32_unknown_bounds(random: u32) -> u64 {
        const PROGRAM: [u64; 6] = [
            0x0000_0001_0000_06b7,
            0x0000_001c_0000_0074,
            0x0000_0010_0001_00a6,
            0x0000_0000_0000_0637,
            0x0000_0000_0000_60bf,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 6, 0>(&PROGRAM, u64::from(random), &[])
    }

    holds!(
        arsh32_imm1_value,
        lsh32_reg0_zero_extend_check,
        rsh32_reg0_zero_extend_check,
        arsh32_reg0_zero_extend_check,
        lsh32_imm31_value,
        rsh32_imm31_value,
        arsh32_imm31_value,
        lsh32_unknown_precise_bounds,
        rsh32_unknown_bounds     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_reg_equal.c:7`, `subreg_equality_1` ("check w reg equal
/// if r reg upper32 bits 0"): `r2` loads 4 bytes, so its upper half holds
/// zero, `w3 = w2` links `r3` to `r2`, and `w2 < 9` bounds `r3` too; the
/// read of `r1`, which the helper call leaves unwritten, stands on a dead
/// path. `__success`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn subreg_equality_1(time: u64) -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_0000_fff8_0a7b,
            0x0000_0000_fff8_a261,
            0x0000_0000_0000_23bc,
            0x0000_0009_0001_02a6,
            0x0000_0000_0000_0095,
            0x0000_0009_0001_03a5,
            0x0000_0000_0000_101f,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, time, &[])
    }

    holds!(subreg_equality_1      => [LinuxSafe, XDP]);
};

/// `progs/verifier_reg_equal.c:33`, `subreg_equality_2` ("check w reg not
/// equal if r reg upper32 bits not 0"): `r2` holds a full random number, so
/// `w3 = w2` gives `r3` a value of its own, `w2 < 9` leaves `r3` unbounded,
/// and the walk reaches the read of `r1`, which the helper call leaves
/// unwritten. `__failure __msg("R1 !read_ok")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn subreg_equality_2(time: u64) -> u64 {
        const PROGRAM: [u64; 7] = [
            0x0000_0000_0000_02bf,
            0x0000_0000_0000_23bc,
            0x0000_0009_0001_02a6,
            0x0000_0000_0000_0095,
            0x0000_0009_0001_03a5,
            0x0000_0000_0000_101f,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 7, 0>(&PROGRAM, time, &[])
    }

    breaks!(subreg_equality_2      => [LinuxSafe, XDP]);
};

/// `progs/verifier_zext.c:26`, `zext_lost_across_checkpoint`: one branch
/// writes `r6 = 32` and the other `w6 = 32`, and the kernel keeps the zero
/// extension of the 32-bit write across the pruning checkpoint, so `r0 =
/// r6; r0 >>= 32` answers 0 on both paths. `__flag(BPF_F_TEST_STATE_FREQ)
/// __flag(BPF_F_TEST_RND_HI32) __success __retval(0)`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn zext_lost_across_checkpoint(time: u64) -> u64 {
        let r8 = time;
        let _r6: u64 = 0xdeadbeefcafebabe;
        let r6 = if r8 != 0 { u64::from(32_u32) } else { 32 };
        let mut r0 = r6;
        r0 >>= 32;
        r0
    }

    holds!(zext_lost_across_checkpoint      => [LinuxSafe, XDP]);
};

/// `progs/verifier_zext.c:50` to `:176`, the zero extensions the kernel
/// inserts where a 64-bit reader follows a 32-bit writer, and leaves out
/// elsewhere: `zext_alu32_hi_used` (`__msg("w1 = w0{{ +}}; zext")`),
/// `no_zext_alu32_hi_unused` (`__not_msg("; zext")`), `no_zext_mov64`
/// (`__not_msg("r1 = r0{{.*}}; zext")`), `zext_narrow_load_hi_used`
/// (`__msg("r1 = *(u32 *)(r10 -8){{ +}}; zext")`),
/// `zext_atomic_fetch32_hi_used` (`__msg("r1 = atomic_fetch_add((u32
/// *)(r10 -8), r1){{ +}}; zext")`), `zext_cmpxchg32_hi_used`
/// (`__msg("r0 = atomic_cmpxchg((u32 *)(r10 -8), r0, r1){{ +}}; zext")`),
/// `zext_cfg_hi_used_one_branch` (`__msg("w6 = 32{{ +}}; zext")`) and
/// `no_zext_other_reg_hi_used` (`__not_msg("w1 = 1{{.*}}; zext")`).
/// `__success __log_level(2)`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn zext_alu32_hi_used(random: u64) -> u64 {
        let mut r0 = random;
        let r1 = u64::from(low32(r0));
        r0 = r1;
        r0
    }

    #[inline(never)]
    fn no_zext_alu32_hi_unused(random: u32) -> u64 {
        let r0 = u64::from(random);
        let r1 = u64::from(low32(r0));
        let mut r2 = u64::from(low32(r1));
        r2 = u64::from(low32(r2).wrapping_add(low32(r1)));
        r2 = u64::from(low32(r2).wrapping_add(1));
        r2 = u64::from(low32(r2));
        let _ = r2;
        0
    }

    #[inline(never)]
    fn no_zext_mov64(random: u64) -> u64 {
        let mut r0 = random;
        let r1 = r0;
        r0 = r1;
        r0
    }

    #[inline(never)]
    fn zext_narrow_load_hi_used() -> u64 {
        let mut r0: u64 = 0;
        let slot = r0;
        let r1 = u64::from(low32(slot));
        r0 = r1;
        r0
    }

    #[inline(never)]
    fn zext_atomic_fetch32_hi_used() -> u64 {
        let mut r1: u64 = 0;
        let slot = AtomicU32::new(low32(r1));
        r1 = u64::from(1_u32);
        r1 = u64::from(slot.fetch_add(low32(r1), SeqCst));
        r1
    }

    #[inline(never)]
    fn zext_cmpxchg32_hi_used() -> u64 {
        let r1: u64 = 0;
        let slot = AtomicU32::new(low32(r1));
        let mut r0 = u64::from(0_u32);
        let r1 = u64::from(1_u32);
        r0 = match slot.compare_exchange(low32(r0), low32(r1), SeqCst, SeqCst) {
            Ok(old) | Err(old) => u64::from(old),
        };
        let r2 = r0;
        r0 = r2;
        r0
    }

    #[inline(never)]
    fn zext_cfg_hi_used_one_branch(random: u64) -> u64 {
        let r0 = random;
        let r6 = u64::from(32_u32);
        if r0 == 0 {
            return 0;
        }
        r6
    }

    #[inline(never)]
    fn no_zext_other_reg_hi_used(random: u64) -> u64 {
        let r0 = random;
        let mut r6 = r0;
        r6 <<= 32;
        let _r1 = u64::from(1_u32);
        r6
    }

    holds!(
        zext_alu32_hi_used,
        no_zext_alu32_hi_unused,
        no_zext_mov64,
        zext_narrow_load_hi_used,
        zext_atomic_fetch32_hi_used,
        zext_cmpxchg32_hi_used,
        zext_cfg_hi_used_one_branch,
        no_zext_other_reg_hi_used     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_zext.c:194`.
const _: () = {
    #[inline(never)]
    fn zext_ld_abs_hi_used(packet: &[u8]) -> u64 {
        let Some(&byte) = packet.first() else {
            return 0;
        };
        let mut r0 = u64::from(byte);
        let r7 = r0;
        r0 = r7;
        r0
    }

    holds!(zext_ld_abs_hi_used      => [LinuxSafe, XDP]);
};

/// `progs/verifier_zext.c:235`, `subprog_param_read_as_64bit`: the local
/// function `subprog_reads_arg_as_64bit` (`r0 = r1; exit`) reads its
/// argument as a full register, so the kernel zero-extends `w1 = w0`
/// (`__msg("w1 = w0{{ +}}; zext")`). `__success __log_level(2)`: the kernel
/// loads the program.
const _: () = {
    #[inline(never)]
    fn subprog_reads_arg_as_64bit(r1: u64) -> u64 {
        r1
    }

    #[inline(never)]
    fn subprog_param_read_as_64bit(random: u32) -> u64 {
        let r0 = u64::from(random);
        let r1 = u64::from(low32(r0));
        let _ = subprog_reads_arg_as_64bit(r1);
        0
    }

    holds!(subprog_param_read_as_64bit      => [LinuxSafe, XDP]);
};

/// `progs/verifier_zext.c:271` to `:307`, the conditional jumps on a 32-bit
/// value: `alu32_and_32bit_conditional` compares `w1` with `w` operands
/// alone (`__not_msg("; zext")`), `alu32_and_64bit_conditional` compares
/// the `r1` that `w1 = w0` wrote with `r` operands (`__msg("w1 = w0{{ +}};
/// zext")`), and `alu64_and_conditionals` compares a full `r1` both ways
/// (`__not_msg("; zext")`). `__success __log_level(2)`: the kernel loads
/// each program.
const _: () = {
    #[inline(never)]
    fn alu32_and_32bit_conditional(random: u32) -> u64 {
        let r0 = u64::from(random);
        let r1 = u64::from(low32(r0));
        if low32(r1) > 42 {
            return r0;
        }
        let r2 = u64::from(28_u32);
        if low32(r2) > low32(r1) {
            return r0;
        }
        0
    }

    #[inline(never)]
    fn alu32_and_64bit_conditional(random: u32) -> u64 {
        let r0 = u64::from(random);
        let r1 = u64::from(low32(r0));
        if r1 > 42 {
            return r0;
        }
        let r2: u64 = 28;
        if r2 > r1 {
            return r0;
        }
        0
    }

    #[inline(never)]
    fn alu64_and_conditionals(random: u64) -> u64 {
        let r0 = random;
        let r1 = r0;
        if low32(r1) > 42 {
            return r0;
        }
        if r1 > 42 {
            return r0;
        }
        let r2: u64 = 28;
        if low32(r2) > low32(r1) {
            return r0;
        }
        if r2 > r1 {
            return r0;
        }
        0
    }

    holds!(
        alu32_and_32bit_conditional,
        alu32_and_64bit_conditional,
        alu64_and_conditionals     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:4496`.
const _: () = {
    #[inline(never)]
    fn mov_reg32() -> u64 {
        let r0: u64 = 0xffffffffffffffff;
        let r1 = r0;
        let r2 = r1;
        let r3 = r2;
        let r4 = r3;
        let r5 = r4;
        let r6 = r5;
        let r7 = r6;
        let r8 = r7;
        let _r9 = r8;
        let r0 = u64::from(0_u32);
        let r1 = u64::from(0_u32);
        let r2 = u64::from(0_u32);
        let r3 = u64::from(0_u32);
        let r4 = u64::from(0_u32);
        let r5 = u64::from(0_u32);
        let r6 = u64::from(0_u32);
        let r7 = u64::from(0_u32);
        let r8 = u64::from(0_u32);
        let r9 = u64::from(0_u32);
        let r0 = r0.wrapping_add(r0);
        let r0 = r0.wrapping_add(r1);
        let r0 = r0.wrapping_add(r2);
        let r0 = r0.wrapping_add(r3);
        let r0 = r0.wrapping_add(r4);
        let r0 = r0.wrapping_add(r5);
        let r0 = r0.wrapping_add(r6);
        let r0 = r0.wrapping_add(r7);
        let r0 = r0.wrapping_add(r8);
        let r0 = r0.wrapping_add(r9);
        let r0 = r0.wrapping_add(65278);
        r0
    }

    holds!(mov_reg32      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:5013`.
const _: () = {
    #[inline(never)]
    fn alu_mov_x_dst_2() -> u64 {
        let r1 = u64::from(2_u32);
        let r0 = u64::from(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu_mov_x_dst_4294967295() -> u64 {
        let r1 = u64::from(0xffffffff_u32);
        let r0 = u64::from(low32(r1));
        r0
    }

    holds!(
        alu_mov_x_dst_2,
        alu_mov_x_dst_4294967295     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5058`.
const _: () = {
    #[inline(never)]
    fn alu_mov_k_dst_2() -> u64 {
        let r0 = u64::from(2_u32);
        r0
    }

    #[inline(never)]
    fn alu_mov_k_dst_4294967295() -> u64 {
        let r0 = u64::from(0xffffffff_u32);
        r0
    }

    #[inline(never)]
    fn alu_mov_k_0x0000ffffffff0000_0x00000000ffffffff() -> u64 {
        let _r2: u64 = 0xffffffff0000;
        let r3: u64 = 0xffffffff;
        let r2 = u64::from(0xffffffff_u32);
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

    #[inline(never)]
    fn alu_mov_k_small_negative() -> u64 {
        let r0 = u64::from(0xffffff85_u32);
        r0
    }

    #[inline(never)]
    fn alu_mov_k_small_negative_zero_extension() -> u64 {
        let r0 = u64::from(0xffffff85_u32);
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu_mov_k_large_negative() -> u64 {
        let r0 = u64::from(0xf8a432eb_u32);
        r0
    }

    #[inline(never)]
    fn alu_mov_k_large_negative_zero_extension() -> u64 {
        let r0 = u64::from(0xf8a432eb_u32);
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu_mov_k_dst_2,
        alu_mov_k_dst_4294967295,
        alu_mov_k_0x0000ffffffff0000_0x00000000ffffffff,
        alu_mov_k_small_negative,
        alu_mov_k_small_negative_zero_extension,
        alu_mov_k_large_negative,
        alu_mov_k_large_negative_zero_extension     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5313`.
const _: () = {
    #[inline(never)]
    fn alu_add_x_1_2_3() -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(2_u32);
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_add_x_1_4294967294_4294967295() -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(0xfffffffe_u32);
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_add_x_2_4294967294_0() -> u64 {
        let r0: u64 = 2;
        let r1: u64 = 0xfffffffe;
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        'insn8: {
            if r0 == 0 {
                break 'insn8;
            }
            let r0 = u64::from(0_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        alu_add_x_1_2_3,
        alu_add_x_1_4294967294_4294967295,
        alu_add_x_2_4294967294_0     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5395`.
const _: () = {
    #[inline(never)]
    fn alu_add_k_1_2_3() -> u64 {
        let r0: u64 = 1;
        let r0 = u64::from(low32(r0).wrapping_add(2));
        r0
    }

    #[inline(never)]
    fn alu_add_k_3_0_3() -> u64 {
        let r0: u64 = 3;
        let r0 = u64::from(low32(r0).wrapping_add(0));
        r0
    }

    #[inline(never)]
    fn alu_add_k_1_4294967294_4294967295() -> u64 {
        let r0: u64 = 1;
        let r0 = u64::from(low32(r0).wrapping_add(0xfffffffe));
        r0
    }

    #[inline(never)]
    fn alu_add_k_4294967294_2_0() -> u64 {
        let r0: u64 = 0xfffffffe;
        let r0 = u64::from(low32(r0).wrapping_add(2));
        'insn6: {
            if r0 == 0 {
                break 'insn6;
            }
            let r0 = u64::from(0_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn alu_add_k_0_1_0x00000000ffffffff() -> u64 {
        let r2: u64 = 0;
        let r3: u64 = 0xffffffff;
        let r2 = u64::from(low32(r2).wrapping_add(0xffffffff));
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

    #[inline(never)]
    fn alu_add_k_0_0xffff_0xffff() -> u64 {
        let r2: u64 = 0;
        let r3: u64 = 65535;
        let r2 = u64::from(low32(r2).wrapping_add(65535));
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

    #[inline(never)]
    fn alu_add_k_0_0x7fffffff_0x7fffffff() -> u64 {
        let r2: u64 = 0;
        let r3: u64 = 0x7fffffff;
        let r2 = u64::from(low32(r2).wrapping_add(0x7fffffff));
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

    #[inline(never)]
    fn alu_add_k_0_0x80000000_0x80000000() -> u64 {
        let r2: u64 = 0;
        let r3: u64 = 0x80000000;
        let r2 = u64::from(low32(r2).wrapping_add(0x80000000));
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
        alu_add_k_1_2_3,
        alu_add_k_3_0_3,
        alu_add_k_1_4294967294_4294967295,
        alu_add_k_4294967294_2_0,
        alu_add_k_0_1_0x00000000ffffffff,
        alu_add_k_0_0xffff_0xffff,
        alu_add_k_0_0x7fffffff_0x7fffffff,
        alu_add_k_0_0x80000000_0x80000000     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5507`.
const _: () = {
    #[inline(never)]
    fn alu_add_k_0_0x80008000_0x80008000() -> u64 {
        let r2: u64 = 0;
        let r3: u64 = 0x80008000;
        let r2 = u64::from(low32(r2).wrapping_add(0x80008000));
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

    #[inline(never)]
    fn alu_add_k_0_0x80008000_0xffffffff80008000() -> u64 {
        let r2: u64 = 0;
        let r3: u64 = 0xffffffff80008000;
        let r2 = r2.wrapping_add_signed(-2147450880);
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
        alu_add_k_0_0x80008000_0x80008000,
        alu_add_k_0_0x80008000_0xffffffff80008000     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5680`.
const _: () = {
    #[inline(never)]
    fn alu_sub_x_3_1_2() -> u64 {
        let r0: u64 = 3;
        let r1 = u64::from(1_u32);
        let r0 = u64::from(low32(r0).wrapping_sub(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_sub_x_4294967295_4294967294_1() -> u64 {
        let r0: u64 = 0xffffffff;
        let r1 = u64::from(0xfffffffe_u32);
        let r0 = u64::from(low32(r0).wrapping_sub(low32(r1)));
        r0
    }

    holds!(
        alu_sub_x_3_1_2,
        alu_sub_x_4294967295_4294967294_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5729`.
const _: () = {
    #[inline(never)]
    fn alu_sub_k_3_1_2() -> u64 {
        let r0: u64 = 3;
        let r0 = u64::from(low32(r0).wrapping_sub(1));
        r0
    }

    #[inline(never)]
    fn alu_sub_k_3_0_3() -> u64 {
        let r0: u64 = 3;
        let r0 = u64::from(low32(r0).wrapping_sub(0));
        r0
    }

    #[inline(never)]
    fn alu_sub_k_4294967295_4294967294_1() -> u64 {
        let r0: u64 = 0xffffffff;
        let r0 = u64::from(low32(r0).wrapping_sub(0xfffffffe));
        r0
    }

    holds!(
        alu_sub_k_3_1_2,
        alu_sub_k_3_0_3,
        alu_sub_k_4294967295_4294967294_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5807`.
const _: () = {
    #[inline(never)]
    fn alu_mul_x_2_3_6() -> u64 {
        let r0: u64 = 2;
        let r1 = u64::from(3_u32);
        let r0 = u64::from(low32(r0).wrapping_mul(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_mul_x_2_0x7ffffff8_0xfffffff0() -> u64 {
        let r0: u64 = 2;
        let r1 = u64::from(0x7ffffff8_u32);
        let r0 = u64::from(low32(r0).wrapping_mul(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_mul_x_1_1_1() -> u64 {
        let r0: u64 = 0xffffffffffffffff;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = u64::from(low32(r0).wrapping_mul(low32(r1)));
        r0
    }

    holds!(
        alu_mul_x_2_3_6,
        alu_mul_x_2_0x7ffffff8_0xfffffff0,
        alu_mul_x_1_1_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5893`.
const _: () = {
    #[inline(never)]
    fn alu_mul_k_2_3_6() -> u64 {
        let r0: u64 = 2;
        let r0 = u64::from(low32(r0).wrapping_mul(3));
        r0
    }

    #[inline(never)]
    fn alu_mul_k_3_1_3() -> u64 {
        let r0: u64 = 3;
        let r0 = u64::from(low32(r0).wrapping_mul(1));
        r0
    }

    #[inline(never)]
    fn alu_mul_k_2_0x7ffffff8_0xfffffff0() -> u64 {
        let r0: u64 = 2;
        let r0 = u64::from(low32(r0).wrapping_mul(0x7ffffff8));
        r0
    }

    #[inline(never)]
    fn alu_mul_k_1_1_0x00000000ffffffff() -> u64 {
        let r2: u64 = 1;
        let r3: u64 = 0xffffffff;
        let r2 = u64::from(low32(r2).wrapping_mul(0xffffffff));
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
        alu_mul_k_2_3_6,
        alu_mul_k_3_1_3,
        alu_mul_k_2_0x7ffffff8_0xfffffff0,
        alu_mul_k_1_1_0x00000000ffffffff     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6407`.
const _: () = {
    #[inline(never)]
    fn alu_and_x_3_2_2() -> u64 {
        let r0: u64 = 3;
        let r1 = u64::from(2_u32);
        let r0 = u64::from(low32(r0) & low32(r1));
        r0
    }

    #[inline(never)]
    fn alu_and_x_0xffffffff_0xffffffff_0xffffffff() -> u64 {
        let r0: u64 = 0xffffffff;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = u64::from(low32(r0) & low32(r1));
        r0
    }

    holds!(
        alu_and_x_3_2_2,
        alu_and_x_0xffffffff_0xffffffff_0xffffffff     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6456`.
const _: () = {
    #[inline(never)]
    fn alu_and_k_3_2_2() -> u64 {
        let r0: u64 = 3;
        let r0 = u64::from(low32(r0) & 2);
        r0
    }

    #[inline(never)]
    fn alu_and_k_0xffffffff_0xffffffff_0xffffffff() -> u64 {
        let r0: u64 = 0xffffffff;
        let r0 = u64::from(low32(r0) & 0xffffffff);
        r0
    }

    #[inline(never)]
    fn alu_and_k_small_immediate() -> u64 {
        let r0 = u64::from(0x1020304_u32);
        let r0 = u64::from(low32(r0) & 15);
        r0
    }

    #[inline(never)]
    fn alu_and_k_large_immediate() -> u64 {
        let r0 = u64::from(0xf1f2f3f4_u32);
        let r0 = u64::from(low32(r0) & 0xafbfcfdf);
        r0
    }

    #[inline(never)]
    fn alu_and_k_zero_extension() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1: u64 = 0x80a0c0e0;
        let r0 = u64::from(low32(r0) & 0xf0f0f0f0);
        'insn8: {
            if r0 == r1 {
                break 'insn8;
            }
            let r0 = u64::from(2_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        alu_and_k_3_2_2,
        alu_and_k_0xffffffff_0xffffffff_0xffffffff,
        alu_and_k_small_immediate,
        alu_and_k_large_immediate,
        alu_and_k_zero_extension     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6619`.
const _: () = {
    #[inline(never)]
    fn alu_or_x_1_2_3() -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(2_u32);
        let r0 = u64::from(low32(r0) | low32(r1));
        r0
    }

    #[inline(never)]
    fn alu_or_x_0x0_0xffffffff_0xffffffff() -> u64 {
        let r0: u64 = 0;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = u64::from(low32(r0) | low32(r1));
        r0
    }

    holds!(
        alu_or_x_1_2_3,
        alu_or_x_0x0_0xffffffff_0xffffffff     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6668`.
const _: () = {
    #[inline(never)]
    fn alu_or_k_1_2_3() -> u64 {
        let r0: u64 = 1;
        let r0 = u64::from(low32(r0) | 2);
        r0
    }

    #[inline(never)]
    fn alu_or_k_0_0xffffffff_0xffffffff() -> u64 {
        let r0: u64 = 0;
        let r0 = u64::from(low32(r0) | 0xffffffff);
        r0
    }

    #[inline(never)]
    fn alu_or_k_small_immediate() -> u64 {
        let r0 = u64::from(0x1020304_u32);
        let r0 = u64::from(low32(r0) | 1);
        r0
    }

    #[inline(never)]
    fn alu_or_k_large_immediate() -> u64 {
        let r0 = u64::from(0x1020304_u32);
        let r0 = u64::from(low32(r0) | 0xa0b0c0d0);
        r0
    }

    #[inline(never)]
    fn alu_or_k_zero_extension() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1: u64 = 0xf9fbfdff;
        let r0 = u64::from(low32(r0) | 0xf0f0f0f0);
        'insn8: {
            if r0 == r1 {
                break 'insn8;
            }
            let r0 = u64::from(2_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        alu_or_k_1_2_3,
        alu_or_k_0_0xffffffff_0xffffffff,
        alu_or_k_small_immediate,
        alu_or_k_large_immediate,
        alu_or_k_zero_extension     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6831`.
const _: () = {
    #[inline(never)]
    fn alu_xor_x_5_6_3() -> u64 {
        let r0: u64 = 5;
        let r1 = u64::from(6_u32);
        let r0 = u64::from(low32(r0) ^ low32(r1));
        r0
    }

    #[inline(never)]
    fn alu_xor_x_0x1_0xffffffff_0xfffffffe() -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = u64::from(low32(r0) ^ low32(r1));
        r0
    }

    holds!(
        alu_xor_x_5_6_3,
        alu_xor_x_0x1_0xffffffff_0xfffffffe     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6880`.
const _: () = {
    #[inline(never)]
    fn alu_xor_k_5_6_3() -> u64 {
        let r0: u64 = 5;
        let r0 = u64::from(low32(r0) ^ 6);
        r0
    }

    #[inline(never)]
    fn alu_xor_k_1_0xffffffff_0xfffffffe() -> u64 {
        let r0: u64 = 1;
        let r0 = u64::from(low32(r0) ^ 0xffffffff);
        r0
    }

    #[inline(never)]
    fn alu_xor_k_small_immediate() -> u64 {
        let r0 = u64::from(0x1020304_u32);
        let r0 = u64::from(low32(r0) ^ 15);
        r0
    }

    #[inline(never)]
    fn alu_xor_k_large_immediate() -> u64 {
        let r0 = u64::from(0xf1f2f3f4_u32);
        let r0 = u64::from(low32(r0) ^ 0xafbfcfdf);
        r0
    }

    #[inline(never)]
    fn alu_xor_k_zero_extension() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1: u64 = 0x795b3d1f;
        let r0 = u64::from(low32(r0) ^ 0xf0f0f0f0);
        'insn8: {
            if r0 == r1 {
                break 'insn8;
            }
            let r0 = u64::from(2_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        alu_xor_k_5_6_3,
        alu_xor_k_1_0xffffffff_0xfffffffe,
        alu_xor_k_small_immediate,
        alu_xor_k_large_immediate,
        alu_xor_k_zero_extension     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7043`.
const _: () = {
    #[inline(never)]
    fn alu_lsh_x_1_1_2() -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(1_u32);
        let r0 = u64::from(low32(r0).wrapping_shl(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_lsh_x_1_31_0x80000000() -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(31_u32);
        let r0 = u64::from(low32(r0).wrapping_shl(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_lsh_x_0x12345678_12_0x45678000() -> u64 {
        let r0 = u64::from(0x12345678_u32);
        let r1 = u64::from(12_u32);
        let r0 = u64::from(low32(r0).wrapping_shl(low32(r1)));
        r0
    }

    holds!(
        alu_lsh_x_1_1_2,
        alu_lsh_x_1_31_0x80000000,
        alu_lsh_x_0x12345678_12_0x45678000     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7204`.
const _: () = {
    #[inline(never)]
    fn alu_lsh_k_1_1_2() -> u64 {
        let r0: u64 = 1;
        let r0 = u64::from(low32(r0) << 1);
        r0
    }

    #[inline(never)]
    fn alu_lsh_k_1_31_0x80000000() -> u64 {
        let r0: u64 = 1;
        let r0 = u64::from(low32(r0) << 31);
        r0
    }

    #[inline(never)]
    fn alu_lsh_k_0x12345678_12_0x45678000() -> u64 {
        let r0 = u64::from(0x12345678_u32);
        let r0 = u64::from(low32(r0) << 12);
        r0
    }

    #[inline(never)]
    fn alu_lsh_k_0x12345678_0_0x12345678() -> u64 {
        let r0 = u64::from(0x12345678_u32);
        let r0 = u64::from(low32(r0) << 0);
        r0
    }

    holds!(
        alu_lsh_k_1_1_2,
        alu_lsh_k_1_31_0x80000000,
        alu_lsh_k_0x12345678_12_0x45678000,
        alu_lsh_k_0x12345678_0_0x12345678     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7351`.
const _: () = {
    #[inline(never)]
    fn alu_rsh_x_2_1_1() -> u64 {
        let r0: u64 = 2;
        let r1 = u64::from(1_u32);
        let r0 = u64::from(low32(r0).wrapping_shr(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_rsh_x_0x80000000_31_1() -> u64 {
        let r0: u64 = 0x80000000;
        let r1 = u64::from(31_u32);
        let r0 = u64::from(low32(r0).wrapping_shr(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_rsh_x_0x12345678_20_0x123() -> u64 {
        let r0 = u64::from(0x12345678_u32);
        let r1 = u64::from(20_u32);
        let r0 = u64::from(low32(r0).wrapping_shr(low32(r1)));
        r0
    }

    holds!(
        alu_rsh_x_2_1_1,
        alu_rsh_x_0x80000000_31_1,
        alu_rsh_x_0x12345678_20_0x123     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7512`.
const _: () = {
    #[inline(never)]
    fn alu_rsh_k_2_1_1() -> u64 {
        let r0: u64 = 2;
        let r0 = u64::from(low32(r0) >> 1);
        r0
    }

    #[inline(never)]
    fn alu_rsh_k_0x80000000_31_1() -> u64 {
        let r0: u64 = 0x80000000;
        let r0 = u64::from(low32(r0) >> 31);
        r0
    }

    #[inline(never)]
    fn alu_rsh_k_0x12345678_20_0x123() -> u64 {
        let r0 = u64::from(0x12345678_u32);
        let r0 = u64::from(low32(r0) >> 20);
        r0
    }

    #[inline(never)]
    fn alu_rsh_k_0x12345678_0_0x12345678() -> u64 {
        let r0 = u64::from(0x12345678_u32);
        let r0 = u64::from(low32(r0) >> 0);
        r0
    }

    holds!(
        alu_rsh_k_2_1_1,
        alu_rsh_k_0x80000000_31_1,
        alu_rsh_k_0x12345678_20_0x123,
        alu_rsh_k_0x12345678_0_0x12345678     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7659`.
const _: () = {
    #[inline(never)]
    fn alu32_arsh_x_1234_7_10() -> u64 {
        let r0 = u64::from(0xfffffb2e_u32);
        let r1 = u64::from(7_u32);
        let r0 = u64::from(
            low32(r0)
                .cast_signed()
                .wrapping_shr(low32(r1))
                .cast_unsigned(),
        );
        r0
    }

    holds!(alu32_arsh_x_1234_7_10      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:7784`.
const _: () = {
    #[inline(never)]
    fn alu32_arsh_k_1234_7_10() -> u64 {
        let r0 = u64::from(0xfffffb2e_u32);
        let r0 = u64::from((low32(r0).cast_signed() >> 7).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn alu32_arsh_k_1234_0_1234() -> u64 {
        let r0 = u64::from(0xfffffb2e_u32);
        let r0 = u64::from((low32(r0).cast_signed() >> 0).cast_unsigned());
        r0
    }

    holds!(
        alu32_arsh_k_1234_7_10,
        alu32_arsh_k_1234_0_1234     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7898`.
const _: () = {
    #[inline(never)]
    fn alu_neg_neg_3_neg_3() -> u64 {
        let r0 = u64::from(3_u32);
        let r0 = u64::from(low32(r0).wrapping_neg());
        r0
    }

    #[inline(never)]
    fn alu_neg_neg_neg_3_3() -> u64 {
        let r0 = u64::from(0xfffffffd_u32);
        let r0 = u64::from(low32(r0).wrapping_neg());
        r0
    }

    holds!(
        alu_neg_neg_3_neg_3,
        alu_neg_neg_neg_3_3     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12086`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_and_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8) & 0x75bcd15);
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_imm_and_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9) & 0x75bcd15);
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_imm_and_to_r8_no_clobbering,
        alu32_imm_and_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12088`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_or_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8) | 0x75bcd15);
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_imm_or_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9) | 0x75bcd15);
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_imm_or_to_r8_no_clobbering,
        alu32_imm_or_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12090`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_xor_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8) ^ 0x75bcd15);
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_imm_xor_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9) ^ 0x75bcd15);
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_imm_xor_to_r8_no_clobbering,
        alu32_imm_xor_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12092`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_lsh_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8) << 12);
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_imm_lsh_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9) << 12);
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_imm_lsh_to_r8_no_clobbering,
        alu32_imm_lsh_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12094`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_rsh_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8) >> 12);
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_imm_rsh_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9) >> 12);
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_imm_rsh_to_r8_no_clobbering,
        alu32_imm_rsh_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12096`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_arsh_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from((low32(r8).cast_signed() >> 12).cast_unsigned());
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_imm_arsh_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from((low32(r9).cast_signed() >> 12).cast_unsigned());
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_imm_arsh_to_r8_no_clobbering,
        alu32_imm_arsh_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12098`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_add_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8).wrapping_add(0x75bcd15));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_imm_add_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9).wrapping_add(0x75bcd15));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_imm_add_to_r8_no_clobbering,
        alu32_imm_add_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12100`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_sub_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8).wrapping_sub(0x75bcd15));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_imm_sub_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9).wrapping_sub(0x75bcd15));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_imm_sub_to_r8_no_clobbering,
        alu32_imm_sub_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12102`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_mul_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8).wrapping_mul(0x75bcd15));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_imm_mul_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9).wrapping_mul(0x75bcd15));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_imm_mul_to_r8_no_clobbering,
        alu32_imm_mul_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12104`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_div_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(div32(low32(r8), 0x75bcd15));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_imm_div_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(div32(low32(r9), 0x75bcd15));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_imm_div_to_r8_no_clobbering,
        alu32_imm_div_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12106`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_mod_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(mod32(low32(r8), 0x75bcd15));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_imm_mod_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(mod32(low32(r9), 0x75bcd15));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_imm_mod_to_r8_no_clobbering,
        alu32_imm_mod_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12132`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_and_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8) & low32(r1));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_reg_and_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9) & low32(r1));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_reg_and_to_r8_no_clobbering,
        alu32_reg_and_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12134`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_or_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8) | low32(r1));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_reg_or_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9) | low32(r1));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_reg_or_to_r8_no_clobbering,
        alu32_reg_or_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12136`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_xor_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8) ^ low32(r1));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_reg_xor_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9) ^ low32(r1));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_reg_xor_to_r8_no_clobbering,
        alu32_reg_xor_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12138`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_lsh_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8).wrapping_shl(low32(r1)));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_reg_lsh_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9).wrapping_shl(low32(r1)));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_reg_lsh_to_r8_no_clobbering,
        alu32_reg_lsh_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12140`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_rsh_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8).wrapping_shr(low32(r1)));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_reg_rsh_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9).wrapping_shr(low32(r1)));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_reg_rsh_to_r8_no_clobbering,
        alu32_reg_rsh_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12142`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_arsh_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(
            low32(r8)
                .cast_signed()
                .wrapping_shr(low32(r1))
                .cast_unsigned(),
        );
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_reg_arsh_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(
            low32(r9)
                .cast_signed()
                .wrapping_shr(low32(r1))
                .cast_unsigned(),
        );
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_reg_arsh_to_r8_no_clobbering,
        alu32_reg_arsh_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12144`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_add_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8).wrapping_add(low32(r1)));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_reg_add_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9).wrapping_add(low32(r1)));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_reg_add_to_r8_no_clobbering,
        alu32_reg_add_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12146`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_sub_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8).wrapping_sub(low32(r1)));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_reg_sub_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9).wrapping_sub(low32(r1)));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_reg_sub_to_r8_no_clobbering,
        alu32_reg_sub_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12148`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_mul_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(low32(r8).wrapping_mul(low32(r1)));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_reg_mul_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(low32(r9).wrapping_mul(low32(r1)));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_reg_mul_to_r8_no_clobbering,
        alu32_reg_mul_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12150`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_div_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(div32(low32(r8), low32(r1)));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_reg_div_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(div32(low32(r9), low32(r1)));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_reg_div_to_r8_no_clobbering,
        alu32_reg_div_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12152`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_mod_to_r8_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r8 = u64::from(mod32(low32(r8), low32(r1)));
        let r8 = u64::from(8_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn alu32_reg_mod_to_r9_no_clobbering() -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let _r9 = u64::from(mod32(low32(r9), low32(r1)));
        let r9 = u64::from(9_u32);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        alu32_reg_mod_to_r8_no_clobbering,
        alu32_reg_mod_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12233`.
const _: () = {
    #[inline(never)]
    fn alu32_mov_x_src_preserved_in_zext() -> u64 {
        let r1: u64 = 0x123456789acbdef;
        let _r2: u64 = 0xfedcba9876543210;
        let r0 = r1;
        let _r2 = u64::from(low32(r1));
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(alu32_mov_x_src_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12234`.
const _: () = {
    #[inline(never)]
    fn alu32_and_x_src_preserved_in_zext() -> u64 {
        let r1: u64 = 0x123456789acbdef;
        let r2: u64 = 0xfedcba9876543210;
        let r0 = r1;
        let _r2 = u64::from(low32(r2) & low32(r1));
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(alu32_and_x_src_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12235`.
const _: () = {
    #[inline(never)]
    fn alu32_or_x_src_preserved_in_zext() -> u64 {
        let r1: u64 = 0x123456789acbdef;
        let r2: u64 = 0xfedcba9876543210;
        let r0 = r1;
        let _r2 = u64::from(low32(r2) | low32(r1));
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(alu32_or_x_src_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12236`.
const _: () = {
    #[inline(never)]
    fn alu32_xor_x_src_preserved_in_zext() -> u64 {
        let r1: u64 = 0x123456789acbdef;
        let r2: u64 = 0xfedcba9876543210;
        let r0 = r1;
        let _r2 = u64::from(low32(r2) ^ low32(r1));
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(alu32_xor_x_src_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12237`.
const _: () = {
    #[inline(never)]
    fn alu32_add_x_src_preserved_in_zext() -> u64 {
        let r1: u64 = 0x123456789acbdef;
        let r2: u64 = 0xfedcba9876543210;
        let r0 = r1;
        let _r2 = u64::from(low32(r2).wrapping_add(low32(r1)));
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(alu32_add_x_src_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12238`.
const _: () = {
    #[inline(never)]
    fn alu32_sub_x_src_preserved_in_zext() -> u64 {
        let r1: u64 = 0x123456789acbdef;
        let r2: u64 = 0xfedcba9876543210;
        let r0 = r1;
        let _r2 = u64::from(low32(r2).wrapping_sub(low32(r1)));
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(alu32_sub_x_src_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12239`.
const _: () = {
    #[inline(never)]
    fn alu32_mul_x_src_preserved_in_zext() -> u64 {
        let r1: u64 = 0x123456789acbdef;
        let r2: u64 = 0xfedcba9876543210;
        let r0 = r1;
        let _r2 = u64::from(low32(r2).wrapping_mul(low32(r1)));
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(alu32_mul_x_src_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12469`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro registers($($line:literal $name:ident: $op:ident $imm:literal, |$r:ident| $insn:expr;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                fill_registers!(
                    0x76543210,
                    zext32(alu_result(0x76543210, $imm, $op, F_ALU32).unwrap()),
                    |$r| $insn
                )
            }
        )+

        holds!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    registers! {
        12469 alu32_mov_k_registers: BPF_MOV 0x01234567, |_r| u64::from(0x01234567_u32);
        12477 alu32_and_k_registers: BPF_AND 0x01234567, |r| u64::from(low32(r) & 0x01234567);
        12485 alu32_or_k_registers: BPF_OR 0x01234567, |r| u64::from(low32(r) | 0x01234567);
        12493 alu32_xor_k_registers: BPF_XOR 0x01234567, |r| u64::from(low32(r) ^ 0x01234567);
        12501 alu32_lsh_k_registers: BPF_LSH 7, |r| u64::from(low32(r) << 7);
        12509 alu32_rsh_k_registers: BPF_RSH 7, |r| u64::from(low32(r) >> 7);
        12517 alu32_arsh_k_registers: BPF_ARSH 7,
            |r| u64::from((low32(r).cast_signed() >> 7).cast_unsigned());
        12525 alu32_add_k_registers: BPF_ADD 0x01234567,
            |r| u64::from(low32(r).wrapping_add(0x01234567));
        12533 alu32_sub_k_registers: BPF_SUB 0x01234567,
            |r| u64::from(low32(r).wrapping_sub(0x01234567));
        12541 alu32_mul_k_registers: BPF_MUL 0x01234567,
            |r| u64::from(low32(r).wrapping_mul(0x01234567));
    }
};

/// Scalar and memory operations from `lib/test_bpf.c:12679`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro pairs($($line:literal $name:ident: $op:ident $src:literal, |$x:ident, $y:ident| $insn:expr;)+) {
        $(
            #[allow(unused_assignments)]
            #[inline(never)]
            fn $name() -> u64 {
                fill_pairs!(
                    0x76543210_u64,
                    $src,
                    zext32(alu_result(0x76543210, $src, $op, 0).unwrap()),
                    zext32(alu_result($src, $src, $op, 0).unwrap()),
                    |$x, $y| $insn
                )
            }
        )+

        holds!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    pairs! {
        12679 alu32_mov_x_register_combinations: BPF_MOV 0x01234567, |_x, y| u64::from(low32(y));
        12687 alu32_and_x_register_combinations: BPF_AND 0x01234567,
            |x, y| u64::from(low32(x) & low32(y));
        12695 alu32_or_x_register_combinations: BPF_OR 0x01234567,
            |x, y| u64::from(low32(x) | low32(y));
        12703 alu32_xor_x_register_combinations: BPF_XOR 0x01234567,
            |x, y| u64::from(low32(x) ^ low32(y));
        12711 alu32_lsh_x_register_combinations: BPF_LSH 7,
            |x, y| u64::from(low32(x).wrapping_shl(low32(y)));
        12719 alu32_rsh_x_register_combinations: BPF_RSH 7,
            |x, y| u64::from(low32(x).wrapping_shr(low32(y)));
        12727 alu32_arsh_x_register_combinations: BPF_ARSH 7,
            |x, y| u64::from(low32(x).cast_signed().wrapping_shr(low32(y)).cast_unsigned());
        12735 alu32_add_x_register_combinations: BPF_ADD 0x01234567,
            |x, y| u64::from(low32(x).wrapping_add(low32(y)));
        12743 alu32_sub_x_register_combinations: BPF_SUB 0x01234567,
            |x, y| u64::from(low32(x).wrapping_sub(low32(y)));
        12751 alu32_mul_x_register_combinations: BPF_MUL 0x01234567,
            |x, y| u64::from(low32(x).wrapping_mul(low32(y)));
    }
};

/// Scalar and memory operations from `lib/test_bpf.c:12825`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro shift {
        (BPF_LSH K $r1:ident $r2:ident $imm:literal) => { u64::from(low32($r1) << $imm) },
        (BPF_RSH K $r1:ident $r2:ident $imm:literal) => { u64::from(low32($r1) >> $imm) },
        (BPF_ARSH K $r1:ident $r2:ident $imm:literal) => {
            u64::from((low32($r1).cast_signed() >> $imm).cast_unsigned())
        },
        (BPF_LSH X $r1:ident $r2:ident $imm:literal) => {
            u64::from(low32($r1).wrapping_shl(low32($r2)))
        },
        (BPF_RSH X $r1:ident $r2:ident $imm:literal) => {
            u64::from(low32($r1).wrapping_shr(low32($r2)))
        },
        (BPF_ARSH X $r1:ident $r2:ident $imm:literal) => {
            u64::from(low32($r1).cast_signed().wrapping_shr(low32($r2)).cast_unsigned())
        },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro narrowed {
        (BPF_ARSH $value:literal) => { sext32($value) },
        ($op:ident $value:literal) => { zext32($value) },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro amounts {
        ($r0:ident $r3:ident $value:literal $op:ident K; $($imm:literal)+) => {
            $(
                let r1 = $r3;
                let _r2: u64 = $imm;
                let r1 = shift!($op K r1 _r2 $imm);
                let r4: u64 =
                    const { zext32(alu_result(narrowed!($op $value), $imm, $op, 0).unwrap()) };
                if r1 != r4 {
                    return $r0;
                }
            )+
        },
        ($r0:ident $r3:ident $value:literal $op:ident X; $($imm:literal)+) => {
            $(
                let r1 = $r3;
                let r2: u64 = $imm;
                let r1 = shift!($op X r1 r2 $imm);
                let r4: u64 =
                    const { zext32(alu_result(narrowed!($op $value), $imm, $op, 0).unwrap()) };
                if r1 != r4 {
                    return $r0;
                }
            )+
        },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro values($r0:ident $r3:ident $value:literal $op:ident $mode:ident) {
        let $r3: u64 = $value;
        amounts!($r0 $r3 $value $op $mode;
            0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25
            26 27 28 29 30 31);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro all_values($($line:literal $name:ident: $op:ident $mode:ident;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let r0: u64 = 0;
                values!(r0 r3 0x0123456789abcdef $op $mode);
                values!(r0 r3 0xfedcba9876543210 $op $mode);
                values!(r0 r3 0xfedcba0198765432 $op $mode);
                values!(r0 r3 0x0123458967abcdef $op $mode);
                let r0: u64 = 1;
                r0
            }
        )+

        holds!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    all_values! {
        12825 alu32_lsh_k_all_shift_values: BPF_LSH K;
        12833 alu32_rsh_k_all_shift_values: BPF_RSH K;
        12841 alu32_arsh_k_all_shift_values: BPF_ARSH K;
        12849 alu32_lsh_x_all_shift_values: BPF_LSH X;
        12857 alu32_rsh_x_all_shift_values: BPF_RSH X;
        12865 alu32_arsh_x_all_shift_values: BPF_ARSH X;
    }
};

/// Scalar and memory operations from `lib/test_bpf.c:12905`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro shift {
        (BPF_LSH $r1:ident) => { u64::from(low32($r1).wrapping_shl(low32($r1))) },
        (BPF_RSH $r1:ident) => { u64::from(low32($r1).wrapping_shr(low32($r1))) },
        (BPF_ARSH $r1:ident) => {
            u64::from(low32($r1).cast_signed().wrapping_shr(low32($r1)).cast_unsigned())
        },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro same($r0:ident $op:ident; $($value:literal)+) {
        $(
            let r1: u64 = $value;
            let r1 = shift!($op r1);
            let r2: u64 = const { zext32(alu_result($value, $value, $op, 0).unwrap()) };
            if r1 != r2 {
                return $r0;
            }
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro same_register($($line:literal $name:ident: $op:ident;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let r0: u64 = 0;
                same!(r0 $op;
                    0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24
                    25 26 27 28 29 30 31);
                let r0: u64 = 1;
                r0
            }
        )+

        holds!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    same_register! {
        12905 alu32_lsh_x_all_shift_values_with_the_same_register: BPF_LSH;
        12913 alu32_rsh_x_all_shift_values_with_the_same_register: BPF_RSH;
        12921 alu32_arsh_x_all_shift_values_with_the_same_register: BPF_ARSH;
    }
};

/// Scalar and memory operations from `progs/verifier_unpriv.c:610`.
const _: () = {
    #[inline(never)]
    fn alu32_mov_u32_const() -> u64 {
        let mut w7: u32 = 0;
        w7 ^= w7;
        let r0 = u64::from(w7);
        if r0 != 0 {
            return load64(
                core::ptr::with_exposed_provenance(offset(u64::from(w7))),
                0,
            );
        }
        r0
    }

    holds!(
        alu32_mov_u32_const     => [LinuxSafe, XDP]
    );
};
