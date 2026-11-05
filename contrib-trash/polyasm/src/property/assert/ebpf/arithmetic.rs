use core::polyasm::ebpf::{execute, execute_with, instruction};

use super::*;

/// `verifier/basic_instr.c:2`, "add+sub+mul": `1 + 2 - 3 - 1` times 3
/// answers -3, and `r0 = r1; exit` returns it. `.result = ACCEPT, .retval =
/// -3`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn add_sub_mul() -> u64 {
        let mut r1: u64 = 1;
        r1 = r1.wrapping_add(2);
        let r2: u64 = 3;
        r1 = r1.wrapping_sub(r2);
        r1 = r1.wrapping_add_signed(-1);
        r1 = r1.wrapping_mul(3);
        r1
    }

    holds!(add_sub_mul      => [LinuxSafe, XDP]);
};

/// `verifier/basic_instr.c:16`, "xor32 zero extend check": `w2 ^= w2`
/// clears the low half and zero-extends, so `r2` reads 0 and the program
/// returns 1. `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT, .retval = 1`:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn xor32_zero_extend_check() -> u64 {
        let mut r2 = u64::from((-1_i32).cast_unsigned());
        r2 <<= 32;
        r2 |= 0xffff;
        r2 = u64::from(low32(r2) ^ low32(r2));
        let mut r0 = u64::from(2_u32);
        if r2 == 0 {
            r0 = u64::from(1_u32);
        }
        r0
    }

    holds!(xor32_zero_extend_check      => [LinuxSafe, XDP]);
};

/// `verifier/basic_instr.c:31` to `:96`, the arithmetic right shifts
/// ("arsh32 on imm", "arsh32 on imm 2", "arsh32 on reg", "arsh32 on reg 2",
/// "arsh64 on imm", "arsh64 on reg"): `w0 s>>= 7` of the low half
/// `0x85667788` answers -16069393 and `w0 s>>= w1` by 15 of `0x55667788`
/// answers 43724. `.result = ACCEPT` with `.retval = 0`, `-16069393`, `0`
/// and `43724` for the 32-bit programs: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn arsh32_on_imm() -> u64 {
        let mut r0: u64 = 1;
        r0 = u64::from((low32(r0).cast_signed() >> 5).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn arsh32_on_imm_2() -> u64 {
        let mut r0: u64 = 0x1122334485667788;
        r0 = u64::from((low32(r0).cast_signed() >> 7).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn arsh32_on_reg() -> u64 {
        let mut r0: u64 = 1;
        let r1: u64 = 5;
        r0 = u64::from(
            low32(r0)
                .cast_signed()
                .wrapping_shr(low32(r1))
                .cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn arsh32_on_reg_2() -> u64 {
        let mut r0: u64 = 0xffff55667788;
        let r1: u64 = 15;
        r0 = u64::from(
            low32(r0)
                .cast_signed()
                .wrapping_shr(low32(r1))
                .cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn arsh64_on_imm() -> u64 {
        let mut r0: u64 = 1;
        r0 = (r0.cast_signed() >> 5).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn arsh64_on_reg() -> u64 {
        let mut r0: u64 = 1;
        let r1: u64 = 5;
        r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        r0
    }

    holds!(
        arsh32_on_imm,
        arsh32_on_imm_2,
        arsh32_on_reg,
        arsh32_on_reg_2,
        arsh64_on_imm,
        arsh64_on_reg     => [LinuxSafe, XDP]
    );
};

/// `verifier/basic_instr.c:105` to `:172`, the 64-bit shifts by zero
/// ("lsh64 by 0 imm", "rsh64 by 0 imm", "arsh64 by 0 imm", "lsh64 by 0
/// reg", "rsh64 by 0 reg", "arsh64 by 0 reg"): each keeps the value, so the
/// program returns the 1 of `r0`. `.result = ACCEPT, .retval = 1`: the
/// kernel loads each program.
const _: () = {
    #[inline(never)]
    fn lsh64_by_0_imm() -> u64 {
        let mut r0: u64 = 1;
        let mut r1: u64 = 1;
        r1 <<= 0;
        if r1 != 1 {
            r0 = 2;
        }
        r0
    }

    #[inline(never)]
    fn rsh64_by_0_imm() -> u64 {
        let mut r0: u64 = 1;
        let mut r1: u64 = 0x100000000;
        let r2 = r1;
        r1 >>= 0;
        if r1 != r2 {
            r0 = 2;
        }
        r0
    }

    #[inline(never)]
    fn arsh64_by_0_imm() -> u64 {
        let mut r0: u64 = 1;
        let mut r1: u64 = 0x100000000;
        let r2 = r1;
        r1 = (r1.cast_signed() >> 0).cast_unsigned();
        if r1 != r2 {
            r0 = 2;
        }
        r0
    }

    #[inline(never)]
    fn lsh64_by_0_reg() -> u64 {
        let mut r0: u64 = 1;
        let mut r1: u64 = 1;
        let r2: u64 = 0;
        r1 = r1.wrapping_shl(low32(r2));
        if r1 != 1 {
            r0 = 2;
        }
        r0
    }

    #[inline(never)]
    fn rsh64_by_0_reg() -> u64 {
        let mut r0: u64 = 1;
        let mut r1: u64 = 0x100000000;
        let r2 = r1;
        let r3: u64 = 0;
        r1 = r1.wrapping_shr(low32(r3));
        if r1 != r2 {
            r0 = 2;
        }
        r0
    }

    #[inline(never)]
    fn arsh64_by_0_reg() -> u64 {
        let mut r0: u64 = 1;
        let mut r1: u64 = 0x100000000;
        let r2 = r1;
        let r3: u64 = 0;
        r1 = r1.cast_signed().wrapping_shr(low32(r3)).cast_unsigned();
        if r1 != r2 {
            r0 = 2;
        }
        r0
    }

    holds!(
        lsh64_by_0_imm,
        rsh64_by_0_imm,
        arsh64_by_0_imm,
        lsh64_by_0_reg,
        rsh64_by_0_reg,
        arsh64_by_0_reg     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `verifier/basic_instr.c:195`.
const _: () = {
    #[inline(never)]
    fn mov64_src_dst(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut r2: u64 = 0;
        r2 = core::convert::identity(r2);
        let _r1 = context.wrapping_add(offset(r2));
        0
    }

    #[inline(never)]
    fn mov64_src_dst_2(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r3: u64 = 0;
        let r2 = r3;
        let _r1 = context.wrapping_add(offset(r2));
        0
    }

    holds!(mov64_src_dst, mov64_src_dst_2      => [LinuxSafe, XDP]);
};

/// `verifier/jit.c:2` and `:24`, "jit: lsh, rsh, arsh by 1" and "jit: lsh,
/// rsh, arsh by reg": `0xff` shifted left by 1 twice answers `0x3fc`,
/// shifted right by 1 twice answers `0xff`, and the arithmetic shifts
/// answer `0x7f` and 0, each comparison leaving for the `exit` of a wrong
/// answer. `.result = ACCEPT, .retval = 2`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn jit_lsh_rsh_arsh_by_1() -> u64 {
        let mut r0: u64 = 1;
        let mut r1: u64 = 0xff;
        r1 <<= 1;
        r1 = u64::from(low32(r1) << 1);
        if r1 != 0x3fc {
            return r0;
        }
        r1 >>= 1;
        r1 = u64::from(low32(r1) >> 1);
        if r1 != 0xff {
            return r0;
        }
        r1 = (r1.cast_signed() >> 1).cast_unsigned();
        if r1 != 0x7f {
            return r0;
        }
        r0 = 2;
        r0
    }

    #[inline(never)]
    fn jit_lsh_rsh_arsh_by_reg() -> u64 {
        let mut r0: u64 = 1;
        let mut r4: u64 = 1;
        let mut r1: u64 = 0xff;
        r1 = r1.wrapping_shl(low32(r0));
        r1 = u64::from(low32(r1).wrapping_shl(low32(r4)));
        if r1 != 0x3fc {
            return r0;
        }
        r1 = r1.wrapping_shr(low32(r4));
        r4 = r1;
        r4 = u64::from(low32(r4).wrapping_shr(low32(r0)));
        if r4 != 0xff {
            return r0;
        }
        r4 = r4.cast_signed().wrapping_shr(low32(r4)).cast_unsigned();
        if r4 != 0 {
            return r0;
        }
        r0 = 2;
        r0
    }

    holds!(jit_lsh_rsh_arsh_by_1, jit_lsh_rsh_arsh_by_reg      => [
        LinuxSafe, XDP,
    ]);
};

/// `verifier/jit.c:75`, "jit: various mul tests": the 64-bit and 32-bit
/// products of `0xfefefe` and `0xefefef` by register and by immediate, of
/// `0xfefefe` by `0x2b` and of `0xeeff0d413122` by `0xfefefe`, each compared
/// with its constant answer, the `r0 = 1; exit` of a wrong answer standing
/// on a path the kernel walks as dead. `.result = ACCEPT, .retval = 2`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jit_various_mul_tests() -> u64 {
        let mut r2: u64 = 0xeeff0d413122;
        let mut r0: u64 = 0xfefefe;
        let mut r1: u64 = 0xefefef;
        r0 = r0.wrapping_mul(r1);
        if r0 != r2 {
            return 1;
        }
        let mut r3: u64 = 0xfefefe;
        r3 = r3.wrapping_mul(r1);
        if r3 != r2 {
            return 1;
        }
        r3 = 0xfefefe;
        r3 = r3.wrapping_mul(0xefefef);
        if r3 != r2 {
            return 1;
        }
        r2 = u64::from(low32(r2));
        r0 = 0xfefefe;
        r0 = u64::from(low32(r0).wrapping_mul(low32(r1)));
        if r0 != r2 {
            return 1;
        }
        r3 = 0xfefefe;
        r3 = u64::from(low32(r3).wrapping_mul(low32(r1)));
        if r3 != r2 {
            return 1;
        }
        r3 = 0xfefefe;
        r3 = u64::from(low32(r3).wrapping_mul(0xefefef));
        if r3 != r2 {
            return 1;
        }
        r0 = 0xfefefe;
        r2 = 0x2ad4d4aa;
        r0 = u64::from(low32(r0).wrapping_mul(0x2b));
        if r0 != r2 {
            return 1;
        }
        r0 = 0x952a7bbc;
        r1 = 0xfefefe;
        let mut r5: u64 = 0xeeff0d413122;
        r5 = u64::from(low32(r5).wrapping_mul(low32(r1)));
        if r5 != r0 {
            return 1;
        }
        2
    }

    holds!(jit_various_mul_tests      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_and.c:22`.
const _: () = {
    #[inline(never)]
    fn invalid_and_of_negative_number(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            store64(core::ptr::null_mut(), 0, 4);
            return 0;
        };
        let mut r1 = u64::from(r0[0]);
        r1 &= (-4_i64).cast_unsigned();
        r1 <<= 2;
        let r0 = r0.as_mut_ptr().wrapping_add(offset(r1));
        r1 = 4;
        // SAFETY: the store writes 8 bytes at `r0`, the access the kernel
        // checks against the 48 bytes of the value.
        unsafe { r0.cast::<u64>().write_unaligned(r1) };
        address(r0)
    }

    breaks!(
        invalid_and_of_negative_number     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_and.c:51`.
const _: () = {
    #[inline(never)]
    fn invalid_range_check(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let mut r1 =
            u64::from(u32::from_le_bytes([r0[0], r0[1], r0[2], r0[3]]));
        let mut r9: u64 = 1;
        r1 = u64::from(mod32(low32(r1), 2));
        r1 = u64::from(low32(r1).wrapping_add(1));
        r9 = u64::from(low32(r9) & low32(r1));
        r9 = u64::from(low32(r9).wrapping_add(1));
        r9 = u64::from(low32(r9) >> 1);
        let mut r3 = u64::from(1_u32);
        r3 = u64::from(low32(r3).wrapping_sub(low32(r9)));
        r3 = u64::from(low32(r3).wrapping_mul(0x10000000));
        let r0 = r0.as_mut_ptr().wrapping_add(offset(r3));
        // SAFETY: the store writes 4 bytes at `r0`, the access the kernel
        // checks against the 48 bytes of the value.
        unsafe { r0.cast::<u32>().write_unaligned(low32(r3)) };
        address(r0)
    }

    breaks!(
        invalid_range_check     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_and.c:86`.
const _: () = {
    #[inline(never)]
    fn known_subreg_with_unknown_reg(random: u64) -> u64 {
        const PROGRAM: [u64; 7] = [
            0x0000_0020_0000_0067,
            0x0000_0001_0000_0007,
            0xffff_1234_0000_0057,
            0x0000_0001_0001_00a6,
            0x0000_0000_0200_1161,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 7, 0>(&PROGRAM, random, &[])
    }

    holds!(
        known_subreg_with_unknown_reg     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_mul.c:11`: mask with 2, set bit 0, multiply by 3,
/// and mask with 4. The resulting scalar selects return 1 or return 0.
const _: () = {
    #[inline(never)]
    fn mul_precise(random: u64) -> u64 {
        let mut r0 = random;
        r0 &= 0x2;
        r0 |= 0x1;
        r0 = r0.wrapping_mul(0x3);
        r0 &= 0x4;
        if r0 != 0 {
            return 1;
        }
        0
    }

    holds!(mul_precise      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_masking.c:368`.
const _: () = {
    #[inline(never)]
    fn masking_test_in_bounds_7() -> u64 {
        let mut r3 = (-46_i64).cast_unsigned();
        r3 = r3.wrapping_mul((-1_i64).cast_unsigned());
        let mut r2 = u64::from(47_u32 - 1);
        r2 = r2.wrapping_sub(r3);
        r2 |= r3;
        r2 = r2.wrapping_neg();
        r2 = (r2.cast_signed() >> 63).cast_unsigned();
        r3 &= r2;
        r3
    }

    #[inline(never)]
    fn masking_test_in_bounds_8() -> u64 {
        let mut r3 = (-47_i64).cast_unsigned();
        r3 = r3.wrapping_mul((-1_i64).cast_unsigned());
        let mut r2 = u64::from(47_u32 - 1);
        r2 = r2.wrapping_sub(r3);
        r2 |= r3;
        r2 = r2.wrapping_neg();
        r2 = (r2.cast_signed() >> 63).cast_unsigned();
        r3 &= r2;
        r3
    }

    holds!(
        masking_test_in_bounds_7,
        masking_test_in_bounds_8     => [LinuxSafe, XDP]
    );
};

/// `3rd/ubpf/tests/arsh32-high-shift.data`, `arsh64.data`, `arsh.data`,
/// `arsh-reg.data` and `rsh-reg.data`: `mov %r0, 8; lddw %r1, 0x100000001;
/// arsh32 %r0, %r1` (a 32-bit shift by the low 32 bits of `r1`), `mov32 %r0,
/// 1; lsh %r0, 63; arsh %r0, 55; mov32 %r1, 5; arsh %r0, %r1`, `mov32 %r0,
/// 0xf8; lsh32 %r0, 28; arsh32 %r0, 16`, the same with `mov32 %r1, 16;
/// arsh32 %r0, %r1`, and `mov %r0, 0x10; mov %r7, 4; rsh %r0, %r7` (`--
/// result 0x4`, `0xfffffffffffffff8`, `0xffff8000`, `0xffff8000`, `0x1`):
/// uBPF loads the five programs. The kernel loads the same forms
/// (`verifier/basic_instr.c`, "arsh32 on imm", "arsh32 on reg", "arsh64 on
/// imm", "arsh64 on reg"; `verifier/jit.c`, "jit: lsh, rsh, arsh by reg").
const _: () = {
    #[inline(never)]
    fn arsh32_high_shift() -> u64 {
        let mut r0: u64 = 8;
        let r1: u64 = 0x100000001;
        r0 = u64::from(
            low32(r0)
                .cast_signed()
                .wrapping_shr(low32(r1))
                .cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn arsh32_high_shift_kernel() -> u64 {
        let mut r0: u64 = 8;
        let r1: u64 = 0x100000001;
        r0 = u64::from(
            low32(r0)
                .cast_signed()
                .wrapping_shr(low32(r1))
                .cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn arsh64() -> u64 {
        let mut r0 = u64::from(1_u32);
        r0 <<= 63;
        r0 = (r0.cast_signed() >> 55).cast_unsigned();
        let r1 = u64::from(5_u32);
        r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn arsh64_kernel() -> u64 {
        let mut r0 = u64::from(1_u32);
        r0 <<= 63;
        r0 = (r0.cast_signed() >> 55).cast_unsigned();
        let r1 = u64::from(5_u32);
        r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn arsh() -> u64 {
        let mut r0 = u64::from(0xf8_u32);
        r0 = u64::from(low32(r0) << 28);
        r0 = u64::from((low32(r0).cast_signed() >> 16).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn arsh_kernel() -> u64 {
        let mut r0 = u64::from(0xf8_u32);
        r0 = u64::from(low32(r0) << 28);
        r0 = u64::from((low32(r0).cast_signed() >> 16).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn arsh_reg() -> u64 {
        let mut r0 = u64::from(0xf8_u32);
        let r1 = u64::from(16_u32);
        r0 = u64::from(low32(r0) << 28);
        r0 = u64::from(
            low32(r0)
                .cast_signed()
                .wrapping_shr(low32(r1))
                .cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn arsh_reg_kernel() -> u64 {
        let mut r0 = u64::from(0xf8_u32);
        let r1 = u64::from(16_u32);
        r0 = u64::from(low32(r0) << 28);
        r0 = u64::from(
            low32(r0)
                .cast_signed()
                .wrapping_shr(low32(r1))
                .cast_unsigned(),
        );
        r0
    }

    #[inline(never)]
    fn rsh_reg() -> u64 {
        let mut r0: u64 = 0x10;
        let r7: u64 = 4;
        r0 = r0.wrapping_shr(low32(r7));
        r0
    }

    #[inline(never)]
    fn rsh_reg_kernel() -> u64 {
        let mut r0: u64 = 0x10;
        let r7: u64 = 4;
        r0 = r0.wrapping_shr(low32(r7));
        r0
    }

    holds!(arsh32_high_shift, arsh64, arsh, arsh_reg, rsh_reg      => [EBPF]);
    holds!(
        arsh32_high_shift_kernel,
        arsh64_kernel,
        arsh_kernel,
        arsh_reg_kernel,
        rsh_reg_kernel     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:3821`.
const _: () = {
    #[inline(never)]
    fn int_add_trivial() -> u64 {
        let r1: u64 = 1;
        let r1 = r1.wrapping_add(2);
        let r2: u64 = 3;
        let r1 = r1.wrapping_sub(r2);
        let r1 = r1.wrapping_add_signed(-1);
        let r1 = r1.wrapping_mul(3);
        let r0 = r1;
        r0
    }

    #[inline(never)]
    fn int_mul_x() -> u64 {
        let r0: u64 = 0xffffffffffffffff;
        let r1: u64 = 0xffffffffffffffff;
        let r2: u64 = 3;
        let r1 = r1.wrapping_mul(r2);
        if r1 != 0xfffffffffffffffd {
            return r0;
        }
        let r0: u64 = 1;
        r0
    }

    #[inline(never)]
    fn int_mul_x2() -> u64 {
        let r0 = u64::from(0xffffffff_u32);
        let r1 = u64::from(0xffffffff_u32);
        let r2 = u64::from(3_u32);
        let r1 = r1.wrapping_mul(r2);
        let r1 = r1 >> 8;
        if r1 != 0x2ffffff {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn int_mul32_x() -> u64 {
        let r0 = u64::from(0xffffffff_u32);
        let r1: u64 = 0xffffffffffffffff;
        let r2 = u64::from(3_u32);
        let r1 = u64::from(low32(r1).wrapping_mul(low32(r2)));
        let r1 = r1 >> 8;
        if r1 != 0xffffff {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn int_add_64_bit() -> u64 {
        let r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let r0 = r0.wrapping_add(20);
        let r1 = r1.wrapping_add(20);
        let r2 = r2.wrapping_add(20);
        let r3 = r3.wrapping_add(20);
        let r4 = r4.wrapping_add(20);
        let r5 = r5.wrapping_add(20);
        let r6 = r6.wrapping_add(20);
        let r7 = r7.wrapping_add(20);
        let r8 = r8.wrapping_add(20);
        let r9 = r9.wrapping_add(20);
        let r0 = r0.wrapping_sub(10);
        let r1 = r1.wrapping_sub(10);
        let r2 = r2.wrapping_sub(10);
        let r3 = r3.wrapping_sub(10);
        let r4 = r4.wrapping_sub(10);
        let r5 = r5.wrapping_sub(10);
        let r6 = r6.wrapping_sub(10);
        let r7 = r7.wrapping_sub(10);
        let r8 = r8.wrapping_sub(10);
        let r9 = r9.wrapping_sub(10);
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
        if r0 != 155 {
            return r0;
        }
        let r1 = r1.wrapping_add(r0);
        let r1 = r1.wrapping_add(r1);
        let r1 = r1.wrapping_add(r2);
        let r1 = r1.wrapping_add(r3);
        let r1 = r1.wrapping_add(r4);
        let r1 = r1.wrapping_add(r5);
        let r1 = r1.wrapping_add(r6);
        let r1 = r1.wrapping_add(r7);
        let r1 = r1.wrapping_add(r8);
        let r1 = r1.wrapping_add(r9);
        if r1 != 456 {
            return r0;
        }
        let r2 = r2.wrapping_add(r0);
        let r2 = r2.wrapping_add(r1);
        let r2 = r2.wrapping_add(r2);
        let r2 = r2.wrapping_add(r3);
        let r2 = r2.wrapping_add(r4);
        let r2 = r2.wrapping_add(r5);
        let r2 = r2.wrapping_add(r6);
        let r2 = r2.wrapping_add(r7);
        let r2 = r2.wrapping_add(r8);
        let r2 = r2.wrapping_add(r9);
        if r2 != 1358 {
            return r0;
        }
        let r3 = r3.wrapping_add(r0);
        let r3 = r3.wrapping_add(r1);
        let r3 = r3.wrapping_add(r2);
        let r3 = r3.wrapping_add(r3);
        let r3 = r3.wrapping_add(r4);
        let r3 = r3.wrapping_add(r5);
        let r3 = r3.wrapping_add(r6);
        let r3 = r3.wrapping_add(r7);
        let r3 = r3.wrapping_add(r8);
        let r3 = r3.wrapping_add(r9);
        if r3 != 4063 {
            return r0;
        }
        let r4 = r4.wrapping_add(r0);
        let r4 = r4.wrapping_add(r1);
        let r4 = r4.wrapping_add(r2);
        let r4 = r4.wrapping_add(r3);
        let r4 = r4.wrapping_add(r4);
        let r4 = r4.wrapping_add(r5);
        let r4 = r4.wrapping_add(r6);
        let r4 = r4.wrapping_add(r7);
        let r4 = r4.wrapping_add(r8);
        let r4 = r4.wrapping_add(r9);
        if r4 != 12177 {
            return r0;
        }
        let r5 = r5.wrapping_add(r0);
        let r5 = r5.wrapping_add(r1);
        let r5 = r5.wrapping_add(r2);
        let r5 = r5.wrapping_add(r3);
        let r5 = r5.wrapping_add(r4);
        let r5 = r5.wrapping_add(r5);
        let r5 = r5.wrapping_add(r6);
        let r5 = r5.wrapping_add(r7);
        let r5 = r5.wrapping_add(r8);
        let r5 = r5.wrapping_add(r9);
        if r5 != 36518 {
            return r0;
        }
        let r6 = r6.wrapping_add(r0);
        let r6 = r6.wrapping_add(r1);
        let r6 = r6.wrapping_add(r2);
        let r6 = r6.wrapping_add(r3);
        let r6 = r6.wrapping_add(r4);
        let r6 = r6.wrapping_add(r5);
        let r6 = r6.wrapping_add(r6);
        let r6 = r6.wrapping_add(r7);
        let r6 = r6.wrapping_add(r8);
        let r6 = r6.wrapping_add(r9);
        if r6 != 0x1abe4 {
            return r0;
        }
        let r7 = r7.wrapping_add(r0);
        let r7 = r7.wrapping_add(r1);
        let r7 = r7.wrapping_add(r2);
        let r7 = r7.wrapping_add(r3);
        let r7 = r7.wrapping_add(r4);
        let r7 = r7.wrapping_add(r5);
        let r7 = r7.wrapping_add(r6);
        let r7 = r7.wrapping_add(r7);
        let r7 = r7.wrapping_add(r8);
        let r7 = r7.wrapping_add(r9);
        if r7 != 0x5039d {
            return r0;
        }
        let r8 = r8.wrapping_add(r0);
        let r8 = r8.wrapping_add(r1);
        let r8 = r8.wrapping_add(r2);
        let r8 = r8.wrapping_add(r3);
        let r8 = r8.wrapping_add(r4);
        let r8 = r8.wrapping_add(r5);
        let r8 = r8.wrapping_add(r6);
        let r8 = r8.wrapping_add(r7);
        let r8 = r8.wrapping_add(r8);
        let r8 = r8.wrapping_add(r9);
        if r8 != 0xf0ac7 {
            return r0;
        }
        let r9 = r9.wrapping_add(r0);
        let r9 = r9.wrapping_add(r1);
        let r9 = r9.wrapping_add(r2);
        let r9 = r9.wrapping_add(r3);
        let r9 = r9.wrapping_add(r4);
        let r9 = r9.wrapping_add(r5);
        let r9 = r9.wrapping_add(r6);
        let r9 = r9.wrapping_add(r7);
        let r9 = r9.wrapping_add(r8);
        let r9 = r9.wrapping_add(r9);
        let r0 = r9;
        r0
    }

    #[inline(never)]
    fn int_add_32_bit() -> u64 {
        let r0 = u64::from(20_u32);
        let r1 = u64::from(1_u32);
        let r2 = u64::from(2_u32);
        let r3 = u64::from(3_u32);
        let r4 = u64::from(4_u32);
        let r5 = u64::from(5_u32);
        let r6 = u64::from(6_u32);
        let r7 = u64::from(7_u32);
        let r8 = u64::from(8_u32);
        let r9 = u64::from(9_u32);
        let r1 = r1.wrapping_add(10);
        let r2 = r2.wrapping_add(10);
        let r3 = r3.wrapping_add(10);
        let r4 = r4.wrapping_add(10);
        let r5 = r5.wrapping_add(10);
        let r6 = r6.wrapping_add(10);
        let r7 = r7.wrapping_add(10);
        let r8 = r8.wrapping_add(10);
        let r9 = r9.wrapping_add(10);
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        let r0 = u64::from(low32(r0).wrapping_add(low32(r2)));
        let r0 = u64::from(low32(r0).wrapping_add(low32(r3)));
        let r0 = u64::from(low32(r0).wrapping_add(low32(r4)));
        let r0 = u64::from(low32(r0).wrapping_add(low32(r5)));
        let r0 = u64::from(low32(r0).wrapping_add(low32(r6)));
        let r0 = u64::from(low32(r0).wrapping_add(low32(r7)));
        let r0 = u64::from(low32(r0).wrapping_add(low32(r8)));
        let r0 = u64::from(low32(r0).wrapping_add(low32(r9)));
        if r0 != 155 {
            return r0;
        }
        let r1 = u64::from(low32(r1).wrapping_add(low32(r0)));
        let r1 = u64::from(low32(r1).wrapping_add(low32(r1)));
        let r1 = u64::from(low32(r1).wrapping_add(low32(r2)));
        let r1 = u64::from(low32(r1).wrapping_add(low32(r3)));
        let r1 = u64::from(low32(r1).wrapping_add(low32(r4)));
        let r1 = u64::from(low32(r1).wrapping_add(low32(r5)));
        let r1 = u64::from(low32(r1).wrapping_add(low32(r6)));
        let r1 = u64::from(low32(r1).wrapping_add(low32(r7)));
        let r1 = u64::from(low32(r1).wrapping_add(low32(r8)));
        let r1 = u64::from(low32(r1).wrapping_add(low32(r9)));
        if r1 != 456 {
            return r0;
        }
        let r2 = u64::from(low32(r2).wrapping_add(low32(r0)));
        let r2 = u64::from(low32(r2).wrapping_add(low32(r1)));
        let r2 = u64::from(low32(r2).wrapping_add(low32(r2)));
        let r2 = u64::from(low32(r2).wrapping_add(low32(r3)));
        let r2 = u64::from(low32(r2).wrapping_add(low32(r4)));
        let r2 = u64::from(low32(r2).wrapping_add(low32(r5)));
        let r2 = u64::from(low32(r2).wrapping_add(low32(r6)));
        let r2 = u64::from(low32(r2).wrapping_add(low32(r7)));
        let r2 = u64::from(low32(r2).wrapping_add(low32(r8)));
        let r2 = u64::from(low32(r2).wrapping_add(low32(r9)));
        if r2 != 1358 {
            return r0;
        }
        let r3 = u64::from(low32(r3).wrapping_add(low32(r0)));
        let r3 = u64::from(low32(r3).wrapping_add(low32(r1)));
        let r3 = u64::from(low32(r3).wrapping_add(low32(r2)));
        let r3 = u64::from(low32(r3).wrapping_add(low32(r3)));
        let r3 = u64::from(low32(r3).wrapping_add(low32(r4)));
        let r3 = u64::from(low32(r3).wrapping_add(low32(r5)));
        let r3 = u64::from(low32(r3).wrapping_add(low32(r6)));
        let r3 = u64::from(low32(r3).wrapping_add(low32(r7)));
        let r3 = u64::from(low32(r3).wrapping_add(low32(r8)));
        let r3 = u64::from(low32(r3).wrapping_add(low32(r9)));
        if r3 != 4063 {
            return r0;
        }
        let r4 = u64::from(low32(r4).wrapping_add(low32(r0)));
        let r4 = u64::from(low32(r4).wrapping_add(low32(r1)));
        let r4 = u64::from(low32(r4).wrapping_add(low32(r2)));
        let r4 = u64::from(low32(r4).wrapping_add(low32(r3)));
        let r4 = u64::from(low32(r4).wrapping_add(low32(r4)));
        let r4 = u64::from(low32(r4).wrapping_add(low32(r5)));
        let r4 = u64::from(low32(r4).wrapping_add(low32(r6)));
        let r4 = u64::from(low32(r4).wrapping_add(low32(r7)));
        let r4 = u64::from(low32(r4).wrapping_add(low32(r8)));
        let r4 = u64::from(low32(r4).wrapping_add(low32(r9)));
        if r4 != 12177 {
            return r0;
        }
        let r5 = u64::from(low32(r5).wrapping_add(low32(r0)));
        let r5 = u64::from(low32(r5).wrapping_add(low32(r1)));
        let r5 = u64::from(low32(r5).wrapping_add(low32(r2)));
        let r5 = u64::from(low32(r5).wrapping_add(low32(r3)));
        let r5 = u64::from(low32(r5).wrapping_add(low32(r4)));
        let r5 = u64::from(low32(r5).wrapping_add(low32(r5)));
        let r5 = u64::from(low32(r5).wrapping_add(low32(r6)));
        let r5 = u64::from(low32(r5).wrapping_add(low32(r7)));
        let r5 = u64::from(low32(r5).wrapping_add(low32(r8)));
        let r5 = u64::from(low32(r5).wrapping_add(low32(r9)));
        if r5 != 36518 {
            return r0;
        }
        let r6 = u64::from(low32(r6).wrapping_add(low32(r0)));
        let r6 = u64::from(low32(r6).wrapping_add(low32(r1)));
        let r6 = u64::from(low32(r6).wrapping_add(low32(r2)));
        let r6 = u64::from(low32(r6).wrapping_add(low32(r3)));
        let r6 = u64::from(low32(r6).wrapping_add(low32(r4)));
        let r6 = u64::from(low32(r6).wrapping_add(low32(r5)));
        let r6 = u64::from(low32(r6).wrapping_add(low32(r6)));
        let r6 = u64::from(low32(r6).wrapping_add(low32(r7)));
        let r6 = u64::from(low32(r6).wrapping_add(low32(r8)));
        let r6 = u64::from(low32(r6).wrapping_add(low32(r9)));
        if r6 != 0x1abe4 {
            return r0;
        }
        let r7 = u64::from(low32(r7).wrapping_add(low32(r0)));
        let r7 = u64::from(low32(r7).wrapping_add(low32(r1)));
        let r7 = u64::from(low32(r7).wrapping_add(low32(r2)));
        let r7 = u64::from(low32(r7).wrapping_add(low32(r3)));
        let r7 = u64::from(low32(r7).wrapping_add(low32(r4)));
        let r7 = u64::from(low32(r7).wrapping_add(low32(r5)));
        let r7 = u64::from(low32(r7).wrapping_add(low32(r6)));
        let r7 = u64::from(low32(r7).wrapping_add(low32(r7)));
        let r7 = u64::from(low32(r7).wrapping_add(low32(r8)));
        let r7 = u64::from(low32(r7).wrapping_add(low32(r9)));
        if r7 != 0x5039d {
            return r0;
        }
        let r8 = u64::from(low32(r8).wrapping_add(low32(r0)));
        let r8 = u64::from(low32(r8).wrapping_add(low32(r1)));
        let r8 = u64::from(low32(r8).wrapping_add(low32(r2)));
        let r8 = u64::from(low32(r8).wrapping_add(low32(r3)));
        let r8 = u64::from(low32(r8).wrapping_add(low32(r4)));
        let r8 = u64::from(low32(r8).wrapping_add(low32(r5)));
        let r8 = u64::from(low32(r8).wrapping_add(low32(r6)));
        let r8 = u64::from(low32(r8).wrapping_add(low32(r7)));
        let r8 = u64::from(low32(r8).wrapping_add(low32(r8)));
        let r8 = u64::from(low32(r8).wrapping_add(low32(r9)));
        if r8 != 0xf0ac7 {
            return r0;
        }
        let r9 = u64::from(low32(r9).wrapping_add(low32(r0)));
        let r9 = u64::from(low32(r9).wrapping_add(low32(r1)));
        let r9 = u64::from(low32(r9).wrapping_add(low32(r2)));
        let r9 = u64::from(low32(r9).wrapping_add(low32(r3)));
        let r9 = u64::from(low32(r9).wrapping_add(low32(r4)));
        let r9 = u64::from(low32(r9).wrapping_add(low32(r5)));
        let r9 = u64::from(low32(r9).wrapping_add(low32(r6)));
        let r9 = u64::from(low32(r9).wrapping_add(low32(r7)));
        let r9 = u64::from(low32(r9).wrapping_add(low32(r8)));
        let r9 = u64::from(low32(r9).wrapping_add(low32(r9)));
        let r0 = u64::from(low32(r9));
        r0
    }

    #[inline(never)]
    fn int_sub() -> u64 {
        let r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let r0 = r0.wrapping_sub(r0);
        let r0 = r0.wrapping_sub(r1);
        let r0 = r0.wrapping_sub(r2);
        let r0 = r0.wrapping_sub(r3);
        let r0 = r0.wrapping_sub(r4);
        let r0 = r0.wrapping_sub(r5);
        let r0 = r0.wrapping_sub(r6);
        let r0 = r0.wrapping_sub(r7);
        let r0 = r0.wrapping_sub(r8);
        let r0 = r0.wrapping_sub(r9);
        let r0 = r0.wrapping_sub(10);
        if r0 != 0xffffffffffffffc9 {
            return r0;
        }
        let r1 = r1.wrapping_sub(r0);
        let r1 = r1.wrapping_sub(r2);
        let r1 = r1.wrapping_sub(r3);
        let r1 = r1.wrapping_sub(r4);
        let r1 = r1.wrapping_sub(r5);
        let r1 = r1.wrapping_sub(r6);
        let r1 = r1.wrapping_sub(r7);
        let r1 = r1.wrapping_sub(r8);
        let r1 = r1.wrapping_sub(r9);
        let r1 = r1.wrapping_sub(10);
        let r2 = r2.wrapping_sub(r0);
        let r2 = r2.wrapping_sub(r1);
        let r2 = r2.wrapping_sub(r3);
        let r2 = r2.wrapping_sub(r4);
        let r2 = r2.wrapping_sub(r5);
        let r2 = r2.wrapping_sub(r6);
        let r2 = r2.wrapping_sub(r7);
        let r2 = r2.wrapping_sub(r8);
        let r2 = r2.wrapping_sub(r9);
        let r2 = r2.wrapping_sub(10);
        let r3 = r3.wrapping_sub(r0);
        let r3 = r3.wrapping_sub(r1);
        let r3 = r3.wrapping_sub(r2);
        let r3 = r3.wrapping_sub(r4);
        let r3 = r3.wrapping_sub(r5);
        let r3 = r3.wrapping_sub(r6);
        let r3 = r3.wrapping_sub(r7);
        let r3 = r3.wrapping_sub(r8);
        let r3 = r3.wrapping_sub(r9);
        let r3 = r3.wrapping_sub(10);
        let r4 = r4.wrapping_sub(r0);
        let r4 = r4.wrapping_sub(r1);
        let r4 = r4.wrapping_sub(r2);
        let r4 = r4.wrapping_sub(r3);
        let r4 = r4.wrapping_sub(r5);
        let r4 = r4.wrapping_sub(r6);
        let r4 = r4.wrapping_sub(r7);
        let r4 = r4.wrapping_sub(r8);
        let r4 = r4.wrapping_sub(r9);
        let r4 = r4.wrapping_sub(10);
        let r5 = r5.wrapping_sub(r0);
        let r5 = r5.wrapping_sub(r1);
        let r5 = r5.wrapping_sub(r2);
        let r5 = r5.wrapping_sub(r3);
        let r5 = r5.wrapping_sub(r4);
        let r5 = r5.wrapping_sub(r6);
        let r5 = r5.wrapping_sub(r7);
        let r5 = r5.wrapping_sub(r8);
        let r5 = r5.wrapping_sub(r9);
        let r5 = r5.wrapping_sub(10);
        let r6 = r6.wrapping_sub(r0);
        let r6 = r6.wrapping_sub(r1);
        let r6 = r6.wrapping_sub(r2);
        let r6 = r6.wrapping_sub(r3);
        let r6 = r6.wrapping_sub(r4);
        let r6 = r6.wrapping_sub(r5);
        let r6 = r6.wrapping_sub(r7);
        let r6 = r6.wrapping_sub(r8);
        let r6 = r6.wrapping_sub(r9);
        let r6 = r6.wrapping_sub(10);
        let r7 = r7.wrapping_sub(r0);
        let r7 = r7.wrapping_sub(r1);
        let r7 = r7.wrapping_sub(r2);
        let r7 = r7.wrapping_sub(r3);
        let r7 = r7.wrapping_sub(r4);
        let r7 = r7.wrapping_sub(r5);
        let r7 = r7.wrapping_sub(r6);
        let r7 = r7.wrapping_sub(r8);
        let r7 = r7.wrapping_sub(r9);
        let r7 = r7.wrapping_sub(10);
        let r8 = r8.wrapping_sub(r0);
        let r8 = r8.wrapping_sub(r1);
        let r8 = r8.wrapping_sub(r2);
        let r8 = r8.wrapping_sub(r3);
        let r8 = r8.wrapping_sub(r4);
        let r8 = r8.wrapping_sub(r5);
        let r8 = r8.wrapping_sub(r6);
        let r8 = r8.wrapping_sub(r7);
        let r8 = r8.wrapping_sub(r9);
        let r8 = r8.wrapping_sub(10);
        let r9 = r9.wrapping_sub(r0);
        let r9 = r9.wrapping_sub(r1);
        let r9 = r9.wrapping_sub(r2);
        let r9 = r9.wrapping_sub(r3);
        let r9 = r9.wrapping_sub(r4);
        let r9 = r9.wrapping_sub(r5);
        let r9 = r9.wrapping_sub(r6);
        let r9 = r9.wrapping_sub(r7);
        let r9 = r9.wrapping_sub(r8);
        let r9 = r9.wrapping_sub(10);
        let r0 = r0.wrapping_sub(10);
        let r0 = r0.wrapping_neg();
        let r0 = r0.wrapping_sub(r1);
        let r0 = r0.wrapping_sub(r2);
        let r0 = r0.wrapping_sub(r3);
        let r0 = r0.wrapping_sub(r4);
        let r0 = r0.wrapping_sub(r5);
        let r0 = r0.wrapping_sub(r6);
        let r0 = r0.wrapping_sub(r7);
        let r0 = r0.wrapping_sub(r8);
        let r0 = r0.wrapping_sub(r9);
        r0
    }

    #[inline(never)]
    fn int_mul() -> u64 {
        let r0: u64 = 11;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        let r0 = r0.wrapping_mul(r0);
        let r0 = r0.wrapping_mul(r1);
        let r0 = r0.wrapping_mul(r2);
        let r0 = r0.wrapping_mul(r3);
        let r0 = r0.wrapping_mul(r4);
        let r0 = r0.wrapping_mul(r5);
        let r0 = r0.wrapping_mul(r6);
        let r0 = r0.wrapping_mul(r7);
        let r0 = r0.wrapping_mul(r8);
        let r0 = r0.wrapping_mul(r9);
        let r0 = r0.wrapping_mul(10);
        if r0 != 0x1a2be700 {
            return r0;
        }
        let r1 = r1.wrapping_mul(r0);
        let r1 = r1.wrapping_mul(r2);
        let r1 = r1.wrapping_mul(r3);
        let r1 = r1.wrapping_mul(r4);
        let r1 = r1.wrapping_mul(r5);
        let r1 = r1.wrapping_mul(r6);
        let r1 = r1.wrapping_mul(r7);
        let r1 = r1.wrapping_mul(r8);
        let r1 = r1.wrapping_mul(r9);
        let r1 = r1.wrapping_mul(10);
        let r2 = r1;
        let r2 = r2 >> 32;
        if r2 != 0x5a924 {
            return r0;
        }
        let r1 = r1 << 32;
        let r1 = (r1.cast_signed() >> 32).cast_unsigned();
        if r1 != 0xffffffffebb90000 {
            return r0;
        }
        let r2 = r2.wrapping_mul(r0);
        let r2 = r2.wrapping_mul(r1);
        let r2 = r2.wrapping_mul(r3);
        let r2 = r2.wrapping_mul(r4);
        let r2 = r2.wrapping_mul(r5);
        let r2 = r2.wrapping_mul(r6);
        let r2 = r2.wrapping_mul(r7);
        let r2 = r2.wrapping_mul(r8);
        let r2 = r2.wrapping_mul(r9);
        let r2 = r2.wrapping_mul(10);
        let r2 = r2 >> 32;
        let r0 = r2;
        r0
    }

    holds!(
        int_add_trivial,
        int_mul_x,
        int_mul_x2,
        int_mul32_x,
        int_add_64_bit,
        int_add_32_bit,
        int_sub,
        int_mul     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:4456`.
const _: () = {
    #[inline(never)]
    fn mov_reg64() -> u64 {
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
        let r0: u64 = 0;
        let r1: u64 = 0;
        let r2: u64 = 0;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        let r6: u64 = 0;
        let r7: u64 = 0;
        let r8: u64 = 0;
        let r9: u64 = 0;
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

    holds!(mov_reg64      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:4576`.
const _: () = {
    #[inline(never)]
    fn int_alu_mix() -> u64 {
        let r0: u64 = 11;
        let r0 = r0.wrapping_add_signed(-1);
        let r2: u64 = 2;
        let r2 = r2 ^ 3;
        let r0 = div64(r0, r2);
        if r0 != 10 {
            return r0;
        }
        let r0 = mod64(r0, 3);
        if r0 != 1 {
            return r0;
        }
        let r0: u64 = 0xffffffffffffffff;
        r0
    }

    #[inline(never)]
    fn int_shifts_by_register() -> u64 {
        let r0: u64 = 0xfffffffffffffb2e;
        let r1: u64 = 1;
        let r0 = u64::from(low32(r0).wrapping_shr(low32(r1)));
        if r0 != 0x7ffffd97 {
            return r0;
        }
        let r2: u64 = 1;
        let r0 = r0.wrapping_shl(low32(r2));
        let r4 = u64::from(0xfffffb2e_u32);
        if r0 != r4 {
            return r0;
        }
        let r4 = r4 & 63;
        let r0 = r0.wrapping_shl(low32(r4));
        let r3: u64 = 47;
        let r0 = r0.cast_signed().wrapping_shr(low32(r3)).cast_unsigned();
        if r0 != 0xfffffffffffffd97 {
            return r0;
        }
        let r2: u64 = 1;
        let r4 = r4.wrapping_shl(low32(r2));
        if r4 != 92 {
            return r0;
        }
        let r4: u64 = 4;
        let r4 = r4.wrapping_shl(low32(r4));
        if r4 != 64 {
            return r0;
        }
        let r4: u64 = 5;
        let r4 = u64::from(low32(r4).wrapping_shl(low32(r4)));
        if r4 != 160 {
            return r0;
        }
        let r0: u64 = 0xffffffffffffffff;
        r0
    }

    holds!(
        int_alu_mix,
        int_shifts_by_register     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5035`.
const _: () = {
    #[inline(never)]
    fn alu64_mov_x_dst_2() -> u64 {
        let r1 = u64::from(2_u32);
        let r0 = r1;
        r0
    }

    #[inline(never)]
    fn alu64_mov_x_dst_4294967295() -> u64 {
        let r1 = u64::from(0xffffffff_u32);
        let r0 = r1;
        r0
    }

    holds!(
        alu64_mov_x_dst_2,
        alu64_mov_x_dst_4294967295     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5136`.
const _: () = {
    #[inline(never)]
    fn alu64_mov_k_dst_2() -> u64 {
        let r0: u64 = 2;
        r0
    }

    #[inline(never)]
    fn alu64_mov_k_dst_2147483647() -> u64 {
        let r0: u64 = 0x7fffffff;
        r0
    }

    holds!(
        alu64_mov_k_dst_2,
        alu64_mov_k_dst_2147483647     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5156`.
const _: () = {
    #[inline(never)]
    fn alu64_or_k_dst_0x0() -> u64 {
        let _r2: u64 = 0xffffffff0000;
        let r3: u64 = 0;
        let r2: u64 = 0;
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

    holds!(alu64_or_k_dst_0x0      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:5172`.
const _: () = {
    #[inline(never)]
    fn alu64_mov_k_dst_1() -> u64 {
        let _r2: u64 = 0xffffffff0000;
        let r3: u64 = 0xffffffffffffffff;
        let r2: u64 = 0xffffffffffffffff;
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
    fn alu64_mov_k_small_negative() -> u64 {
        let r0: u64 = 0xffffffffffffff85;
        r0
    }

    #[inline(never)]
    fn alu64_mov_k_small_negative_sign_extension() -> u64 {
        let r0: u64 = 0xffffffffffffff85;
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_mov_k_large_negative() -> u64 {
        let r0: u64 = 0xfffffffff8a432eb;
        r0
    }

    #[inline(never)]
    fn alu64_mov_k_large_negative_sign_extension() -> u64 {
        let r0: u64 = 0xfffffffff8a432eb;
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu64_mov_k_dst_1,
        alu64_mov_k_small_negative,
        alu64_mov_k_small_negative_sign_extension,
        alu64_mov_k_large_negative,
        alu64_mov_k_large_negative_sign_extension     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5353`.
const _: () = {
    #[inline(never)]
    fn alu64_add_x_1_2_3() -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(2_u32);
        let r0 = r0.wrapping_add(r1);
        r0
    }

    #[inline(never)]
    fn alu64_add_x_1_4294967294_4294967295() -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(0xfffffffe_u32);
        let r0 = r0.wrapping_add(r1);
        r0
    }

    #[inline(never)]
    fn alu64_add_x_2_4294967294_4294967296() -> u64 {
        let r0: u64 = 2;
        let r1: u64 = 0xfffffffe;
        let r2: u64 = 0x100000000;
        let r0 = r0.wrapping_add(r1);
        'insn10: {
            if r0 == r2 {
                break 'insn10;
            }
            let r0 = u64::from(0_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        alu64_add_x_1_2_3,
        alu64_add_x_1_4294967294_4294967295,
        alu64_add_x_2_4294967294_4294967296     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5523`.
const _: () = {
    #[inline(never)]
    fn alu64_add_k_1_2_3() -> u64 {
        let r0: u64 = 1;
        let r0 = r0.wrapping_add(2);
        r0
    }

    #[inline(never)]
    fn alu64_add_k_3_0_3() -> u64 {
        let r0: u64 = 3;
        let r0 = r0.wrapping_add(0);
        r0
    }

    #[inline(never)]
    fn alu64_add_k_1_2147483646_2147483647() -> u64 {
        let r0: u64 = 1;
        let r0 = r0.wrapping_add(0x7ffffffe);
        r0
    }

    #[inline(never)]
    fn alu64_add_k_4294967294_2_4294967296() -> u64 {
        let r0: u64 = 0xfffffffe;
        let r1: u64 = 0x100000000;
        let r0 = r0.wrapping_add(2);
        'insn8: {
            if r0 == r1 {
                break 'insn8;
            }
            let r0 = u64::from(0_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn alu64_add_k_2147483646_neg_2147483647_neg_1() -> u64 {
        let r0: u64 = 0x7ffffffe;
        let r0 = r0.wrapping_add_signed(-2147483647);
        r0
    }

    #[inline(never)]
    fn alu64_add_k_1_0_1() -> u64 {
        let r2: u64 = 1;
        let r3: u64 = 1;
        let r2 = r2.wrapping_add(0);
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
    fn alu64_add_k_0_1_0xffffffffffffffff() -> u64 {
        let r2: u64 = 0;
        let r3: u64 = 0xffffffffffffffff;
        let r2 = r2.wrapping_add_signed(-1);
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
    fn alu64_add_k_0_0xffff_0xffff() -> u64 {
        let r2: u64 = 0;
        let r3: u64 = 65535;
        let r2 = r2.wrapping_add(65535);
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
        alu64_add_k_1_2_3,
        alu64_add_k_3_0_3,
        alu64_add_k_1_2147483646_2147483647,
        alu64_add_k_4294967294_2_4294967296,
        alu64_add_k_2147483646_neg_2147483647_neg_1,
        alu64_add_k_1_0_1,
        alu64_add_k_0_1_0xffffffffffffffff,
        alu64_add_k_0_0xffff_0xffff     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5631`.
const _: () = {
    #[inline(never)]
    fn alu64_add_k_0_0x7fffffff_0x7fffffff() -> u64 {
        let r2: u64 = 0;
        let r3: u64 = 0x7fffffff;
        let r2 = r2.wrapping_add(0x7fffffff);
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
    fn alu64_add_k_0_0x80000000_0xffffffff80000000() -> u64 {
        let r2: u64 = 0;
        let r3: u64 = 0xffffffff80000000;
        let r2 = r2.wrapping_add_signed(-2147483648);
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
        alu64_add_k_0_0x7fffffff_0x7fffffff,
        alu64_add_k_0_0x80000000_0xffffffff80000000     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5704`.
const _: () = {
    #[inline(never)]
    fn alu64_sub_x_3_1_2() -> u64 {
        let r0: u64 = 3;
        let r1 = u64::from(1_u32);
        let r0 = r0.wrapping_sub(r1);
        r0
    }

    #[inline(never)]
    fn alu64_sub_x_4294967295_4294967294_1() -> u64 {
        let r0: u64 = 0xffffffff;
        let r1 = u64::from(0xfffffffe_u32);
        let r0 = r0.wrapping_sub(r1);
        r0
    }

    holds!(
        alu64_sub_x_3_1_2,
        alu64_sub_x_4294967295_4294967294_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5762`.
const _: () = {
    #[inline(never)]
    fn alu64_sub_k_3_1_2() -> u64 {
        let r0: u64 = 3;
        let r0 = r0.wrapping_sub(1);
        r0
    }

    #[inline(never)]
    fn alu64_sub_k_3_0_3() -> u64 {
        let r0: u64 = 3;
        let r0 = r0.wrapping_sub(0);
        r0
    }

    #[inline(never)]
    fn alu64_sub_k_4294967294_4294967295_1() -> u64 {
        let r0: u64 = 0xfffffffe;
        let r0 = r0.wrapping_sub(0xffffffffffffffff);
        r0
    }

    holds!(
        alu64_sub_k_3_1_2,
        alu64_sub_k_3_0_3,
        alu64_sub_k_4294967294_4294967295_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5795`.
const _: () = {
    #[inline(never)]
    fn alu64_add_k_2147483646_2147483647_neg_1() -> u64 {
        let r0: u64 = 0x7ffffffe;
        let r0 = r0.wrapping_sub(0x7fffffff);
        r0
    }

    holds!(alu64_add_k_2147483646_2147483647_neg_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:5843`.
const _: () = {
    #[inline(never)]
    fn alu64_mul_x_2_3_6() -> u64 {
        let r0: u64 = 2;
        let r1 = u64::from(3_u32);
        let r0 = r0.wrapping_mul(r1);
        r0
    }

    #[inline(never)]
    fn alu64_mul_x_1_2147483647_2147483647() -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(0x7fffffff_u32);
        let r0 = r0.wrapping_mul(r1);
        r0
    }

    #[inline(never)]
    fn alu64_mul_x_64x64_multiply_low_word() -> u64 {
        let r0: u64 = 0xfedcba987654321;
        let r1: u64 = 0x123456789abcdef0;
        let r0 = r0.wrapping_mul(r1);
        r0
    }

    #[inline(never)]
    fn alu64_mul_x_64x64_multiply_high_word() -> u64 {
        let r0: u64 = 0xfedcba987654321;
        let r1: u64 = 0x123456789abcdef0;
        let r0 = r0.wrapping_mul(r1);
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu64_mul_x_2_3_6,
        alu64_mul_x_1_2147483647_2147483647,
        alu64_mul_x_64x64_multiply_low_word,
        alu64_mul_x_64x64_multiply_high_word     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5942`.
const _: () = {
    #[inline(never)]
    fn alu64_mul_k_2_3_6() -> u64 {
        let r0: u64 = 2;
        let r0 = r0.wrapping_mul(3);
        r0
    }

    #[inline(never)]
    fn alu64_mul_k_3_1_3() -> u64 {
        let r0: u64 = 3;
        let r0 = r0.wrapping_mul(1);
        r0
    }

    #[inline(never)]
    fn alu64_mul_k_1_2147483647_2147483647() -> u64 {
        let r0: u64 = 1;
        let r0 = r0.wrapping_mul(0x7fffffff);
        r0
    }

    #[inline(never)]
    fn alu64_mul_k_1_neg_2147483647_neg_2147483647() -> u64 {
        let r0: u64 = 1;
        let r0 = r0.wrapping_mul(0xffffffff80000001);
        r0
    }

    #[inline(never)]
    fn alu64_mul_k_1_1_0xffffffffffffffff() -> u64 {
        let r2: u64 = 1;
        let r3: u64 = 0xffffffffffffffff;
        let r2 = r2.wrapping_mul(0xffffffffffffffff);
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
    fn alu64_mul_k_64x32_multiply_low_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0.wrapping_mul(0x12345678);
        r0
    }

    #[inline(never)]
    fn alu64_mul_k_64x32_multiply_high_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0.wrapping_mul(0x12345678);
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu64_mul_k_2_3_6,
        alu64_mul_k_3_1_3,
        alu64_mul_k_1_2147483647_2147483647,
        alu64_mul_k_1_neg_2147483647_neg_2147483647,
        alu64_mul_k_1_1_0xffffffffffffffff,
        alu64_mul_k_64x32_multiply_low_word,
        alu64_mul_k_64x32_multiply_high_word     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6431`.
const _: () = {
    #[inline(never)]
    fn alu64_and_x_3_2_2() -> u64 {
        let r0: u64 = 3;
        let r1 = u64::from(2_u32);
        let r0 = r0 & r1;
        r0
    }

    #[inline(never)]
    fn alu64_and_x_0xffffffff_0xffffffff_0xffffffff() -> u64 {
        let r0: u64 = 0xffffffff;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = r0 & r1;
        r0
    }

    holds!(
        alu64_and_x_3_2_2,
        alu64_and_x_0xffffffff_0xffffffff_0xffffffff     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6516`.
const _: () = {
    #[inline(never)]
    fn alu64_and_k_3_2_2() -> u64 {
        let r0: u64 = 3;
        let r0 = r0 & 2;
        r0
    }

    #[inline(never)]
    fn alu64_and_k_0xffffffff_0xffffffff_0xffffffff() -> u64 {
        let r0: u64 = 0xffffffff;
        let r0 = r0 & 0xffffffffffffffff;
        r0
    }

    #[inline(never)]
    fn alu64_and_k_0x0000ffffffff0000_0x0_0x0000000000000000() -> u64 {
        let r2: u64 = 0xffffffff0000;
        let r3: u64 = 0;
        let r2 = r2 & 0;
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
    fn alu64_and_k_0x0000ffffffff0000_1_0x0000ffffffff0000() -> u64 {
        let r2: u64 = 0xffffffff0000;
        let r3: u64 = 0xffffffff0000;
        let r2 = r2 & 0xffffffffffffffff;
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
    fn alu64_and_k_0xffffffffffffffff_1_0xffffffffffffffff() -> u64 {
        let r2: u64 = 0xffffffffffffffff;
        let r3: u64 = 0xffffffffffffffff;
        let r2 = r2 & 0xffffffffffffffff;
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
    fn alu64_and_k_sign_extension_1() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1: u64 = 0x90b0d0f;
        let r0 = r0 & 0xf0f0f0f;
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

    #[inline(never)]
    fn alu64_and_k_sign_extension_2() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1: u64 = 0x123456780a0c0e0;
        let r0 = r0 & 0xfffffffff0f0f0f0;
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
        alu64_and_k_3_2_2,
        alu64_and_k_0xffffffff_0xffffffff_0xffffffff,
        alu64_and_k_0x0000ffffffff0000_0x0_0x0000000000000000,
        alu64_and_k_0x0000ffffffff0000_1_0x0000ffffffff0000,
        alu64_and_k_0xffffffffffffffff_1_0xffffffffffffffff,
        alu64_and_k_sign_extension_1,
        alu64_and_k_sign_extension_2     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6643`.
const _: () = {
    #[inline(never)]
    fn alu64_or_x_1_2_3() -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(2_u32);
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn alu64_or_x_0_0xffffffff_0xffffffff() -> u64 {
        let r0: u64 = 0;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = r0 | r1;
        r0
    }

    holds!(
        alu64_or_x_1_2_3,
        alu64_or_x_0_0xffffffff_0xffffffff     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6728`.
const _: () = {
    #[inline(never)]
    fn alu64_or_k_1_2_3() -> u64 {
        let r0: u64 = 1;
        let r0 = r0 | 2;
        r0
    }

    #[inline(never)]
    fn alu64_or_k_0_0xffffffff_0xffffffff() -> u64 {
        let r0: u64 = 0;
        let r0 = r0 | 0xffffffffffffffff;
        r0
    }

    #[inline(never)]
    fn alu64_or_k_0x0000ffffffff0000_0x0_0x0000ffffffff0000() -> u64 {
        let r2: u64 = 0xffffffff0000;
        let r3: u64 = 0xffffffff0000;
        let r2 = r2 | 0;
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
    fn alu64_or_k_0x0000ffffffff0000_1_0xffffffffffffffff() -> u64 {
        let r2: u64 = 0xffffffff0000;
        let r3: u64 = 0xffffffffffffffff;
        let r2 = r2 | 0xffffffffffffffff;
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
    fn alu64_or_k_0x000000000000000_1_0xffffffffffffffff() -> u64 {
        let r2: u64 = 0;
        let r3: u64 = 0xffffffffffffffff;
        let r2 = r2 | 0xffffffffffffffff;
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
    fn alu64_or_k_sign_extension_1() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1: u64 = 0x12345678fafcfef;
        let r0 = r0 | 0xf0f0f0f;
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

    #[inline(never)]
    fn alu64_or_k_sign_extension_2() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1: u64 = 0xfffffffff9fbfdff;
        let r0 = r0 | 0xfffffffff0f0f0f0;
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
        alu64_or_k_1_2_3,
        alu64_or_k_0_0xffffffff_0xffffffff,
        alu64_or_k_0x0000ffffffff0000_0x0_0x0000ffffffff0000,
        alu64_or_k_0x0000ffffffff0000_1_0xffffffffffffffff,
        alu64_or_k_0x000000000000000_1_0xffffffffffffffff,
        alu64_or_k_sign_extension_1,
        alu64_or_k_sign_extension_2     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6855`.
const _: () = {
    #[inline(never)]
    fn alu64_xor_x_5_6_3() -> u64 {
        let r0: u64 = 5;
        let r1 = u64::from(6_u32);
        let r0 = r0 ^ r1;
        r0
    }

    #[inline(never)]
    fn alu64_xor_x_1_0xffffffff_0xfffffffe() -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = r0 ^ r1;
        r0
    }

    holds!(
        alu64_xor_x_5_6_3,
        alu64_xor_x_1_0xffffffff_0xfffffffe     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:6940`.
const _: () = {
    #[inline(never)]
    fn alu64_xor_k_5_6_3() -> u64 {
        let r0: u64 = 5;
        let r0 = r0 ^ 6;
        r0
    }

    #[inline(never)]
    fn alu64_xor_k_1_0xffffffff_0xfffffffe() -> u64 {
        let r0: u64 = 1;
        let r0 = r0 ^ 0xffffffffffffffff;
        r0
    }

    #[inline(never)]
    fn alu64_xor_k_0x0000ffffffff0000_0x0_0x0000ffffffff0000() -> u64 {
        let r2: u64 = 0xffffffff0000;
        let r3: u64 = 0xffffffff0000;
        let r2 = r2 ^ 0;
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
    fn alu64_xor_k_0x0000ffffffff0000_1_0xffff00000000ffff() -> u64 {
        let r2: u64 = 0xffffffff0000;
        let r3: u64 = 0xffff00000000ffff;
        let r2 = r2 ^ 0xffffffffffffffff;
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
    fn alu64_xor_k_0x000000000000000_1_0xffffffffffffffff() -> u64 {
        let r2: u64 = 0;
        let r3: u64 = 0xffffffffffffffff;
        let r2 = r2 ^ 0xffffffffffffffff;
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
    fn alu64_xor_k_sign_extension_1() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1: u64 = 0x123456786a4c2e0;
        let r0 = r0 ^ 0xf0f0f0f;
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

    #[inline(never)]
    fn alu64_xor_k_sign_extension_2() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1: u64 = 0xfedcba98795b3d1f;
        let r0 = r0 ^ 0xfffffffff0f0f0f0;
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
        alu64_xor_k_5_6_3,
        alu64_xor_k_1_0xffffffff_0xfffffffe,
        alu64_xor_k_0x0000ffffffff0000_0x0_0x0000ffffffff0000,
        alu64_xor_k_0x0000ffffffff0000_1_0xffff00000000ffff,
        alu64_xor_k_0x000000000000000_1_0xffffffffffffffff,
        alu64_xor_k_sign_extension_1,
        alu64_xor_k_sign_extension_2     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7079`.
const _: () = {
    #[inline(never)]
    fn alu64_lsh_x_1_1_2() -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(1_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_1_31_0x80000000() -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(31_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_shift_lt_32_low_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(12_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_shift_lt_32_high_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(12_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_shift_gt_32_low_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(36_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_shift_gt_32_high_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(36_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_shift_32_low_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(32_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_shift_32_high_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(32_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu64_lsh_x_1_1_2,
        alu64_lsh_x_1_31_0x80000000,
        alu64_lsh_x_shift_lt_32_low_word,
        alu64_lsh_x_shift_lt_32_high_word,
        alu64_lsh_x_shift_gt_32_low_word,
        alu64_lsh_x_shift_gt_32_high_word,
        alu64_lsh_x_shift_32_low_word,
        alu64_lsh_x_shift_32_high_word     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7178`.
const _: () = {
    #[inline(never)]
    fn alu64_lsh_x_zero_shift_low_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(0_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_zero_shift_high_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(0_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu64_lsh_x_zero_shift_low_word,
        alu64_lsh_x_zero_shift_high_word     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7248`.
const _: () = {
    #[inline(never)]
    fn alu64_lsh_k_1_1_2() -> u64 {
        let r0: u64 = 1;
        let r0 = r0 << 1;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_1_31_0x80000000() -> u64 {
        let r0: u64 = 1;
        let r0 = r0 << 31;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_shift_lt_32_low_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 << 12;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_shift_lt_32_high_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 << 12;
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_shift_gt_32_low_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 << 36;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_shift_gt_32_high_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 << 36;
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_shift_32_low_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 << 32;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_shift_32_high_word() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 << 32;
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu64_lsh_k_1_1_2,
        alu64_lsh_k_1_31_0x80000000,
        alu64_lsh_k_shift_lt_32_low_word,
        alu64_lsh_k_shift_lt_32_high_word,
        alu64_lsh_k_shift_gt_32_low_word,
        alu64_lsh_k_shift_gt_32_high_word,
        alu64_lsh_k_shift_32_low_word,
        alu64_lsh_k_shift_32_high_word     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7339`.
const _: () = {
    #[inline(never)]
    fn alu64_lsh_k_zero_shift() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 << 0;
        r0
    }

    holds!(alu64_lsh_k_zero_shift      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:7387`.
const _: () = {
    #[inline(never)]
    fn alu64_rsh_x_2_1_1() -> u64 {
        let r0: u64 = 2;
        let r1 = u64::from(1_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_0x80000000_31_1() -> u64 {
        let r0: u64 = 0x80000000;
        let r1 = u64::from(31_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_shift_lt_32_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(12_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_shift_lt_32_high_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(12_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_shift_gt_32_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(36_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_shift_gt_32_high_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(36_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_shift_32_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(32_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_shift_32_high_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(32_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu64_rsh_x_2_1_1,
        alu64_rsh_x_0x80000000_31_1,
        alu64_rsh_x_shift_lt_32_low_word,
        alu64_rsh_x_shift_lt_32_high_word,
        alu64_rsh_x_shift_gt_32_low_word,
        alu64_rsh_x_shift_gt_32_high_word,
        alu64_rsh_x_shift_32_low_word,
        alu64_rsh_x_shift_32_high_word     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7486`.
const _: () = {
    #[inline(never)]
    fn alu64_rsh_x_zero_shift_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(0_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_zero_shift_high_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(0_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu64_rsh_x_zero_shift_low_word,
        alu64_rsh_x_zero_shift_high_word     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7556`.
const _: () = {
    #[inline(never)]
    fn alu64_rsh_k_2_1_1() -> u64 {
        let r0: u64 = 2;
        let r0 = r0 >> 1;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_0x80000000_31_1() -> u64 {
        let r0: u64 = 0x80000000;
        let r0 = r0 >> 31;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_shift_lt_32_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = r0 >> 12;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_shift_lt_32_high_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = r0 >> 12;
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_shift_gt_32_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = r0 >> 36;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_shift_gt_32_high_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = r0 >> 36;
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_shift_32_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_shift_32_high_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = r0 >> 32;
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu64_rsh_k_2_1_1,
        alu64_rsh_k_0x80000000_31_1,
        alu64_rsh_k_shift_lt_32_low_word,
        alu64_rsh_k_shift_lt_32_high_word,
        alu64_rsh_k_shift_gt_32_low_word,
        alu64_rsh_k_shift_gt_32_high_word,
        alu64_rsh_k_shift_32_low_word,
        alu64_rsh_k_shift_32_high_word     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7647`.
const _: () = {
    #[inline(never)]
    fn alu64_rsh_k_zero_shift() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 >> 0;
        r0
    }

    holds!(alu64_rsh_k_zero_shift      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:7671`.
const _: () = {
    #[inline(never)]
    fn alu64_arsh_x_0xff00ff0000000000_40_0xffffffffffff00ff() -> u64 {
        let r0: u64 = 0xff00ff0000000000;
        let r1 = u64::from(40_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_shift_lt_32_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(12_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_shift_lt_32_high_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(12_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_shift_gt_32_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(36_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_shift_gt_32_high_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(36_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_shift_32_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(32_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_shift_32_high_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(32_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_zero_shift_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(0_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        r0
    }

    holds!(
        alu64_arsh_x_0xff00ff0000000000_40_0xffffffffffff00ff,
        alu64_arsh_x_shift_lt_32_low_word,
        alu64_arsh_x_shift_lt_32_high_word,
        alu64_arsh_x_shift_gt_32_low_word,
        alu64_arsh_x_shift_gt_32_high_word,
        alu64_arsh_x_shift_32_low_word,
        alu64_arsh_x_shift_32_high_word,
        alu64_arsh_x_zero_shift_low_word     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7770`.
const _: () = {
    #[inline(never)]
    fn alu64_arsh_x_zero_shift_high_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(0_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    holds!(alu64_arsh_x_zero_shift_high_word      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:7806`.
const _: () = {
    #[inline(never)]
    fn alu64_arsh_k_0xff00ff0000000000_40_0xffffffffffff00ff() -> u64 {
        let r0: u64 = 0xff00ff0000000000;
        let r0 = (r0.cast_signed() >> 40).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_shift_lt_32_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = r0 >> 12;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_shift_lt_32_high_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = (r0.cast_signed() >> 12).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_shift_gt_32_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = (r0.cast_signed() >> 36).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_shift_gt_32_high_word() -> u64 {
        let r0: u64 = 0xf123456789abcdef;
        let r0 = (r0.cast_signed() >> 36).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_shift_32_low_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = (r0.cast_signed() >> 32).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_shift_32_high_word() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = (r0.cast_signed() >> 32).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_zero_shift() -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = (r0.cast_signed() >> 0).cast_unsigned();
        r0
    }

    holds!(
        alu64_arsh_k_0xff00ff0000000000_40_0xffffffffffff00ff,
        alu64_arsh_k_shift_lt_32_low_word,
        alu64_arsh_k_shift_lt_32_high_word,
        alu64_arsh_k_shift_gt_32_low_word,
        alu64_arsh_k_shift_gt_32_high_word,
        alu64_arsh_k_shift_32_low_word,
        alu64_arsh_k_shift_32_high_word,
        alu64_arsh_k_zero_shift     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:7920`.
const _: () = {
    #[inline(never)]
    fn alu64_neg_neg_3_neg_3() -> u64 {
        let r0: u64 = 3;
        let r0 = r0.wrapping_neg();
        r0
    }

    #[inline(never)]
    fn alu64_neg_neg_neg_3_3() -> u64 {
        let r0: u64 = 0xfffffffffffffffd;
        let r0 = r0.wrapping_neg();
        r0
    }

    holds!(
        alu64_neg_neg_3_neg_3,
        alu64_neg_neg_neg_3_3     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12063`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_and_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8 & 0x75bcd15;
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
    fn alu64_imm_and_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9 & 0x75bcd15;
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
        alu64_imm_and_to_r8_no_clobbering,
        alu64_imm_and_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12065`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_or_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8 | 0x75bcd15;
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
    fn alu64_imm_or_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9 | 0x75bcd15;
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
        alu64_imm_or_to_r8_no_clobbering,
        alu64_imm_or_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12067`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_xor_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8 ^ 0x75bcd15;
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
    fn alu64_imm_xor_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9 ^ 0x75bcd15;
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
        alu64_imm_xor_to_r8_no_clobbering,
        alu64_imm_xor_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12069`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_lsh_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8 << 12;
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
    fn alu64_imm_lsh_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9 << 12;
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
        alu64_imm_lsh_to_r8_no_clobbering,
        alu64_imm_lsh_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12071`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_rsh_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8 >> 12;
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
    fn alu64_imm_rsh_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9 >> 12;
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
        alu64_imm_rsh_to_r8_no_clobbering,
        alu64_imm_rsh_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12073`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_arsh_to_r8_no_clobbering() -> u64 {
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
        let _r8 = (r8.cast_signed() >> 12).cast_unsigned();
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
    fn alu64_imm_arsh_to_r9_no_clobbering() -> u64 {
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
        let _r9 = (r9.cast_signed() >> 12).cast_unsigned();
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
        alu64_imm_arsh_to_r8_no_clobbering,
        alu64_imm_arsh_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12075`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_add_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8.wrapping_add(0x75bcd15);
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
    fn alu64_imm_add_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9.wrapping_add(0x75bcd15);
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
        alu64_imm_add_to_r8_no_clobbering,
        alu64_imm_add_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12077`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_sub_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8.wrapping_sub(0x75bcd15);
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
    fn alu64_imm_sub_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9.wrapping_sub(0x75bcd15);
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
        alu64_imm_sub_to_r8_no_clobbering,
        alu64_imm_sub_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12079`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_mul_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8.wrapping_mul(0x75bcd15);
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
    fn alu64_imm_mul_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9.wrapping_mul(0x75bcd15);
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
        alu64_imm_mul_to_r8_no_clobbering,
        alu64_imm_mul_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12081`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_div_to_r8_no_clobbering() -> u64 {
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
        let _r8 = div64(r8, 0x75bcd15);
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
    fn alu64_imm_div_to_r9_no_clobbering() -> u64 {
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
        let _r9 = div64(r9, 0x75bcd15);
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
        alu64_imm_div_to_r8_no_clobbering,
        alu64_imm_div_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12083`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_mod_to_r8_no_clobbering() -> u64 {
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
        let _r8 = mod64(r8, 0x75bcd15);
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
    fn alu64_imm_mod_to_r9_no_clobbering() -> u64 {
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
        let _r9 = mod64(r9, 0x75bcd15);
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
        alu64_imm_mod_to_r8_no_clobbering,
        alu64_imm_mod_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12109`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_and_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8 & r1;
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
    fn alu64_reg_and_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9 & r1;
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
        alu64_reg_and_to_r8_no_clobbering,
        alu64_reg_and_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12111`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_or_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8 | r1;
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
    fn alu64_reg_or_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9 | r1;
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
        alu64_reg_or_to_r8_no_clobbering,
        alu64_reg_or_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12113`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_xor_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8 ^ r1;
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
    fn alu64_reg_xor_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9 ^ r1;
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
        alu64_reg_xor_to_r8_no_clobbering,
        alu64_reg_xor_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12115`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_lsh_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8.wrapping_shl(low32(r1));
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
    fn alu64_reg_lsh_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9.wrapping_shl(low32(r1));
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
        alu64_reg_lsh_to_r8_no_clobbering,
        alu64_reg_lsh_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12117`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_rsh_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8.wrapping_shr(low32(r1));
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
    fn alu64_reg_rsh_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9.wrapping_shr(low32(r1));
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
        alu64_reg_rsh_to_r8_no_clobbering,
        alu64_reg_rsh_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12119`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_arsh_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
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
    fn alu64_reg_arsh_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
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
        alu64_reg_arsh_to_r8_no_clobbering,
        alu64_reg_arsh_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12121`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_add_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8.wrapping_add(r1);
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
    fn alu64_reg_add_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9.wrapping_add(r1);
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
        alu64_reg_add_to_r8_no_clobbering,
        alu64_reg_add_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12123`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_sub_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8.wrapping_sub(r1);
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
    fn alu64_reg_sub_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9.wrapping_sub(r1);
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
        alu64_reg_sub_to_r8_no_clobbering,
        alu64_reg_sub_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12125`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_mul_to_r8_no_clobbering() -> u64 {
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
        let _r8 = r8.wrapping_mul(r1);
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
    fn alu64_reg_mul_to_r9_no_clobbering() -> u64 {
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
        let _r9 = r9.wrapping_mul(r1);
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
        alu64_reg_mul_to_r8_no_clobbering,
        alu64_reg_mul_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12127`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_div_to_r8_no_clobbering() -> u64 {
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
        let _r8 = div64(r8, r1);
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
    fn alu64_reg_div_to_r9_no_clobbering() -> u64 {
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
        let _r9 = div64(r9, r1);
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
        alu64_reg_div_to_r8_no_clobbering,
        alu64_reg_div_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12129`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_mod_to_r8_no_clobbering() -> u64 {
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
        let _r8 = mod64(r8, r1);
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
    fn alu64_reg_mod_to_r9_no_clobbering() -> u64 {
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
        let _r9 = mod64(r9, r1);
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
        alu64_reg_mod_to_r8_no_clobbering,
        alu64_reg_mod_to_r9_no_clobbering     => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:4328`, "INT: XOR", the `INTERNAL` program of `tests[]`
/// (`{ { 0, 1 } }`), which `test_bpf` loads through `bpf_prog_select_runtime`
/// with `bpf_check` uncalled: `r0 -= r0`, then for each register in turn an
/// `xor` with itself and a `sub` from itself compared through `if rX == rY`
/// with `exit` on the other side, before `r0 = 1; exit`. Its first
/// instruction reads `r0` unwritten, and the `xor` of `r2`, `r3`, `r4`, `r6`
/// and `r9` with themselves reads each of them unwritten.
///
/// The kernel ends `int_xor_kernel` at instruction 0 (`R0 !read_ok`), and
/// uBPF loads `int_xor`, which takes `r0`, `r3`, `r4`, `r6` and `r9`, the
/// registers the program reads unwritten, as arguments, `r1` and `r2`
/// holding 0 for a program uBPF runs without memory.
const _: () = {
    #[inline(never)]
    fn int_xor(r0: u64, r3: u64, r4: u64, r6: u64, r9: u64) -> u64 {
        let r1: u64 = 0;
        let r2: u64 = 0;
        let r0 = r0.wrapping_sub(r0);
        let r1 = r1 ^ r1;
        if r0 != r1 {
            return r0;
        }
        let r0: u64 = 10;
        let r1: u64 = 0xffffffffffffffff;
        let r1 = r1.wrapping_sub(r1);
        let r2 = r2 ^ r2;
        if r1 != r2 {
            return r0;
        }
        let r2 = r2.wrapping_sub(r2);
        let r3 = r3 ^ r3;
        let r0: u64 = 10;
        let _r1: u64 = 0xffffffffffffffff;
        if r2 != r3 {
            return r0;
        }
        let r3 = r3.wrapping_sub(r3);
        let r4 = r4 ^ r4;
        let _r2: u64 = 1;
        let r5: u64 = 0xffffffffffffffff;
        if r3 != r4 {
            return r0;
        }
        let r4 = r4.wrapping_sub(r4);
        let r5 = r5 ^ r5;
        let _r3: u64 = 1;
        let r7: u64 = 0xffffffffffffffff;
        if r5 != r4 {
            return r0;
        }
        let r5: u64 = 1;
        let r5 = r5.wrapping_sub(r5);
        let r6 = r6 ^ r6;
        let r1: u64 = 1;
        let r8: u64 = 0xffffffffffffffff;
        if r5 != r6 {
            return r0;
        }
        let r6 = r6.wrapping_sub(r6);
        let r7 = r7 ^ r7;
        if r7 != r6 {
            return r0;
        }
        let r7 = r7.wrapping_sub(r7);
        let r8 = r8 ^ r8;
        if r7 != r8 {
            return r0;
        }
        let r8 = r8.wrapping_sub(r8);
        let r9 = r9 ^ r9;
        if r9 != r8 {
            return r0;
        }
        let r9 = r9.wrapping_sub(r9);
        let r0 = r0 ^ r0;
        if r9 != r0 {
            return r0;
        }
        let _r1 = r1.wrapping_sub(r1);
        let r0 = r0 ^ r0;
        'insn56: {
            if r9 == r0 {
                break 'insn56;
            }
            let r0: u64 = 0;
            return r0;
        }
        let r0: u64 = 1;
        r0
    }

    #[inline(never)]
    fn int_xor_kernel() -> u64 {
        const PROGRAM: [u64; 58] = [
            instruction(0x1f, 0, 0, 0, 0),
            instruction(0xaf, 1, 1, 0, 0),
            instruction(0x1d, 0, 1, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0xb7, 0, 0, 0, 10),
            instruction(0xb7, 1, 0, 0, -1),
            instruction(0x1f, 1, 1, 0, 0),
            instruction(0xaf, 2, 2, 0, 0),
            instruction(0x1d, 1, 2, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 2, 2, 0, 0),
            instruction(0xaf, 3, 3, 0, 0),
            instruction(0xb7, 0, 0, 0, 10),
            instruction(0xb7, 1, 0, 0, -1),
            instruction(0x1d, 2, 3, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 3, 3, 0, 0),
            instruction(0xaf, 4, 4, 0, 0),
            instruction(0xb7, 2, 0, 0, 1),
            instruction(0xb7, 5, 0, 0, -1),
            instruction(0x1d, 3, 4, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 4, 4, 0, 0),
            instruction(0xaf, 5, 5, 0, 0),
            instruction(0xb7, 3, 0, 0, 1),
            instruction(0xb7, 7, 0, 0, -1),
            instruction(0x1d, 5, 4, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0xb7, 5, 0, 0, 1),
            instruction(0x1f, 5, 5, 0, 0),
            instruction(0xaf, 6, 6, 0, 0),
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 8, 0, 0, -1),
            instruction(0x1d, 5, 6, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 6, 6, 0, 0),
            instruction(0xaf, 7, 7, 0, 0),
            instruction(0x1d, 7, 6, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 7, 7, 0, 0),
            instruction(0xaf, 8, 8, 0, 0),
            instruction(0x1d, 7, 8, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 8, 8, 0, 0),
            instruction(0xaf, 9, 9, 0, 0),
            instruction(0x1d, 9, 8, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 9, 9, 0, 0),
            instruction(0xaf, 0, 0, 0, 0),
            instruction(0x1d, 9, 0, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 1, 1, 0, 0),
            instruction(0xaf, 0, 0, 0, 0),
            instruction(0x1d, 9, 0, 2, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0xb7, 0, 0, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn int_xor_initialized_instructions() -> u64 {
        const PROGRAM: [u64; 65] = [
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0xb7, 1, 0, 0, 0),
            instruction(0xb7, 2, 0, 0, 0),
            instruction(0xb7, 3, 0, 0, 0),
            instruction(0xb7, 4, 0, 0, 0),
            instruction(0xb7, 6, 0, 0, 0),
            instruction(0xb7, 9, 0, 0, 0),
            instruction(0x1f, 0, 0, 0, 0),
            instruction(0xaf, 1, 1, 0, 0),
            instruction(0x1d, 0, 1, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0xb7, 0, 0, 0, 10),
            instruction(0xb7, 1, 0, 0, -1),
            instruction(0x1f, 1, 1, 0, 0),
            instruction(0xaf, 2, 2, 0, 0),
            instruction(0x1d, 1, 2, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 2, 2, 0, 0),
            instruction(0xaf, 3, 3, 0, 0),
            instruction(0xb7, 0, 0, 0, 10),
            instruction(0xb7, 1, 0, 0, -1),
            instruction(0x1d, 2, 3, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 3, 3, 0, 0),
            instruction(0xaf, 4, 4, 0, 0),
            instruction(0xb7, 2, 0, 0, 1),
            instruction(0xb7, 5, 0, 0, -1),
            instruction(0x1d, 3, 4, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 4, 4, 0, 0),
            instruction(0xaf, 5, 5, 0, 0),
            instruction(0xb7, 3, 0, 0, 1),
            instruction(0xb7, 7, 0, 0, -1),
            instruction(0x1d, 5, 4, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0xb7, 5, 0, 0, 1),
            instruction(0x1f, 5, 5, 0, 0),
            instruction(0xaf, 6, 6, 0, 0),
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 8, 0, 0, -1),
            instruction(0x1d, 5, 6, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 6, 6, 0, 0),
            instruction(0xaf, 7, 7, 0, 0),
            instruction(0x1d, 7, 6, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 7, 7, 0, 0),
            instruction(0xaf, 8, 8, 0, 0),
            instruction(0x1d, 7, 8, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 8, 8, 0, 0),
            instruction(0xaf, 9, 9, 0, 0),
            instruction(0x1d, 9, 8, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 9, 9, 0, 0),
            instruction(0xaf, 0, 0, 0, 0),
            instruction(0x1d, 9, 0, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x1f, 1, 1, 0, 0),
            instruction(0xaf, 0, 0, 0, 0),
            instruction(0x1d, 9, 0, 2, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0xb7, 0, 0, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 1);
        result
    }

    holds!(int_xor      => [EBPF]);
    holds!(int_xor_initialized_instructions => [EBPF, LinuxSafe, XDP]);
    breaks!(int_xor_kernel      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12356`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro registers($($line:literal $name:ident: $op:ident $imm:literal, |$r:ident| $insn:expr;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                fill_registers!(
                    0x7edcba9876543210,
                    alu_result(0x7edcba9876543210, $imm, $op, 0).unwrap(),
                    |$r| $insn
                )
            }
        )+

        holds!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    registers! {
        12356 alu64_mov_k_registers: BPF_MOV 0x01234567, |_r| 0x01234567;
        12364 alu64_and_k_registers: BPF_AND 0x01234567, |r| r & 0x01234567;
        12372 alu64_or_k_registers: BPF_OR 0x01234567, |r| r | 0x01234567;
        12380 alu64_xor_k_registers: BPF_XOR 0x01234567, |r| r ^ 0x01234567;
        12388 alu64_lsh_k_registers: BPF_LSH 7, |r| r << 7;
        12396 alu64_rsh_k_registers: BPF_RSH 7, |r| r >> 7;
        12404 alu64_arsh_k_registers: BPF_ARSH 7, |r| (r.cast_signed() >> 7).cast_unsigned();
        12412 alu64_add_k_registers: BPF_ADD 0x01234567, |r| r.wrapping_add(0x01234567);
        12420 alu64_sub_k_registers: BPF_SUB 0x01234567, |r| r.wrapping_sub(0x01234567);
        12428 alu64_mul_k_registers: BPF_MUL 0x01234567, |r| r.wrapping_mul(0x01234567);
    }
};

/// Scalar and memory operations from `lib/test_bpf.c:12582`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro pairs($($line:literal $name:ident: $op:ident $src:literal, |$x:ident, $y:ident| $insn:expr;)+) {
        $(
            #[allow(unused_assignments)]
            #[inline(never)]
            fn $name() -> u64 {
                fill_pairs!(
                    0x7edcba9876543210_u64,
                    $src,
                    alu_result(0x7edcba9876543210, $src, $op, 0).unwrap(),
                    alu_result($src, $src, $op, 0).unwrap(),
                    |$x, $y| $insn
                )
            }
        )+

        holds!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    pairs! {
        12582 alu64_mov_x_register_combinations: BPF_MOV 0x0123456789abcdef, |_x, y| y;
        12590 alu64_and_x_register_combinations: BPF_AND 0x0123456789abcdef, |x, y| x & y;
        12598 alu64_or_x_register_combinations: BPF_OR 0x0123456789abcdef, |x, y| x | y;
        12606 alu64_xor_x_register_combinations: BPF_XOR 0x0123456789abcdef, |x, y| x ^ y;
        12614 alu64_lsh_x_register_combinations: BPF_LSH 0xf, |x, y| x.wrapping_shl(low32(y));
        12622 alu64_rsh_x_register_combinations: BPF_RSH 0xf, |x, y| x.wrapping_shr(low32(y));
        12630 alu64_arsh_x_register_combinations: BPF_ARSH 0xf,
            |x, y| x.cast_signed().wrapping_shr(low32(y)).cast_unsigned();
        12638 alu64_add_x_register_combinations: BPF_ADD 0x0123456789abcdef, |x, y| x.wrapping_add(y);
        12646 alu64_sub_x_register_combinations: BPF_SUB 0x0123456789abcdef, |x, y| x.wrapping_sub(y);
        12654 alu64_mul_x_register_combinations: BPF_MUL 0x0123456789abcdef, |x, y| x.wrapping_mul(y);
    }
};

/// Scalar and memory operations from `lib/test_bpf.c:12776`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro shift {
        (BPF_LSH K $r1:ident $r2:ident $imm:literal) => { $r1 << $imm },
        (BPF_RSH K $r1:ident $r2:ident $imm:literal) => { $r1 >> $imm },
        (BPF_ARSH K $r1:ident $r2:ident $imm:literal) => { ($r1.cast_signed() >> $imm).cast_unsigned() },
        (BPF_LSH X $r1:ident $r2:ident $imm:literal) => { $r1.wrapping_shl(low32($r2)) },
        (BPF_RSH X $r1:ident $r2:ident $imm:literal) => { $r1.wrapping_shr(low32($r2)) },
        (BPF_ARSH X $r1:ident $r2:ident $imm:literal) => {
            $r1.cast_signed().wrapping_shr(low32($r2)).cast_unsigned()
        },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro amounts {
        ($r0:ident $r3:ident $value:literal $op:ident K; $($imm:literal)+) => {
            $(
                let r1 = $r3;
                let _r2: u64 = $imm;
                let r1 = shift!($op K r1 _r2 $imm);
                let r4: u64 = const { alu_result($value, $imm, $op, 0).unwrap() };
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
                let r4: u64 = const { alu_result($value, $imm, $op, 0).unwrap() };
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
            26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48
            49 50 51 52 53 54 55 56 57 58 59 60 61 62 63);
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
        12776 alu64_lsh_k_all_shift_values: BPF_LSH K;
        12784 alu64_rsh_k_all_shift_values: BPF_RSH K;
        12792 alu64_arsh_k_all_shift_values: BPF_ARSH K;
        12800 alu64_lsh_x_all_shift_values: BPF_LSH X;
        12808 alu64_rsh_x_all_shift_values: BPF_RSH X;
        12816 alu64_arsh_x_all_shift_values: BPF_ARSH X;
    }
};

/// Scalar and memory operations from `lib/test_bpf.c:12877`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro shift {
        (BPF_LSH $r1:ident) => { $r1.wrapping_shl(low32($r1)) },
        (BPF_RSH $r1:ident) => { $r1.wrapping_shr(low32($r1)) },
        (BPF_ARSH $r1:ident) => { $r1.cast_signed().wrapping_shr(low32($r1)).cast_unsigned() },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro same($r0:ident $op:ident; $($value:literal)+) {
        $(
            let r1: u64 = $value;
            let r1 = shift!($op r1);
            let r2: u64 = const { alu_result($value, $value, $op, 0).unwrap() };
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
                    25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46
                    47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63);
                let r0: u64 = 1;
                r0
            }
        )+

        holds!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    same_register! {
        12877 alu64_lsh_x_all_shift_values_with_the_same_register: BPF_LSH;
        12885 alu64_rsh_x_all_shift_values_with_the_same_register: BPF_RSH;
        12893 alu64_arsh_x_all_shift_values_with_the_same_register: BPF_ARSH;
    }
};
