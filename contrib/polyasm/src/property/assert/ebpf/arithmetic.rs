//! Arithmetic: the values the 64-bit and 32-bit arithmetic instructions
//! answer, the shifts by zero and by a register, the multiplication the
//! kernel tracks bit by bit, the masking sequence the kernel inserts against
//! speculation, and the `and` of a value the kernel bounds.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `verifier/basic_instr.c`: "add+sub+mul", "xor32 zero extend check",
//!   "arsh32 on imm", "arsh32 on imm 2", "arsh32 on reg", "arsh32 on reg 2",
//!   "arsh64 on imm", "arsh64 on reg", "lsh64 by 0 imm", "rsh64 by 0 imm",
//!   "arsh64 by 0 imm", "lsh64 by 0 reg", "rsh64 by 0 reg", "arsh64 by 0 reg",
//!   "mov64 src == dst", "mov64 src != dst".
//! - `verifier/jit.c`: "jit: lsh, rsh, arsh by 1", "jit: lsh, rsh, arsh by
//!   reg", "jit: various mul tests".
//! - `progs/verifier_and.c`: `invalid_and_of_negative_number`,
//!   `invalid_range_check`, `known_subreg_with_unknown_reg`.
//! - `progs/verifier_mul.c`: `mul_precise`.
//! - `progs/verifier_masking.c`: `test_out_of_bounds_1` to
//!   `test_out_of_bounds_12`, `masking_test_in_bounds_1` to
//!   `masking_test_in_bounds_8`.
//!
//! The family gathers, below `3rd/ubpf/tests`, the shifts of the uBPF suite:
//! `arsh32-high-shift.data`, `arsh64.data`, `arsh.data`, `arsh-reg.data`,
//! `rsh-reg.data`.
//!
//! A program of the suite the kernel judges too reads twice, as the module
//! doc of the eBPF checks states: the uBPF reading under the name of the
//! program carries the eBPF verdict, and the kernel reading under the same
//! name plus `_kernel` opens with the `struct __sk_buff` of
//! `BPF_PROG_TYPE_SOCKET_FILTER`, holds the same instructions and carries the
//! Kernel Safe and Express Data Path verdicts.

use super::*;

/// `verifier/basic_instr.c:2`, "add+sub+mul": `1 + 2 - 3 - 1` times 3
/// answers -3, and `r0 = r1; exit` returns it. `.result = ACCEPT, .retval =
/// -3`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn add_sub_mul(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r1: u64 = 1;
        r1 = r1.wrapping_add(2);
        let r2: u64 = 3;
        r1 = r1.wrapping_sub(r2);
        r1 = r1.wrapping_add_signed(-1);
        r1 = r1.wrapping_mul(3);
        r1
    }

    holds!(add_sub_mul => [LinuxSafe, XDP]);
};

/// `verifier/basic_instr.c:16`, "xor32 zero extend check": `w2 ^= w2`
/// clears the low half and zero-extends, so `r2` reads 0 and the program
/// returns 1. `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT, .retval = 1`:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn xor32_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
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

    holds!(xor32_zero_extend_check => [LinuxSafe, XDP]);
};

/// `verifier/basic_instr.c:31` to `:96`, the arithmetic right shifts
/// ("arsh32 on imm", "arsh32 on imm 2", "arsh32 on reg", "arsh32 on reg 2",
/// "arsh64 on imm", "arsh64 on reg"): `w0 s>>= 7` of the low half
/// `0x85667788` answers -16069393 and `w0 s>>= w1` by 15 of `0x55667788`
/// answers 43724. `.result = ACCEPT` with `.retval = 0`, `-16069393`, `0`
/// and `43724` for the 32-bit programs: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn arsh32_on_imm(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 1;
        r0 = u64::from((low32(r0).cast_signed() >> 5).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn arsh32_on_imm_2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0x1122334485667788;
        r0 = u64::from((low32(r0).cast_signed() >> 7).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn arsh32_on_reg(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn arsh32_on_reg_2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn arsh64_on_imm(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 1;
        r0 = (r0.cast_signed() >> 5).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn arsh64_on_reg(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
        arsh64_on_reg,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/basic_instr.c:105` to `:172`, the 64-bit shifts by zero
/// ("lsh64 by 0 imm", "rsh64 by 0 imm", "arsh64 by 0 imm", "lsh64 by 0
/// reg", "rsh64 by 0 reg", "arsh64 by 0 reg"): each keeps the value, so the
/// program returns the 1 of `r0`. `.result = ACCEPT, .retval = 1`: the
/// kernel loads each program.
const _: () = {
    #[inline(never)]
    fn lsh64_by_0_imm(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 1;
        let mut r1: u64 = 1;
        r1 <<= 0;
        if r1 != 1 {
            r0 = 2;
        }
        r0
    }

    #[inline(never)]
    fn rsh64_by_0_imm(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn arsh64_by_0_imm(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn lsh64_by_0_reg(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn rsh64_by_0_reg(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn arsh64_by_0_reg(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
        arsh64_by_0_reg,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/basic_instr.c:195` and `:208`, "mov64 src == dst" and "mov64
/// src != dst": a move keeps the known zero of `r2` (the move of `r2` onto
/// itself reads `identity`), so `r1 += r2` moves the context pointer by
/// zero. `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT`:
/// the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn mov64_src_dst(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut r2: u64 = 0;
        r2 = core::convert::identity(r2);
        let _r1 = context.wrapping_add(offset(r2));
        0
    }

    #[inline(never)]
    fn mov64_src_dst_2(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r3: u64 = 0;
        let r2 = r3;
        let _r1 = context.wrapping_add(offset(r2));
        0
    }

    holds!(mov64_src_dst, mov64_src_dst_2 => [LinuxSafe, XDP]);
};

/// `verifier/jit.c:2` and `:24`, "jit: lsh, rsh, arsh by 1" and "jit: lsh,
/// rsh, arsh by reg": `0xff` shifted left by 1 twice answers `0x3fc`,
/// shifted right by 1 twice answers `0xff`, and the arithmetic shifts
/// answer `0x7f` and 0, each comparison leaving for the `exit` of a wrong
/// answer. `.result = ACCEPT, .retval = 2`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn jit_lsh_rsh_arsh_by_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn jit_lsh_rsh_arsh_by_reg(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    holds!(jit_lsh_rsh_arsh_by_1, jit_lsh_rsh_arsh_by_reg => [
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
    fn jit_various_mul_tests(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    holds!(jit_various_mul_tests => [LinuxSafe, XDP]);
};

/// `progs/verifier_and.c:22`, `invalid_and_of_negative_number` ("invalid
/// and of negative number"): a byte of the 48-byte map value, masked with
/// `-4` and shifted left by 2, reaches 1008, past the value the store
/// through `r0 + r1` writes 8 bytes into; the store through the null `r0`
/// of a missing element writes through a scalar. `__failure __msg("R0 max
/// value is outside of the allowed memory range") __failure_unpriv
/// __flag(BPF_F_ANY_ALIGNMENT)`: the kernel ends the load for both loaders.
///
/// The unprivileged loader reads as
/// `invalid_and_of_negative_number_unprivileged`: the kernel ends the load for
/// it.
const _: () = {
    #[inline(never)]
    fn invalid_and_of_negative_number(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return ended();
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

    #[inline(never)]
    fn invalid_and_of_negative_number_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(r0) = value else {
            return ended();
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
        invalid_and_of_negative_number,
        invalid_and_of_negative_number_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_and.c:51`, `invalid_range_check` ("invalid range
/// check"): `w1 % 2 + 1` is 1 or 2, `w9 = (1 & w1) + 1 >> 1` is 0 or 1, and
/// `(1 - w9) * 0x10000000` reaches `0x10000000`, past the 48-byte map value
/// the store through `r0 + r3` writes into. `__failure __msg("R0 max value
/// is outside of the allowed memory range") __failure_unpriv
/// __flag(BPF_F_ANY_ALIGNMENT)`: the kernel ends the load for both loaders.
///
/// The unprivileged loader reads as `invalid_range_check_unprivileged`: the
/// kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn invalid_range_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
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

    #[inline(never)]
    fn invalid_range_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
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
        invalid_range_check,
        invalid_range_check_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_and.c:86`, `known_subreg_with_unknown_reg` ("check known
/// subreg with unknown reg"): `((r0 << 32) + 1) & 0xFFFF1234` clears the low
/// half while the upper half stays unknown, so `w0 < 1` always jumps and
/// the load through `r1`, which the helper call leaves unwritten, stands on
/// a dead path. `__success __success_unpriv __retval(0)` (the unprivileged
/// form translates the dead load to `nospec; goto pc-1`): the kernel loads
/// the program for both loaders.
///
/// The unprivileged loader reads as
/// `known_subreg_with_unknown_reg_unprivileged`: the kernel loads the program
/// for it.
const _: () = {
    #[inline(never)]
    fn known_subreg_with_unknown_reg(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        r0 <<= 32;
        r0 = r0.wrapping_add(1);
        r0 &= i64::from(0xFFFF1234_u32.cast_signed()).cast_unsigned();
        if low32(r0) >= 1 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn known_subreg_with_unknown_reg_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let mut r0 = random;
        r0 <<= 32;
        r0 = r0.wrapping_add(1);
        r0 &= i64::from(0xFFFF1234_u32.cast_signed()).cast_unsigned();
        if low32(r0) >= 1 {
            return ended();
        }
        0
    }

    holds!(
        known_subreg_with_unknown_reg,
        known_subreg_with_unknown_reg_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_mul.c:11`, `mul_precise`: `((r0 & 0x2) | 0x1) * 0x3`
/// answers 3 or 9, and the kernel tracks the product bit by bit, so
/// `& 0x4` answers 0 and the return of 1, outside the 0 an `fentry`
/// program returns, stands on a dead path. No verdict annotation, so the
/// loader expects the load: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn mul_precise(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        r0 &= 0x2;
        r0 |= 0x1;
        r0 = r0.wrapping_mul(0x3);
        r0 &= 0x4;
        if r0 != 0 {
            return ended();
        }
        0
    }

    holds!(mul_precise => [LinuxSafe, XDP]);
};

/// `progs/verifier_masking.c:8` to `:348`, the masking sequence the kernel
/// inserts against speculation (`r2 = limit; r2 -= r1; r2 |= r1; r2 = -r2;
/// r2 s>>= 63; r1 &= r2`), which keeps an index below its limit and clears
/// it otherwise ("masking, test out of bounds 1" to "12", "masking, test in
/// bounds 1" to "6"). Each row spells one program: its line, its name, the
/// index register and its value, the limit `w2` takes, then its
/// `__retval`. `__success __success_unpriv`: the kernel loads each program
/// for both loaders. Each row names the body of the privileged loader and
/// the body of the unprivileged loader.
///
/// The unprivileged loader reads as the eighteen `_unprivileged` bodies: the
/// kernel loads the programs for it.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro masking($(
        $line:literal $name:ident / $unprivileged:ident:
            $index:ident = $value:expr, w2 = $limit:expr => $retval:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let mut $index: u64 = $value;
                let mut r2 = u64::from($limit);
                r2 = r2.wrapping_sub($index);
                r2 |= $index;
                r2 = r2.wrapping_neg();
                r2 = (r2.cast_signed() >> 63).cast_unsigned();
                $index &= r2;
                $index
            }

            #[inline(never)]
            fn $unprivileged(
                _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
            ) -> u64 {
                unprivileged();
                let mut $index: u64 = $value;
                let mut r2 = u64::from($limit);
                r2 = r2.wrapping_sub($index);
                r2 |= $index;
                r2 = r2.wrapping_neg();
                r2 = (r2.cast_signed() >> 63).cast_unsigned();
                $index &= r2;
                $index
            }

            holds!($name, $unprivileged => [LinuxSafe, XDP]);
        )+
    }

    masking! {
        8 test_out_of_bounds_1
            / test_out_of_bounds_1_unprivileged:
            r1 = u64::from(5_u32), w2 = 5_u32 - 1 => 0;
        28 test_out_of_bounds_2
            / test_out_of_bounds_2_unprivileged:
            r1 = u64::from(1_u32), w2 = 1_u32 - 1 => 0;
        48 test_out_of_bounds_3
            / test_out_of_bounds_3_unprivileged:
            r1 = u64::from(0xffffffff_u32), w2 = 0xffffffff_u32 - 1 => 0;
        68 test_out_of_bounds_4
            / test_out_of_bounds_4_unprivileged:
            r1 = u64::from(0xffffffff_u32), w2 = 1_u32 - 1 => 0;
        88 test_out_of_bounds_5
            / test_out_of_bounds_5_unprivileged:
            r1 = u64::from((-1_i32).cast_unsigned()), w2 = 1_u32 - 1 => 0;
        108 test_out_of_bounds_6
            / test_out_of_bounds_6_unprivileged:
            r1 = u64::from((-1_i32).cast_unsigned()),
            w2 = 0xffffffff_u32 - 1 => 0;
        128 test_out_of_bounds_7
            / test_out_of_bounds_7_unprivileged:
            r1 = i64::from(5_i32).cast_unsigned(), w2 = 5_u32 - 1 => 0;
        148 test_out_of_bounds_8
            / test_out_of_bounds_8_unprivileged:
            r1 = i64::from(1_i32).cast_unsigned(), w2 = 1_u32 - 1 => 0;
        168 test_out_of_bounds_9
            / test_out_of_bounds_9_unprivileged:
            r1 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned(),
            w2 = 0xffffffff_u32 - 1 => 0;
        188 test_out_of_bounds_10
            / test_out_of_bounds_10_unprivileged:
            r1 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned(),
            w2 = 1_u32 - 1 => 0;
        208 test_out_of_bounds_11
            / test_out_of_bounds_11_unprivileged:
            r1 = i64::from(-1_i32).cast_unsigned(), w2 = 1_u32 - 1 => 0;
        228 test_out_of_bounds_12
            / test_out_of_bounds_12_unprivileged:
            r1 = i64::from(-1_i32).cast_unsigned(),
            w2 = 0xffffffff_u32 - 1 => 0;
        248 masking_test_in_bounds_1
            / masking_test_in_bounds_1_unprivileged:
            r1 = u64::from(4_u32), w2 = 5_u32 - 1 => 4;
        268 masking_test_in_bounds_2
            / masking_test_in_bounds_2_unprivileged:
            r1 = u64::from(0_u32), w2 = 0xffffffff_u32 - 1 => 0;
        288 masking_test_in_bounds_3
            / masking_test_in_bounds_3_unprivileged:
            r1 = u64::from(0xfffffffe_u32), w2 = 0xffffffff_u32 - 1
            => 0xfffffffe;
        308 masking_test_in_bounds_4
            / masking_test_in_bounds_4_unprivileged:
            r1 = u64::from(0xabcde_u32), w2 = 0xabcdef_u32 - 1 => 0xabcde;
        328 masking_test_in_bounds_5
            / masking_test_in_bounds_5_unprivileged:
            r1 = u64::from(0_u32), w2 = 1_u32 - 1 => 0;
        348 masking_test_in_bounds_6
            / masking_test_in_bounds_6_unprivileged:
            r1 = u64::from(46_u32), w2 = 47_u32 - 1 => 46;
    }
};

/// `progs/verifier_masking.c:368` and `:389`, "masking, test in bounds 7"
/// and "masking, test in bounds 8": the index `-46 * -1` and `-47 * -1`
/// passes the masking sequence with the limit `47 - 1`, which keeps 46 and
/// clears 47. `__success __success_unpriv` with `__retval(46)` and
/// `__retval(0)`: the kernel loads both programs for both loaders.
///
/// The unprivileged loader reads as `masking_test_in_bounds_7_unprivileged` and
/// `masking_test_in_bounds_8_unprivileged`: the kernel loads both programs for
/// it.
const _: () = {
    #[inline(never)]
    fn masking_test_in_bounds_7(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn masking_test_in_bounds_7_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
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
    fn masking_test_in_bounds_8(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    #[inline(never)]
    fn masking_test_in_bounds_8_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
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
        masking_test_in_bounds_7_unprivileged,
        masking_test_in_bounds_8,
        masking_test_in_bounds_8_unprivileged,
        => [LinuxSafe, XDP]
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
    fn arsh32_high_shift_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn arsh64_kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn arsh_kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn arsh_reg_kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn rsh_reg_kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0x10;
        let r7: u64 = 4;
        r0 = r0.wrapping_shr(low32(r7));
        r0
    }

    holds!(arsh32_high_shift, arsh64, arsh, arsh_reg, rsh_reg => [EBPF]);
    holds!(
        arsh32_high_shift_kernel,
        arsh64_kernel,
        arsh_kernel,
        arsh_reg_kernel,
        rsh_reg_kernel,
        => [LinuxSafe, XDP]
    );
};
