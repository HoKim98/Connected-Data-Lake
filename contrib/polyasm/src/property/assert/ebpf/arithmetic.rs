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
//!
//! The family gathers, below the kernel tree, the `INTERNAL` programs of
//! `tests[]` of `lib/test_bpf.c` that open with `INT:`, `ALU64_` or `MOV REG64`
//! (the 64-bit moves, additions, subtractions, multiplications, bitwise
//! operations, shifts by 0, 1, 31, 32, 63 and the register shift amounts,
//! negations and the register clobbering rows), apart from the divisions, byte
//! swaps and sign extensions, each under its description in snake case, with
//! the reading the module doc of the eBPF checks gives these programs, and the
//! 43 programs the `.fill_helper` functions `bpf_fill_alu64_*` write for the
//! same operations: the registers (`__bpf_fill_alu_imm_regs`), the register
//! combinations (`__bpf_fill_alu_reg_pairs`), every shift amount
//! (`__bpf_fill_alu_shift`), every shift amount by the same register
//! (`__bpf_fill_alu_shift_same_reg`) and every immediate and register
//! magnitude (`__bpf_fill_pattern`).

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

/// `lib/test_bpf.c:3821` to `:4394`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `INT`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:3821`, "INT: ADD trivial" (`{ { 0, 0xfffffffd } }`): the kernel and uBPF
///   load it.
/// - `:3837`, "INT: MUL_X" (`{ { 0, 1 } }`): the kernel and uBPF load it.
/// - `:3853`, "INT: MUL_X2" (`{ { 0, 1 } }`): the kernel and uBPF load it.
/// - `:3870`, "INT: MUL32_X" (`{ { 0, 1 } }`): the kernel and uBPF load it.
/// - `:3887`, "INT: ADD 64-bit" (`{ { 0, 0x2d2044 } }`): the kernel and uBPF
///   load it.
/// - `:4049`, "INT: ADD 32-bit" (`{ { 0, 0x2d2044 } }`): the kernel and uBPF
///   load it.
/// - `:4195`, "INT: SUB" (`{ { 0, 11 } }`): the kernel and uBPF load it.
/// - `:4394`, "INT: MUL" (`{ { 0, 0x35d97ef2 } }`): the kernel and uBPF load
///   it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn int_add_trivial(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn int_mul_x(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn int_mul_x2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn int_mul32_x(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn int_add_64_bit(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn int_add_32_bit(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn int_sub(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn int_mul(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
        int_mul,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:4456`, the `INTERNAL` program of `tests[]` whose description
/// opens with `MOV`, which `test_bpf` loads through `bpf_prog_select_runtime`
/// with `bpf_check` uncalled:
///
/// - `:4456`, "MOV REG64" (`{ { 0, 65278 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn mov_reg64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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

    holds!(mov_reg64 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:4576` to `:4596`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `INT`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:4576`, "INT: ALU MIX" (`{ { 0, -1 } }`): the kernel and uBPF load it.
/// - `:4596`, "INT: shifts by register" (`{ { 0, -1 } }`): the kernel and uBPF
///   load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn int_alu_mix(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn int_shifts_by_register(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        int_shifts_by_register,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5035` to `:5046`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_MOV_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5035`, "ALU64_MOV_X: dst = 2" (`{ { 0, 2 } }`): the kernel and uBPF load
///   it.
/// - `:5046`, "ALU64_MOV_X: dst = 4294967295" (`{ { 0, 0xffffffff } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_mov_x_dst_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = u64::from(2_u32);
        let r0 = r1;
        r0
    }

    #[inline(never)]
    fn alu64_mov_x_dst_4294967295(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = u64::from(0xffffffff_u32);
        let r0 = r1;
        r0
    }

    holds!(
        alu64_mov_x_dst_2,
        alu64_mov_x_dst_4294967295,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5136` to `:5146`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_MOV_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5136`, "ALU64_MOV_K: dst = 2" (`{ { 0, 2 } }`): the kernel and uBPF load
///   it.
/// - `:5146`, "ALU64_MOV_K: dst = 2147483647" (`{ { 0, 0x7fffffff } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_mov_k_dst_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 2;
        r0
    }

    #[inline(never)]
    fn alu64_mov_k_dst_2147483647(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x7fffffff;
        r0
    }

    holds!(
        alu64_mov_k_dst_2,
        alu64_mov_k_dst_2147483647,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5156`, the `INTERNAL` program of `tests[]` whose description
/// opens with `ALU64_OR_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5156`, "ALU64_OR_K: dst = 0x0" (`{ { 0, 1 } }`): the kernel and uBPF
///   load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_or_k_dst_0x0(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    holds!(alu64_or_k_dst_0x0 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:5172` to `:5219`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_MOV_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5172`, "ALU64_MOV_K: dst = -1" (`{ { 0, 1 } }`): the kernel and uBPF
///   load it.
/// - `:5188`, "ALU64_MOV_K: small negative" (`{ { 0, -123 } }`): the kernel and
///   uBPF load it.
/// - `:5198`, "ALU64_MOV_K: small negative sign extension" (`{ { 0, 0xffffffff
///   } }`): the kernel and uBPF load it.
/// - `:5209`, "ALU64_MOV_K: large negative" (`{ { 0, -123456789 } }`): the
///   kernel and uBPF load it.
/// - `:5219`, "ALU64_MOV_K: large negative sign extension" (`{ { 0, 0xffffffff
///   } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_mov_k_dst_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_mov_k_small_negative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xffffffffffffff85;
        r0
    }

    #[inline(never)]
    fn alu64_mov_k_small_negative_sign_extension(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xffffffffffffff85;
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_mov_k_large_negative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfffffffff8a432eb;
        r0
    }

    #[inline(never)]
    fn alu64_mov_k_large_negative_sign_extension(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfffffffff8a432eb;
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu64_mov_k_dst_1,
        alu64_mov_k_small_negative,
        alu64_mov_k_small_negative_sign_extension,
        alu64_mov_k_large_negative,
        alu64_mov_k_large_negative_sign_extension,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5353` to `:5377`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_ADD_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5353`, "ALU64_ADD_X: 1 + 2 = 3" (`{ { 0, 3 } }`): the kernel and uBPF
///   load it.
/// - `:5365`, "ALU64_ADD_X: 1 + 4294967294 = 4294967295" (`{ { 0, 0xffffffff }
///   }`): the kernel and uBPF load it.
/// - `:5377`, "ALU64_ADD_X: 2 + 4294967294 = 4294967296" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_add_x_1_2_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(2_u32);
        let r0 = r0.wrapping_add(r1);
        r0
    }

    #[inline(never)]
    fn alu64_add_x_1_4294967294_4294967295(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(0xfffffffe_u32);
        let r0 = r0.wrapping_add(r1);
        r0
    }

    #[inline(never)]
    fn alu64_add_x_2_4294967294_4294967296(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_add_x_2_4294967294_4294967296,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5523` to `:5615`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_ADD_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5523`, "ALU64_ADD_K: 1 + 2 = 3" (`{ { 0, 3 } }`): the kernel and uBPF
///   load it.
/// - `:5534`, "ALU64_ADD_K: 3 + 0 = 3" (`{ { 0, 3 } }`): the kernel and uBPF
///   load it.
/// - `:5545`, "ALU64_ADD_K: 1 + 2147483646 = 2147483647" (`{ { 0, 0x7fffffff }
///   }`): the kernel and uBPF load it.
/// - `:5556`, "ALU64_ADD_K: 4294967294 + 2 = 4294967296" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:5572`, "ALU64_ADD_K: 2147483646 + -2147483647 = -1" (`{ { 0, -1 } }`):
///   the kernel and uBPF load it.
/// - `:5583`, "ALU64_ADD_K: 1 + 0 = 1" (`{ { 0, 1 } }`): the kernel and uBPF
///   load it.
/// - `:5599`, "ALU64_ADD_K: 0 + (-1) = 0xffffffffffffffff" (`{ { 0, 1 } }`):
///   the kernel and uBPF load it.
/// - `:5615`, "ALU64_ADD_K: 0 + 0xffff = 0xffff" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_add_k_1_2_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r0 = r0.wrapping_add(2);
        r0
    }

    #[inline(never)]
    fn alu64_add_k_3_0_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 3;
        let r0 = r0.wrapping_add(0);
        r0
    }

    #[inline(never)]
    fn alu64_add_k_1_2147483646_2147483647(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r0 = r0.wrapping_add(0x7ffffffe);
        r0
    }

    #[inline(never)]
    fn alu64_add_k_4294967294_2_4294967296(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_add_k_2147483646_neg_2147483647_neg_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x7ffffffe;
        let r0 = r0.wrapping_add_signed(-2147483647);
        r0
    }

    #[inline(never)]
    fn alu64_add_k_1_0_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_add_k_0_1_0xffffffffffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_add_k_0_0xffff_0xffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_add_k_0_0xffff_0xffff,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5631` to `:5647`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_ADD_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5631`, "ALU64_ADD_K: 0 + 0x7fffffff = 0x7fffffff" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:5647`, "ALU64_ADD_K: 0 + 0x80000000 = 0xffffffff80000000" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_add_k_0_0x7fffffff_0x7fffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_add_k_0_0x80000000_0xffffffff80000000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_add_k_0_0x80000000_0xffffffff80000000,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5704` to `:5716`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_SUB_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5704`, "ALU64_SUB_X: 3 - 1 = 2" (`{ { 0, 2 } }`): the kernel and uBPF
///   load it.
/// - `:5716`, "ALU64_SUB_X: 4294967295 - 4294967294 = 1" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_sub_x_3_1_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 3;
        let r1 = u64::from(1_u32);
        let r0 = r0.wrapping_sub(r1);
        r0
    }

    #[inline(never)]
    fn alu64_sub_x_4294967295_4294967294_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xffffffff;
        let r1 = u64::from(0xfffffffe_u32);
        let r0 = r0.wrapping_sub(r1);
        r0
    }

    holds!(
        alu64_sub_x_3_1_2,
        alu64_sub_x_4294967295_4294967294_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5762` to `:5784`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_SUB_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5762`, "ALU64_SUB_K: 3 - 1 = 2" (`{ { 0, 2 } }`): the kernel and uBPF
///   load it.
/// - `:5773`, "ALU64_SUB_K: 3 - 0 = 3" (`{ { 0, 3 } }`): the kernel and uBPF
///   load it.
/// - `:5784`, "ALU64_SUB_K: 4294967294 - 4294967295 = -1" (`{ { 0, -1 } }`):
///   the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_sub_k_3_1_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 3;
        let r0 = r0.wrapping_sub(1);
        r0
    }

    #[inline(never)]
    fn alu64_sub_k_3_0_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 3;
        let r0 = r0.wrapping_sub(0);
        r0
    }

    #[inline(never)]
    fn alu64_sub_k_4294967294_4294967295_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfffffffe;
        let r0 = r0.wrapping_sub(0xffffffffffffffff);
        r0
    }

    holds!(
        alu64_sub_k_3_1_2,
        alu64_sub_k_3_0_3,
        alu64_sub_k_4294967294_4294967295_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5795`, the `INTERNAL` program of `tests[]` whose description
/// opens with `ALU64_ADD_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5795`, "ALU64_ADD_K: 2147483646 - 2147483647 = -1" (`{ { 0, -1 } }`):
///   the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_add_k_2147483646_2147483647_neg_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x7ffffffe;
        let r0 = r0.wrapping_sub(0x7fffffff);
        r0
    }

    holds!(alu64_add_k_2147483646_2147483647_neg_1 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:5843` to `:5879`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_MUL_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5843`, "ALU64_MUL_X: 2 * 3 = 6" (`{ { 0, 6 } }`): the kernel and uBPF
///   load it.
/// - `:5855`, "ALU64_MUL_X: 1 * 2147483647 = 2147483647" (`{ { 0, 0x7fffffff }
///   }`): the kernel and uBPF load it.
/// - `:5867`, "ALU64_MUL_X: 64x64 multiply, low word" (`{ { 0, 0xe5618cf0 }
///   }`): the kernel and uBPF load it.
/// - `:5879`, "ALU64_MUL_X: 64x64 multiply, high word" (`{ { 0, 0x2236d88f }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_mul_x_2_3_6(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 2;
        let r1 = u64::from(3_u32);
        let r0 = r0.wrapping_mul(r1);
        r0
    }

    #[inline(never)]
    fn alu64_mul_x_1_2147483647_2147483647(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(0x7fffffff_u32);
        let r0 = r0.wrapping_mul(r1);
        r0
    }

    #[inline(never)]
    fn alu64_mul_x_64x64_multiply_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfedcba987654321;
        let r1: u64 = 0x123456789abcdef0;
        let r0 = r0.wrapping_mul(r1);
        r0
    }

    #[inline(never)]
    fn alu64_mul_x_64x64_multiply_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_mul_x_64x64_multiply_high_word,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5942` to `:6013`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_MUL_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5942`, "ALU64_MUL_K: 2 * 3 = 6" (`{ { 0, 6 } }`): the kernel and uBPF
///   load it.
/// - `:5953`, "ALU64_MUL_K: 3 * 1 = 3" (`{ { 0, 3 } }`): the kernel and uBPF
///   load it.
/// - `:5964`, "ALU64_MUL_K: 1 * 2147483647 = 2147483647" (`{ { 0, 0x7fffffff }
///   }`): the kernel and uBPF load it.
/// - `:5975`, "ALU64_MUL_K: 1 * -2147483647 = -2147483647" (`{ { 0, -2147483647
///   } }`): the kernel and uBPF load it.
/// - `:5986`, "ALU64_MUL_K: 1 * (-1) = 0xffffffffffffffff" (`{ { 0, 1 } }`):
///   the kernel and uBPF load it.
/// - `:6002`, "ALU64_MUL_K: 64x32 multiply, low word" (`{ { 0, 0xe242d208 }
///   }`): the kernel and uBPF load it.
/// - `:6013`, "ALU64_MUL_K: 64x32 multiply, high word" (`{ { 0, 0xc28f5c28 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_mul_k_2_3_6(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 2;
        let r0 = r0.wrapping_mul(3);
        r0
    }

    #[inline(never)]
    fn alu64_mul_k_3_1_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 3;
        let r0 = r0.wrapping_mul(1);
        r0
    }

    #[inline(never)]
    fn alu64_mul_k_1_2147483647_2147483647(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r0 = r0.wrapping_mul(0x7fffffff);
        r0
    }

    #[inline(never)]
    fn alu64_mul_k_1_neg_2147483647_neg_2147483647(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r0 = r0.wrapping_mul(0xffffffff80000001);
        r0
    }

    #[inline(never)]
    fn alu64_mul_k_1_1_0xffffffffffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_mul_k_64x32_multiply_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0.wrapping_mul(0x12345678);
        r0
    }

    #[inline(never)]
    fn alu64_mul_k_64x32_multiply_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_mul_k_64x32_multiply_high_word,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:6431` to `:6443`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_AND_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:6431`, "ALU64_AND_X: 3 & 2 = 2" (`{ { 0, 2 } }`): the kernel and uBPF
///   load it.
/// - `:6443`, "ALU64_AND_X: 0xffffffff & 0xffffffff = 0xffffffff" (`{ { 0,
///   0xffffffff } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_and_x_3_2_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 3;
        let r1 = u64::from(2_u32);
        let r0 = r0 & r1;
        r0
    }

    #[inline(never)]
    fn alu64_and_x_0xffffffff_0xffffffff_0xffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xffffffff;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = r0 & r1;
        r0
    }

    holds!(
        alu64_and_x_3_2_2,
        alu64_and_x_0xffffffff_0xffffffff_0xffffffff,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:6516` to `:6602`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_AND_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:6516`, "ALU64_AND_K: 3 & 2 = 2" (`{ { 0, 2 } }`): the kernel and uBPF
///   load it.
/// - `:6527`, "ALU64_AND_K: 0xffffffff & 0xffffffff = 0xffffffff" (`{ { 0,
///   0xffffffff } }`): the kernel and uBPF load it.
/// - `:6538`, "ALU64_AND_K: 0x0000ffffffff0000 & 0x0 = 0x0000000000000000" (`{
///   { 0, 1 } }`): the kernel and uBPF load it.
/// - `:6554`, "ALU64_AND_K: 0x0000ffffffff0000 & -1 = 0x0000ffffffff0000" (`{ {
///   0, 1 } }`): the kernel and uBPF load it.
/// - `:6570`, "ALU64_AND_K: 0xffffffffffffffff & -1 = 0xffffffffffffffff" (`{ {
///   0, 1 } }`): the kernel and uBPF load it.
/// - `:6586`, "ALU64_AND_K: Sign extension 1" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
/// - `:6602`, "ALU64_AND_K: Sign extension 2" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_and_k_3_2_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 3;
        let r0 = r0 & 2;
        r0
    }

    #[inline(never)]
    fn alu64_and_k_0xffffffff_0xffffffff_0xffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xffffffff;
        let r0 = r0 & 0xffffffffffffffff;
        r0
    }

    #[inline(never)]
    fn alu64_and_k_0x0000ffffffff0000_0x0_0x0000000000000000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_and_k_0x0000ffffffff0000_1_0x0000ffffffff0000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_and_k_0xffffffffffffffff_1_0xffffffffffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_and_k_sign_extension_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_and_k_sign_extension_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_and_k_sign_extension_2,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:6643` to `:6655`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_OR_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:6643`, "ALU64_OR_X: 1 | 2 = 3" (`{ { 0, 3 } }`): the kernel and uBPF
///   load it.
/// - `:6655`, "ALU64_OR_X: 0 | 0xffffffff = 0xffffffff" (`{ { 0, 0xffffffff }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_or_x_1_2_3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(2_u32);
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn alu64_or_x_0_0xffffffff_0xffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = r0 | r1;
        r0
    }

    holds!(
        alu64_or_x_1_2_3,
        alu64_or_x_0_0xffffffff_0xffffffff,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:6728` to `:6814`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_OR_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:6728`, "ALU64_OR_K: 1 | 2 = 3" (`{ { 0, 3 } }`): the kernel and uBPF
///   load it.
/// - `:6739`, "ALU64_OR_K: 0 & 0xffffffff = 0xffffffff" (`{ { 0, 0xffffffff }
///   }`): the kernel and uBPF load it.
/// - `:6750`, "ALU64_OR_K: 0x0000ffffffff0000 | 0x0 = 0x0000ffffffff0000" (`{ {
///   0, 1 } }`): the kernel and uBPF load it.
/// - `:6766`, "ALU64_OR_K: 0x0000ffffffff0000 | -1 = 0xffffffffffffffff" (`{ {
///   0, 1 } }`): the kernel and uBPF load it.
/// - `:6782`, "ALU64_OR_K: 0x000000000000000 | -1 = 0xffffffffffffffff" (`{ {
///   0, 1 } }`): the kernel and uBPF load it.
/// - `:6798`, "ALU64_OR_K: Sign extension 1" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
/// - `:6814`, "ALU64_OR_K: Sign extension 2" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_or_k_1_2_3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 1;
        let r0 = r0 | 2;
        r0
    }

    #[inline(never)]
    fn alu64_or_k_0_0xffffffff_0xffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        let r0 = r0 | 0xffffffffffffffff;
        r0
    }

    #[inline(never)]
    fn alu64_or_k_0x0000ffffffff0000_0x0_0x0000ffffffff0000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_or_k_0x0000ffffffff0000_1_0xffffffffffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_or_k_0x000000000000000_1_0xffffffffffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_or_k_sign_extension_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_or_k_sign_extension_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_or_k_sign_extension_2,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:6855` to `:6867`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_XOR_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:6855`, "ALU64_XOR_X: 5 ^ 6 = 3" (`{ { 0, 3 } }`): the kernel and uBPF
///   load it.
/// - `:6867`, "ALU64_XOR_X: 1 ^ 0xffffffff = 0xfffffffe" (`{ { 0, 0xfffffffe }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_xor_x_5_6_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 5;
        let r1 = u64::from(6_u32);
        let r0 = r0 ^ r1;
        r0
    }

    #[inline(never)]
    fn alu64_xor_x_1_0xffffffff_0xfffffffe(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = r0 ^ r1;
        r0
    }

    holds!(
        alu64_xor_x_5_6_3,
        alu64_xor_x_1_0xffffffff_0xfffffffe,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:6940` to `:7026`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_XOR_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:6940`, "ALU64_XOR_K: 5 ^ 6 = 3" (`{ { 0, 3 } }`): the kernel and uBPF
///   load it.
/// - `:6951`, "ALU64_XOR_K: 1 ^ 0xffffffff = 0xfffffffe" (`{ { 0, 0xfffffffe }
///   }`): the kernel and uBPF load it.
/// - `:6962`, "ALU64_XOR_K: 0x0000ffffffff0000 ^ 0x0 = 0x0000ffffffff0000" (`{
///   { 0, 1 } }`): the kernel and uBPF load it.
/// - `:6978`, "ALU64_XOR_K: 0x0000ffffffff0000 ^ -1 = 0xffff00000000ffff" (`{ {
///   0, 1 } }`): the kernel and uBPF load it.
/// - `:6994`, "ALU64_XOR_K: 0x000000000000000 ^ -1 = 0xffffffffffffffff" (`{ {
///   0, 1 } }`): the kernel and uBPF load it.
/// - `:7010`, "ALU64_XOR_K: Sign extension 1" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
/// - `:7026`, "ALU64_XOR_K: Sign extension 2" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_xor_k_5_6_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 5;
        let r0 = r0 ^ 6;
        r0
    }

    #[inline(never)]
    fn alu64_xor_k_1_0xffffffff_0xfffffffe(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r0 = r0 ^ 0xffffffffffffffff;
        r0
    }

    #[inline(never)]
    fn alu64_xor_k_0x0000ffffffff0000_0x0_0x0000ffffffff0000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_xor_k_0x0000ffffffff0000_1_0xffff00000000ffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_xor_k_0x000000000000000_1_0xffffffffffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_xor_k_sign_extension_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_xor_k_sign_extension_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_xor_k_sign_extension_2,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7079` to `:7165`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_LSH_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7079`, "ALU64_LSH_X: 1 << 1 = 2" (`{ { 0, 2 } }`): the kernel and uBPF
///   load it.
/// - `:7091`, "ALU64_LSH_X: 1 << 31 = 0x80000000" (`{ { 0, 0x80000000 } }`):
///   the kernel and uBPF load it.
/// - `:7103`, "ALU64_LSH_X: Shift < 32, low word" (`{ { 0, 0xbcdef000 } }`):
///   the kernel and uBPF load it.
/// - `:7115`, "ALU64_LSH_X: Shift < 32, high word" (`{ { 0, 0x3456789a } }`):
///   the kernel and uBPF load it.
/// - `:7128`, "ALU64_LSH_X: Shift > 32, low word" (`{ { 0, 0 } }`): the kernel
///   and uBPF load it.
/// - `:7140`, "ALU64_LSH_X: Shift > 32, high word" (`{ { 0, 0x9abcdef0 } }`):
///   the kernel and uBPF load it.
/// - `:7153`, "ALU64_LSH_X: Shift == 32, low word" (`{ { 0, 0 } }`): the kernel
///   and uBPF load it.
/// - `:7165`, "ALU64_LSH_X: Shift == 32, high word" (`{ { 0, 0x89abcdef } }`):
///   the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_lsh_x_1_1_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(1_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_1_31_0x80000000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(31_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_shift_lt_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(12_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_shift_lt_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(12_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_shift_gt_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(36_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_shift_gt_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(36_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_shift_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(32_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_shift_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_lsh_x_shift_32_high_word,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7178` to `:7190`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_LSH_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7178`, "ALU64_LSH_X: Zero shift, low word" (`{ { 0, 0x89abcdef } }`):
///   the kernel and uBPF load it.
/// - `:7190`, "ALU64_LSH_X: Zero shift, high word" (`{ { 0, 0x1234567 } }`):
///   the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_lsh_x_zero_shift_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(0_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_lsh_x_zero_shift_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r1 = u64::from(0_u32);
        let r0 = r0.wrapping_shl(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu64_lsh_x_zero_shift_low_word,
        alu64_lsh_x_zero_shift_high_word,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7248` to `:7327`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_LSH_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7248`, "ALU64_LSH_K: 1 << 1 = 2" (`{ { 0, 2 } }`): the kernel and uBPF
///   load it.
/// - `:7259`, "ALU64_LSH_K: 1 << 31 = 0x80000000" (`{ { 0, 0x80000000 } }`):
///   the kernel and uBPF load it.
/// - `:7270`, "ALU64_LSH_K: Shift < 32, low word" (`{ { 0, 0xbcdef000 } }`):
///   the kernel and uBPF load it.
/// - `:7281`, "ALU64_LSH_K: Shift < 32, high word" (`{ { 0, 0x3456789a } }`):
///   the kernel and uBPF load it.
/// - `:7293`, "ALU64_LSH_K: Shift > 32, low word" (`{ { 0, 0 } }`): the kernel
///   and uBPF load it.
/// - `:7304`, "ALU64_LSH_K: Shift > 32, high word" (`{ { 0, 0x9abcdef0 } }`):
///   the kernel and uBPF load it.
/// - `:7316`, "ALU64_LSH_K: Shift == 32, low word" (`{ { 0, 0 } }`): the kernel
///   and uBPF load it.
/// - `:7327`, "ALU64_LSH_K: Shift == 32, high word" (`{ { 0, 0x89abcdef } }`):
///   the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_lsh_k_1_1_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r0 = r0 << 1;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_1_31_0x80000000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r0 = r0 << 31;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_shift_lt_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 << 12;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_shift_lt_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 << 12;
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_shift_gt_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 << 36;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_shift_gt_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 << 36;
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_shift_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 << 32;
        r0
    }

    #[inline(never)]
    fn alu64_lsh_k_shift_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_lsh_k_shift_32_high_word,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7339`, the `INTERNAL` program of `tests[]` whose description
/// opens with `ALU64_LSH_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7339`, "ALU64_LSH_K: Zero shift" (`{ { 0, 0x89abcdef } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_lsh_k_zero_shift(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 << 0;
        r0
    }

    holds!(alu64_lsh_k_zero_shift => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:7387` to `:7473`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_RSH_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7387`, "ALU64_RSH_X: 2 >> 1 = 1" (`{ { 0, 1 } }`): the kernel and uBPF
///   load it.
/// - `:7399`, "ALU64_RSH_X: 0x80000000 >> 31 = 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
/// - `:7411`, "ALU64_RSH_X: Shift < 32, low word" (`{ { 0, 0x56789abc } }`):
///   the kernel and uBPF load it.
/// - `:7423`, "ALU64_RSH_X: Shift < 32, high word" (`{ { 0, 0x81234 } }`): the
///   kernel and uBPF load it.
/// - `:7436`, "ALU64_RSH_X: Shift > 32, low word" (`{ { 0, 0x8123456 } }`): the
///   kernel and uBPF load it.
/// - `:7448`, "ALU64_RSH_X: Shift > 32, high word" (`{ { 0, 0 } }`): the kernel
///   and uBPF load it.
/// - `:7461`, "ALU64_RSH_X: Shift == 32, low word" (`{ { 0, 0x81234567 } }`):
///   the kernel and uBPF load it.
/// - `:7473`, "ALU64_RSH_X: Shift == 32, high word" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_rsh_x_2_1_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 2;
        let r1 = u64::from(1_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_0x80000000_31_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x80000000;
        let r1 = u64::from(31_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_shift_lt_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(12_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_shift_lt_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(12_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_shift_gt_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(36_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_shift_gt_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(36_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_shift_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(32_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_shift_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_rsh_x_shift_32_high_word,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7486` to `:7498`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_RSH_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7486`, "ALU64_RSH_X: Zero shift, low word" (`{ { 0, 0x89abcdef } }`):
///   the kernel and uBPF load it.
/// - `:7498`, "ALU64_RSH_X: Zero shift, high word" (`{ { 0, 0x81234567 } }`):
///   the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_rsh_x_zero_shift_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(0_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu64_rsh_x_zero_shift_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(0_u32);
        let r0 = r0.wrapping_shr(low32(r1));
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu64_rsh_x_zero_shift_low_word,
        alu64_rsh_x_zero_shift_high_word,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7556` to `:7635`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_RSH_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7556`, "ALU64_RSH_K: 2 >> 1 = 1" (`{ { 0, 1 } }`): the kernel and uBPF
///   load it.
/// - `:7567`, "ALU64_RSH_K: 0x80000000 >> 31 = 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
/// - `:7578`, "ALU64_RSH_K: Shift < 32, low word" (`{ { 0, 0x56789abc } }`):
///   the kernel and uBPF load it.
/// - `:7589`, "ALU64_RSH_K: Shift < 32, high word" (`{ { 0, 0x81234 } }`): the
///   kernel and uBPF load it.
/// - `:7601`, "ALU64_RSH_K: Shift > 32, low word" (`{ { 0, 0x8123456 } }`): the
///   kernel and uBPF load it.
/// - `:7612`, "ALU64_RSH_K: Shift > 32, high word" (`{ { 0, 0 } }`): the kernel
///   and uBPF load it.
/// - `:7624`, "ALU64_RSH_K: Shift == 32, low word" (`{ { 0, 0x81234567 } }`):
///   the kernel and uBPF load it.
/// - `:7635`, "ALU64_RSH_K: Shift == 32, high word" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_rsh_k_2_1_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 2;
        let r0 = r0 >> 1;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_0x80000000_31_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x80000000;
        let r0 = r0 >> 31;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_shift_lt_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = r0 >> 12;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_shift_lt_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = r0 >> 12;
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_shift_gt_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = r0 >> 36;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_shift_gt_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = r0 >> 36;
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_shift_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_rsh_k_shift_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_rsh_k_shift_32_high_word,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7647`, the `INTERNAL` program of `tests[]` whose description
/// opens with `ALU64_RSH_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7647`, "ALU64_RSH_K: Zero shift" (`{ { 0, 0x89abcdef } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_rsh_k_zero_shift(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0 >> 0;
        r0
    }

    holds!(alu64_rsh_k_zero_shift => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:7671` to `:7758`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_ARSH_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7671`, "ALU64_ARSH_X: 0xff00ff0000000000 >> 40 = 0xffffffffffff00ff" (`{
///   { 0, 0xffff00ff } }`): the kernel and uBPF load it.
/// - `:7683`, "ALU64_ARSH_X: Shift < 32, low word" (`{ { 0, 0x56789abc } }`):
///   the kernel and uBPF load it.
/// - `:7695`, "ALU64_ARSH_X: Shift < 32, high word" (`{ { 0, 0xfff81234 } }`):
///   the kernel and uBPF load it.
/// - `:7708`, "ALU64_ARSH_X: Shift > 32, low word" (`{ { 0, 0xf8123456 } }`):
///   the kernel and uBPF load it.
/// - `:7720`, "ALU64_ARSH_X: Shift > 32, high word" (`{ { 0, -1 } }`): the
///   kernel and uBPF load it.
/// - `:7733`, "ALU64_ARSH_X: Shift == 32, low word" (`{ { 0, 0x81234567 } }`):
///   the kernel and uBPF load it.
/// - `:7745`, "ALU64_ARSH_X: Shift == 32, high word" (`{ { 0, -1 } }`): the
///   kernel and uBPF load it.
/// - `:7758`, "ALU64_ARSH_X: Zero shift, low word" (`{ { 0, 0x89abcdef } }`):
///   the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_arsh_x_0xff00ff0000000000_40_0xffffffffffff00ff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xff00ff0000000000;
        let r1 = u64::from(40_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_shift_lt_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(12_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_shift_lt_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(12_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_shift_gt_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(36_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_shift_gt_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(36_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_shift_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(32_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_shift_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(32_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_x_zero_shift_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_arsh_x_zero_shift_low_word,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7770`, the `INTERNAL` program of `tests[]` whose description
/// opens with `ALU64_ARSH_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7770`, "ALU64_ARSH_X: Zero shift, high word" (`{ { 0, 0x81234567 } }`):
///   the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_arsh_x_zero_shift_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r1 = u64::from(0_u32);
        let r0 = r0.cast_signed().wrapping_shr(low32(r1)).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    holds!(alu64_arsh_x_zero_shift_high_word => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:7806` to `:7886`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_ARSH_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7806`, "ALU64_ARSH_K: 0xff00ff0000000000 >> 40 = 0xffffffffffff00ff" (`{
///   { 0, 0xffff00ff } }`): the kernel and uBPF load it.
/// - `:7817`, "ALU64_ARSH_K: Shift < 32, low word" (`{ { 0, 0x56789abc } }`):
///   the kernel and uBPF load it.
/// - `:7828`, "ALU64_ARSH_K: Shift < 32, high word" (`{ { 0, 0xfff81234 } }`):
///   the kernel and uBPF load it.
/// - `:7840`, "ALU64_ARSH_K: Shift > 32, low word" (`{ { 0, 0xf8123456 } }`):
///   the kernel and uBPF load it.
/// - `:7851`, "ALU64_ARSH_K: Shift > 32, high word" (`{ { 0, -1 } }`): the
///   kernel and uBPF load it.
/// - `:7863`, "ALU64_ARSH_K: Shift == 32, low word" (`{ { 0, 0x81234567 } }`):
///   the kernel and uBPF load it.
/// - `:7874`, "ALU64_ARSH_K: Shift == 32, high word" (`{ { 0, -1 } }`): the
///   kernel and uBPF load it.
/// - `:7886`, "ALU64_ARSH_K: Zero shift" (`{ { 0, 0x89abcdef } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_arsh_k_0xff00ff0000000000_40_0xffffffffffff00ff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xff00ff0000000000;
        let r0 = (r0.cast_signed() >> 40).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_shift_lt_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = r0 >> 12;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_shift_lt_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = (r0.cast_signed() >> 12).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_shift_gt_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = (r0.cast_signed() >> 36).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_shift_gt_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xf123456789abcdef;
        let r0 = (r0.cast_signed() >> 36).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_shift_32_low_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = (r0.cast_signed() >> 32).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_shift_32_high_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x8123456789abcdef;
        let r0 = (r0.cast_signed() >> 32).cast_unsigned();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu64_arsh_k_zero_shift(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_arsh_k_zero_shift,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7920` to `:7931`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_NEG`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7920`, "ALU64_NEG: -(3) = -3" (`{ { 0, -3 } }`): the kernel and uBPF
///   load it.
/// - `:7931`, "ALU64_NEG: -(-3) = 3" (`{ { 0, 3 } }`): the kernel and uBPF load
///   it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_neg_neg_3_neg_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 3;
        let r0 = r0.wrapping_neg();
        r0
    }

    #[inline(never)]
    fn alu64_neg_neg_neg_3_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfffffffffffffffd;
        let r0 = r0.wrapping_neg();
        r0
    }

    holds!(
        alu64_neg_neg_3_neg_3,
        alu64_neg_neg_neg_3_3,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12063` to `:12064`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_IMM_AND`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12063`, "ALU64_IMM_AND to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12064`, "ALU64_IMM_AND to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_and_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_imm_and_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_imm_and_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12065` to `:12066`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_IMM_OR`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12065`, "ALU64_IMM_OR to R8: no clobbering" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
/// - `:12066`, "ALU64_IMM_OR to R9: no clobbering" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_or_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_imm_or_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_imm_or_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12067` to `:12068`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_IMM_XOR`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12067`, "ALU64_IMM_XOR to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12068`, "ALU64_IMM_XOR to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_xor_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_imm_xor_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_imm_xor_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12069` to `:12070`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_IMM_LSH`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12069`, "ALU64_IMM_LSH to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12070`, "ALU64_IMM_LSH to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_lsh_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_imm_lsh_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_imm_lsh_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12071` to `:12072`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_IMM_RSH`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12071`, "ALU64_IMM_RSH to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12072`, "ALU64_IMM_RSH to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_rsh_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_imm_rsh_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_imm_rsh_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12073` to `:12074`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_IMM_ARSH`, which `test_bpf` loads
/// through `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12073`, "ALU64_IMM_ARSH to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12074`, "ALU64_IMM_ARSH to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_arsh_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_imm_arsh_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_imm_arsh_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12075` to `:12076`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_IMM_ADD`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12075`, "ALU64_IMM_ADD to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12076`, "ALU64_IMM_ADD to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_add_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_imm_add_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_imm_add_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12077` to `:12078`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_IMM_SUB`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12077`, "ALU64_IMM_SUB to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12078`, "ALU64_IMM_SUB to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_sub_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_imm_sub_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_imm_sub_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12079` to `:12080`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_IMM_MUL`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12079`, "ALU64_IMM_MUL to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12080`, "ALU64_IMM_MUL to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_mul_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_imm_mul_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_imm_mul_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12081` to `:12082`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_IMM_DIV`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12081`, "ALU64_IMM_DIV to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12082`, "ALU64_IMM_DIV to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_div_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_imm_div_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_imm_div_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12083` to `:12084`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_IMM_MOD`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12083`, "ALU64_IMM_MOD to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12084`, "ALU64_IMM_MOD to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_imm_mod_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_imm_mod_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_imm_mod_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12109` to `:12110`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_REG_AND`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12109`, "ALU64_REG_AND to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12110`, "ALU64_REG_AND to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_and_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_reg_and_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_reg_and_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12111` to `:12112`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_REG_OR`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12111`, "ALU64_REG_OR to R8: no clobbering" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
/// - `:12112`, "ALU64_REG_OR to R9: no clobbering" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_or_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_reg_or_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_reg_or_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12113` to `:12114`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_REG_XOR`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12113`, "ALU64_REG_XOR to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12114`, "ALU64_REG_XOR to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_xor_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_reg_xor_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_reg_xor_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12115` to `:12116`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_REG_LSH`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12115`, "ALU64_REG_LSH to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12116`, "ALU64_REG_LSH to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_lsh_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_reg_lsh_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_reg_lsh_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12117` to `:12118`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_REG_RSH`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12117`, "ALU64_REG_RSH to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12118`, "ALU64_REG_RSH to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_rsh_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_reg_rsh_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_reg_rsh_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12119` to `:12120`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_REG_ARSH`, which `test_bpf` loads
/// through `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12119`, "ALU64_REG_ARSH to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12120`, "ALU64_REG_ARSH to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_arsh_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_reg_arsh_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_reg_arsh_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12121` to `:12122`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_REG_ADD`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12121`, "ALU64_REG_ADD to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12122`, "ALU64_REG_ADD to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_add_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_reg_add_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_reg_add_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12123` to `:12124`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_REG_SUB`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12123`, "ALU64_REG_SUB to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12124`, "ALU64_REG_SUB to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_sub_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_reg_sub_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_reg_sub_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12125` to `:12126`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_REG_MUL`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12125`, "ALU64_REG_MUL to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12126`, "ALU64_REG_MUL to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_mul_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_reg_mul_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_reg_mul_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12127` to `:12128`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_REG_DIV`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12127`, "ALU64_REG_DIV to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12128`, "ALU64_REG_DIV to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_div_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_reg_div_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_reg_div_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12129` to `:12130`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU64_REG_MOD`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12129`, "ALU64_REG_MOD to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12130`, "ALU64_REG_MOD to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_reg_mod_to_r8_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu64_reg_mod_to_r9_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu64_reg_mod_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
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
    fn int_xor_kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    holds!(int_xor => [EBPF]);
    breaks!(int_xor_kernel => [LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12356` to `:12428`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_alu64_<op>_imm_regs` writes through
/// `__bpf_fill_alu_imm_regs(self, op, 0)` (`{ { 0, 1 } }`), which `test_bpf`
/// loads through `bpf_prog_select_runtime` with `bpf_check` uncalled: for
/// each register `R0` to `R9`, `rd = 0x7edcba9876543210 ll`, `rd <op>=
/// 0x01234567` (`0x01234567 & 31` for the shifts), and the two 32-bit
/// comparisons of [`fill_registers`] with `__bpf_alu_result`, 102
/// instructions:
///
/// - `:12356`, "ALU64_MOV_K: registers".
/// - `:12364`, "ALU64_AND_K: registers".
/// - `:12372`, "ALU64_OR_K: registers".
/// - `:12380`, "ALU64_XOR_K: registers".
/// - `:12388`, "ALU64_LSH_K: registers".
/// - `:12396`, "ALU64_RSH_K: registers".
/// - `:12404`, "ALU64_ARSH_K: registers".
/// - `:12412`, "ALU64_ADD_K: registers".
/// - `:12420`, "ALU64_SUB_K: registers".
/// - `:12428`, "ALU64_MUL_K: registers".
///
/// `bpf_check` walks every register as a constant for a socket filter of the
/// privileged loader, each comparison taking the side its constants decide,
/// and uBPF `validate` admits the instructions: the kernel and uBPF load each
/// program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro registers($($line:literal $name:ident: $op:ident $imm:literal, |$r:ident| $insn:expr;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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

/// `lib/test_bpf.c:12582` to `:12654`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_alu64_<op>_reg_pairs` writes through
/// `__bpf_fill_alu_reg_pairs(self, op, false)` (`{ { 0, 1 } }`), which
/// `test_bpf` loads through `bpf_prog_select_runtime` with `bpf_check`
/// uncalled: for each pair of `rd` and `rs`, `rd = 0x7edcba9876543210 ll`,
/// `rs = 0x0123456789abcdef ll` (`& 31` for the shifts), `rd <op>= rs`, and
/// the two 32-bit comparisons of [`fill_pairs`] with `__bpf_alu_result`,
/// 1202 instructions:
///
/// - `:12582`, "ALU64_MOV_X: register combinations".
/// - `:12590`, "ALU64_AND_X: register combinations".
/// - `:12598`, "ALU64_OR_X: register combinations".
/// - `:12606`, "ALU64_XOR_X: register combinations".
/// - `:12614`, "ALU64_LSH_X: register combinations".
/// - `:12622`, "ALU64_RSH_X: register combinations".
/// - `:12630`, "ALU64_ARSH_X: register combinations".
/// - `:12638`, "ALU64_ADD_X: register combinations".
/// - `:12646`, "ALU64_SUB_X: register combinations".
/// - `:12654`, "ALU64_MUL_X: register combinations".
///
/// `bpf_check` walks every register as a constant for a socket filter of the
/// privileged loader, and uBPF `validate` admits the instructions: the kernel
/// and uBPF load each program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro pairs($($line:literal $name:ident: $op:ident $src:literal, |$x:ident, $y:ident| $insn:expr;)+) {
        $(
            #[allow(unused_assignments)]
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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

/// `lib/test_bpf.c:12776` to `:12816`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_alu64_<op>_imm` and `bpf_fill_alu64_<op>_reg` write through
/// `__bpf_fill_alu_shift(self, op, mode, 0)` (`{ { 0, 1 } }`,
/// `FLAG_NO_DATA`), which `test_bpf` loads through `bpf_prog_select_runtime`
/// with `bpf_check` uncalled: `r0 = 0`, then for each of the four values of
/// `regs[]` the `ld_imm64` of `r3` and, for each amount 0 to 63, `r1 = r3`,
/// `r2 = imm`, the shift of `r1` by `imm` (by `r2` for `BPF_X`), `r4 = val
/// ll` with the value of `__bpf_alu_result`, and `if r1 == r4 goto +1;
/// exit`; then `r0 = 1; exit`, 1803 instructions:
///
/// - `:12776`, "ALU64_LSH_K: all shift values".
/// - `:12784`, "ALU64_RSH_K: all shift values".
/// - `:12792`, "ALU64_ARSH_K: all shift values".
/// - `:12800`, "ALU64_LSH_X: all shift values".
/// - `:12808`, "ALU64_RSH_X: all shift values".
/// - `:12816`, "ALU64_ARSH_X: all shift values".
///
/// `bpf_check` walks every shift of a constant by an amount below 64 for a
/// socket filter of the privileged loader, and uBPF `validate` admits the
/// instructions: the kernel and uBPF load each program.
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
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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

/// `lib/test_bpf.c:12877` to `:12893`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_alu64_<op>_same_reg` writes through
/// `__bpf_fill_alu_shift_same_reg(self, op, 0)` (`{ { 0, 1 } }`,
/// `FLAG_NO_DATA`), which `test_bpf` loads through `bpf_prog_select_runtime`
/// with `bpf_check` uncalled: `r0 = 0`, then for each value 0 to 63, `r1 =
/// val`, the shift of `r1` by itself, `r2 = res ll` with the value of
/// `__bpf_alu_result`, and `if r1 == r2 goto +1; exit`; then `r0 = 1;
/// exit`, 387 instructions:
///
/// - `:12877`, "ALU64_LSH_X: all shift values with the same register".
/// - `:12885`, "ALU64_RSH_X: all shift values with the same register".
/// - `:12893`, "ALU64_ARSH_X: all shift values with the same register".
///
/// `bpf_check` walks every shift of a constant by itself for a socket filter
/// of the privileged loader, and uBPF `validate` admits the instructions: the
/// kernel and uBPF load each program.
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
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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

/// `lib/test_bpf.c:12930` to `:12984`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_alu64_<op>_imm` writes through `__bpf_fill_alu64_imm(self,
/// op, 0)` (`{ { 0, 1 } }`, `FLAG_NO_DATA`, `NR_PATTERN_RUNS`), which
/// `test_bpf` loads through `bpf_prog_select_runtime` with `bpf_check`
/// uncalled: `r0 = 0`, then for each operand pair of [`fill_pattern`] over
/// 64 destination and 32 source bits (blocks 1 and 5, 14112 pairs) the group
/// of `__bpf_emit_alu64_imm`, `r1 = dst ll`, `r3 = res ll` with the value of
/// `__bpf_alu_result`, `r1 <op>= (s32)imm` and `if r1 == r3 goto +1; exit`;
/// then `r0 = 1; exit`, 98787 instructions each, the huge bodies of the
/// block:
///
/// - `:12930`, "ALU64_MOV_K: all immediate value magnitudes".
/// - `:12939`, "ALU64_AND_K: all immediate value magnitudes".
/// - `:12948`, "ALU64_OR_K: all immediate value magnitudes".
/// - `:12957`, "ALU64_XOR_K: all immediate value magnitudes".
/// - `:12966`, "ALU64_ADD_K: all immediate value magnitudes".
/// - `:12975`, "ALU64_SUB_K: all immediate value magnitudes".
/// - `:12984`, "ALU64_MUL_K: all immediate value magnitudes".
///
/// uBPF `validate` ends each program at its count (`too many instructions
/// (max 65536)`), and `bpf_check` walks the 98787 instructions as constants
/// for a socket filter of the privileged loader, below the 1000000 of
/// `BPF_COMPLEXITY_LIMIT_INSNS`: uBPF ends each load and the kernel loads each
/// program, the kernel reading under the name plus `_kernel`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro immediates($($line:literal $name:ident / $kernel:ident: $op:ident, |$x:ident, $k:ident| $insn:expr;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                ended()
            }

            #[inline(never)]
            fn $kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let r0: u64 = 0;
                fill_pattern!(64, 32, 1, 5, |dst, src| {
                    let imm = low32(src.cast_unsigned()).cast_signed();
                    let k = i64::from(imm).cast_unsigned();
                    if let Some(res) = alu_result(dst.cast_unsigned(), k, $op, 0) {
                        let r1 = dst.cast_unsigned();
                        let r3 = res;
                        let r1 = {
                            let $x = r1;
                            let $k = k;
                            $insn
                        };
                        if r1 != r3 {
                            return r0;
                        }
                    }
                });
                let r0: u64 = 1;
                r0
            }
        )+

        breaks!($($name),+ => [EBPF]);
        pending!($($kernel),+ => [LinuxSafe, XDP]);
    }

    immediates! {
        12930 alu64_mov_k_all_immediate_value_magnitudes
            / alu64_mov_k_all_immediate_value_magnitudes_kernel: BPF_MOV, |_x, k| k;
        12939 alu64_and_k_all_immediate_value_magnitudes
            / alu64_and_k_all_immediate_value_magnitudes_kernel: BPF_AND, |x, k| x & k;
        12948 alu64_or_k_all_immediate_value_magnitudes
            / alu64_or_k_all_immediate_value_magnitudes_kernel: BPF_OR, |x, k| x | k;
        12957 alu64_xor_k_all_immediate_value_magnitudes
            / alu64_xor_k_all_immediate_value_magnitudes_kernel: BPF_XOR, |x, k| x ^ k;
        12966 alu64_add_k_all_immediate_value_magnitudes
            / alu64_add_k_all_immediate_value_magnitudes_kernel: BPF_ADD, |x, k| x.wrapping_add(k);
        12975 alu64_sub_k_all_immediate_value_magnitudes
            / alu64_sub_k_all_immediate_value_magnitudes_kernel: BPF_SUB, |x, k| x.wrapping_sub(k);
        12984 alu64_mul_k_all_immediate_value_magnitudes
            / alu64_mul_k_all_immediate_value_magnitudes_kernel: BPF_MUL, |x, k| x.wrapping_mul(k);
    }
};

/// `lib/test_bpf.c:13130` to `:13184`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_alu64_<op>_reg` writes through `__bpf_fill_alu64_reg(self,
/// op)` (`{ { 0, 1 } }`, `FLAG_NO_DATA`, `NR_PATTERN_RUNS`), which
/// `test_bpf` loads through `bpf_prog_select_runtime` with `bpf_check`
/// uncalled: `r0 = 0`, then for each operand pair of [`fill_pattern`] over
/// 64 destination and 64 source bits (blocks 1 and 5, 22176 pairs) the group
/// of `__bpf_emit_alu64_reg`, `r1 = dst ll`, `r2 = src ll`, `r3 = res ll`
/// with the value of `__bpf_alu_result`, `r1 <op>= r2` and `if r1 == r3 goto
/// +1; exit`; then `r0 = 1; exit`, 199587 instructions each, the huge bodies
/// of the block:
///
/// - `:13130`, "ALU64_MOV_X: all register value magnitudes".
/// - `:13139`, "ALU64_AND_X: all register value magnitudes".
/// - `:13148`, "ALU64_OR_X: all register value magnitudes".
/// - `:13157`, "ALU64_XOR_X: all register value magnitudes".
/// - `:13166`, "ALU64_ADD_X: all register value magnitudes".
/// - `:13175`, "ALU64_SUB_X: all register value magnitudes".
/// - `:13184`, "ALU64_MUL_X: all register value magnitudes".
///
/// uBPF `validate` ends each program at its count (`too many instructions
/// (max 65536)`), and `bpf_check` walks the 199587 instructions as constants
/// for a socket filter of the privileged loader, below the 1000000 of
/// `BPF_COMPLEXITY_LIMIT_INSNS`: uBPF ends each load and the kernel loads each
/// program, the kernel reading under the name plus `_kernel`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro magnitudes($($line:literal $name:ident / $kernel:ident: $op:ident, |$x:ident, $y:ident| $insn:expr;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                ended()
            }

            #[inline(never)]
            fn $kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let r0: u64 = 0;
                fill_pattern!(64, 64, 1, 5, |dst, src| {
                    if let Some(res) = alu_result(dst.cast_unsigned(), src.cast_unsigned(), $op, 0) {
                        let r1 = dst.cast_unsigned();
                        let r2 = src.cast_unsigned();
                        let r3 = res;
                        let r1 = {
                            let $x = r1;
                            let $y = r2;
                            $insn
                        };
                        if r1 != r3 {
                            return r0;
                        }
                    }
                });
                let r0: u64 = 1;
                r0
            }
        )+

        breaks!($($name),+ => [EBPF]);
        pending!($($kernel),+ => [LinuxSafe, XDP]);
    }

    magnitudes! {
        13130 alu64_mov_x_all_register_value_magnitudes
            / alu64_mov_x_all_register_value_magnitudes_kernel: BPF_MOV, |_x, y| y;
        13139 alu64_and_x_all_register_value_magnitudes
            / alu64_and_x_all_register_value_magnitudes_kernel: BPF_AND, |x, y| x & y;
        13148 alu64_or_x_all_register_value_magnitudes
            / alu64_or_x_all_register_value_magnitudes_kernel: BPF_OR, |x, y| x | y;
        13157 alu64_xor_x_all_register_value_magnitudes
            / alu64_xor_x_all_register_value_magnitudes_kernel: BPF_XOR, |x, y| x ^ y;
        13166 alu64_add_x_all_register_value_magnitudes
            / alu64_add_x_all_register_value_magnitudes_kernel: BPF_ADD, |x, y| x.wrapping_add(y);
        13175 alu64_sub_x_all_register_value_magnitudes
            / alu64_sub_x_all_register_value_magnitudes_kernel: BPF_SUB, |x, y| x.wrapping_sub(y);
        13184 alu64_mul_x_all_register_value_magnitudes
            / alu64_mul_x_all_register_value_magnitudes_kernel: BPF_MUL, |x, y| x.wrapping_mul(y);
    }
};
