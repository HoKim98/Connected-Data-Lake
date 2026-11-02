//! Subregisters: the zero extension every 32-bit operation and every narrow
//! load writes into the upper half of a register, the arithmetic shifts of
//! a 32-bit value, the ranges the kernel tracks through a `w` register, and
//! the upper halves the kernel reads where a 64-bit reader follows a 32-bit
//! writer.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_subreg.c`: the 25 zero extension programs of the 32-bit
//!   operations (`add32_reg_zero_extend_check` to
//!   `arsh32_imm_zero_extend_check`), the three arithmetic shift range programs
//!   (`arsh32_imm_sign_extend_positive_check`,
//!   `arsh32_imm_sign_extend_negative_check`, `arsh32_imm_sign_extend_check`),
//!   the four byte order programs (`le_reg_zero_extend_check_1`,
//!   `le_reg_zero_extend_check_2`, `be_reg_zero_extend_check_1`,
//!   `be_reg_zero_extend_check_2`), the three narrow loads
//!   (`ldx_b_zero_extend_check`, `ldx_h_zero_extend_check`,
//!   `ldx_w_zero_extend_check`), the four shift-and-mask programs
//!   (`arsh_31_and`, `arsh_63_and`, `arsh_31_or`, `arsh_63_or`) and the nine
//!   shift value programs (`arsh32_imm1_value` to `rsh32_unknown_bounds`).
//! - `progs/verifier_reg_equal.c`: `subreg_equality_1`, `subreg_equality_2`.
//! - `progs/verifier_zext.c`, apart from its two arena programs:
//!   `zext_lost_across_checkpoint`, `zext_alu32_hi_used`,
//!   `no_zext_alu32_hi_unused`, `no_zext_mov64`, `zext_narrow_load_hi_used`,
//!   `zext_atomic_fetch32_hi_used`, `zext_cmpxchg32_hi_used`,
//!   `zext_cfg_hi_used_one_branch`, `no_zext_other_reg_hi_used`,
//!   `zext_ld_abs_hi_used`, `helper_param_read_as_64bit`,
//!   `subprog_param_read_as_64bit`, `kfunc_param_read_per_btf`,
//!   `alu32_and_32bit_conditional`, `alu32_and_64bit_conditional`,
//!   `alu64_and_conditionals`, `probe_mem`.
//!
//! The family gathers, below the kernel tree, the `INTERNAL` programs of
//! `tests[]` of `lib/test_bpf.c` that open with `ALU_`, `ALU32_` or `MOV REG32`
//! (the 32-bit operations, their zero extension into the full register, the
//! immediates past 32 bits and the register clobbering rows), apart from the
//! divisions, byte swaps and sign extensions, each under its description in
//! snake case, with the reading the module doc of the eBPF checks gives these
//! programs, and the 43 programs the `.fill_helper` functions
//! `bpf_fill_alu32_*` write for the same operations: the registers
//! (`__bpf_fill_alu_imm_regs`), the register combinations
//! (`__bpf_fill_alu_reg_pairs`), every shift amount (`__bpf_fill_alu_shift`),
//! every shift amount by the same register (`__bpf_fill_alu_shift_same_reg`)
//! and every immediate and register magnitude (`__bpf_fill_pattern`).

use core::{
    mem::MaybeUninit,
    sync::atomic::{AtomicU32, Ordering::SeqCst},
};

use super::*;

/// `progs/verifier_subreg.c:21` to `:492`, the 32-bit operations on a
/// register whose upper half holds ones or a random number: `w0 += w1`,
/// `w0 -= w1`, `w0 *= w1`, `w0 /= w1`, `w0 |= w1`, `w0 &= w1`, `w0 <<= w1`,
/// `w0 >>= w1`, `w0 = -w0`, `w0 %= w1`, `w0 ^= w1`, `w0 = w1` and
/// `w0 s>>= w1` ("add32 reg zero extend check" to "arsh32 reg zero extend
/// check"). Each zero-extends its result, so `r0 >>= 32` answers 0.
/// `__success __success_unpriv __retval(0)`: the kernel loads each program
/// for both loaders.
///
/// The unprivileged loader reads as `add32_reg_zero_extend_check_unprivileged`,
/// `sub32_reg_zero_extend_check_unprivileged`,
/// `mul32_reg_zero_extend_check_unprivileged`,
/// `div32_reg_zero_extend_check_unprivileged`,
/// `or32_reg_zero_extend_check_unprivileged`,
/// `and32_reg_zero_extend_check_unprivileged`,
/// `lsh32_reg_zero_extend_check_unprivileged`,
/// `rsh32_reg_zero_extend_check_unprivileged`,
/// `neg32_reg_zero_extend_check_unprivileged`,
/// `mod32_reg_zero_extend_check_unprivileged`,
/// `xor32_reg_zero_extend_check_unprivileged`,
/// `mov32_reg_zero_extend_check_unprivileged` and
/// `arsh32_reg_zero_extend_check_unprivileged`: the kernel loads the programs
/// for it.
const _: () = {
    #[inline(never)]
    fn add32_reg_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r1 = random;
        let mut r0: u64 = 0x100000000;
        r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn add32_reg_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r1 = random;
        let mut r0: u64 = 0x100000000;
        r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn sub32_reg_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r1 = random;
        let mut r0: u64 = 0x1ffffffff;
        r0 = u64::from(low32(r0).wrapping_sub(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn sub32_reg_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r1 = random;
        let mut r0: u64 = 0x1ffffffff;
        r0 = u64::from(low32(r0).wrapping_sub(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn mul32_reg_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r1 = random;
        let mut r0: u64 = 0x100000001;
        r0 = u64::from(low32(r0).wrapping_mul(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn mul32_reg_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r1 = random;
        let mut r0: u64 = 0x100000001;
        r0 = u64::from(low32(r0).wrapping_mul(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn div32_reg_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r1 = random;
        let mut r0 = (-1_i64).cast_unsigned();
        r0 = u64::from(div32(low32(r0), low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn div32_reg_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r1 = random;
        let mut r0 = (-1_i64).cast_unsigned();
        r0 = u64::from(div32(low32(r0), low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn or32_reg_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r1 = random;
        let mut r0: u64 = 0x100000001;
        r0 = u64::from(low32(r0) | low32(r1));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn or32_reg_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r1 = random;
        let mut r0: u64 = 0x100000001;
        r0 = u64::from(low32(r0) | low32(r1));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn and32_reg_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r1: u64 = 0x100000000;
        r1 |= random;
        let mut r0: u64 = 0x1ffffffff;
        r0 = u64::from(low32(r0) & low32(r1));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn and32_reg_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let mut r1: u64 = 0x100000000;
        r1 |= random;
        let mut r0: u64 = 0x1ffffffff;
        r0 = u64::from(low32(r0) & low32(r1));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn lsh32_reg_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        let mut r1: u64 = 0x100000000;
        r0 |= r1;
        r1 = 1;
        r0 = u64::from(low32(r0).wrapping_shl(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn lsh32_reg_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let mut r0 = random;
        let mut r1: u64 = 0x100000000;
        r0 |= r1;
        r1 = 1;
        r0 = u64::from(low32(r0).wrapping_shl(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn rsh32_reg_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        let mut r1: u64 = 0x1000000000;
        r0 |= r1;
        r1 = 1;
        r0 = u64::from(low32(r0).wrapping_shr(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn rsh32_reg_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let mut r0 = random;
        let mut r1: u64 = 0x1000000000;
        r0 |= r1;
        r1 = 1;
        r0 = u64::from(low32(r0).wrapping_shr(low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn neg32_reg_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        let r1: u64 = 0x1000000000;
        r0 |= r1;
        r0 = u64::from(low32(r0).wrapping_neg());
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn neg32_reg_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let mut r0 = random;
        let r1: u64 = 0x1000000000;
        r0 |= r1;
        r0 = u64::from(low32(r0).wrapping_neg());
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn mod32_reg_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r1 = random;
        let mut r0 = (-1_i64).cast_unsigned();
        r0 = u64::from(mod32(low32(r0), low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn mod32_reg_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r1 = random;
        let mut r0 = (-1_i64).cast_unsigned();
        r0 = u64::from(mod32(low32(r0), low32(r1)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn xor32_reg_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r1 = random;
        let mut r0: u64 = 0x100000000;
        r0 = u64::from(low32(r0) ^ low32(r1));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn xor32_reg_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r1 = random;
        let mut r0: u64 = 0x100000000;
        r0 = u64::from(low32(r0) ^ low32(r1));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn mov32_reg_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r1: u64 = 0x100000000;
        r1 |= random;
        let _r0: u64 = 0x100000000;
        let mut r0 = u64::from(low32(r1));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn mov32_reg_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let mut r1: u64 = 0x100000000;
        r1 |= random;
        let _r0: u64 = 0x100000000;
        let mut r0 = u64::from(low32(r1));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn arsh32_reg_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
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

    #[inline(never)]
    fn arsh32_reg_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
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
        add32_reg_zero_extend_check_unprivileged,
        sub32_reg_zero_extend_check,
        sub32_reg_zero_extend_check_unprivileged,
        mul32_reg_zero_extend_check,
        mul32_reg_zero_extend_check_unprivileged,
        div32_reg_zero_extend_check,
        div32_reg_zero_extend_check_unprivileged,
        or32_reg_zero_extend_check,
        or32_reg_zero_extend_check_unprivileged,
        and32_reg_zero_extend_check,
        and32_reg_zero_extend_check_unprivileged,
        lsh32_reg_zero_extend_check,
        lsh32_reg_zero_extend_check_unprivileged,
        rsh32_reg_zero_extend_check,
        rsh32_reg_zero_extend_check_unprivileged,
        neg32_reg_zero_extend_check,
        neg32_reg_zero_extend_check_unprivileged,
        mod32_reg_zero_extend_check,
        mod32_reg_zero_extend_check_unprivileged,
        xor32_reg_zero_extend_check,
        xor32_reg_zero_extend_check_unprivileged,
        mov32_reg_zero_extend_check,
        mov32_reg_zero_extend_check_unprivileged,
        arsh32_reg_zero_extend_check,
        arsh32_reg_zero_extend_check_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_subreg.c:38` to `:510`, the 32-bit operations with an
/// immediate on a random number whose bit 36 the program sets
/// (`r1 = 0x1000000000 ll; r0 |= r1`): "add32 imm zero extend check" to
/// "arsh32 imm zero extend check". The program applies one immediate that
/// leaves the low half as it stands (`w0 += 0`, `w0 -= 0`, `w0 *= 1`,
/// `w0 /= 1`, `w0 |= 0`, `w0 &= -1`, `w0 <<= 0`, `w0 >>= 0`, `w0 %= 1`,
/// `w0 = 0`, `w0 s>>= 0`) and one that changes it, and both clear the upper
/// half; `xor32_imm_zero_extend_check` applies `w0 ^= 1` alone. `__success
/// __success_unpriv __retval(0)`: the kernel loads each program for both
/// loaders. Each row names the body of the privileged loader and the body of
/// the unprivileged loader.
///
/// The unprivileged loader reads as the ten `_unprivileged` bodies the rows
/// name, `xor32_imm_zero_extend_check_unprivileged` and
/// `mov32_imm_zero_extend_check_unprivileged`: the kernel loads the twelve
/// programs for it.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro immediate($(
        $line:literal $name:ident / $unprivileged:ident:
            |$w0:ident| $first:expr, $second:expr;
    )+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
                first: u64,
                second: u64,
            ) -> u64 {
                let mut r0 = first;
                let mut r1: u64 = 0x1000000000;
                r0 |= r1;
                let $w0 = low32(r0);
                r0 = u64::from($first);
                r0 >>= 32;
                let r6 = r0;
                r0 = second;
                r1 = 0x1000000000;
                r0 |= r1;
                let $w0 = low32(r0);
                r0 = u64::from($second);
                r0 >>= 32;
                r0 |= r6;
                r0
            }

            #[inline(never)]
            fn $unprivileged(
                _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
                first: u64,
                second: u64,
            ) -> u64 {
                unprivileged();
                let mut r0 = first;
                let mut r1: u64 = 0x1000000000;
                r0 |= r1;
                let $w0 = low32(r0);
                r0 = u64::from($first);
                r0 >>= 32;
                let r6 = r0;
                r0 = second;
                r1 = 0x1000000000;
                r0 |= r1;
                let $w0 = low32(r0);
                r0 = u64::from($second);
                r0 >>= 32;
                r0 |= r6;
                r0
            }

            holds!($name, $unprivileged => [LinuxSafe, XDP]);
        )+
    }

    immediate! {
        38 add32_imm_zero_extend_check
            / add32_imm_zero_extend_check_unprivileged:
            |w0| w0.wrapping_add(0),
            w0.wrapping_add((-2_i32).cast_unsigned());
        85 sub32_imm_zero_extend_check
            / sub32_imm_zero_extend_check_unprivileged:
            |w0| w0.wrapping_sub(0), w0.wrapping_sub(1);
        126 mul32_imm_zero_extend_check
            / mul32_imm_zero_extend_check_unprivileged:
            |w0| w0.wrapping_mul(1),
            w0.wrapping_mul((-1_i32).cast_unsigned());
        167 div32_imm_zero_extend_check
            / div32_imm_zero_extend_check_unprivileged:
            |w0| div32(w0, 1), div32(w0, 2);
        208 or32_imm_zero_extend_check
            / or32_imm_zero_extend_check_unprivileged:
            |w0| w0 | 0, w0 | 1;
        250 and32_imm_zero_extend_check
            / and32_imm_zero_extend_check_unprivileged:
            |w0| w0 & (-1_i32).cast_unsigned(),
            w0 & (-2_i32).cast_unsigned();
        292 lsh32_imm_zero_extend_check
            / lsh32_imm_zero_extend_check_unprivileged:
            |w0| w0 << 0, w0 << 1;
        334 rsh32_imm_zero_extend_check
            / rsh32_imm_zero_extend_check_unprivileged:
            |w0| w0 >> 0, w0 >> 1;
        392 mod32_imm_zero_extend_check
            / mod32_imm_zero_extend_check_unprivileged:
            |w0| mod32(w0, 1), mod32(w0, 2);
        510 arsh32_imm_zero_extend_check
            / arsh32_imm_zero_extend_check_unprivileged:
            |w0| (w0.cast_signed() >> 0).cast_unsigned(),
            (w0.cast_signed() >> 1).cast_unsigned();
    }

    #[inline(never)]
    fn xor32_imm_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        let r1: u64 = 0x1000000000;
        r0 |= r1;
        r0 = u64::from(low32(r0) ^ 1);
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn xor32_imm_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let mut r0 = random;
        let r1: u64 = 0x1000000000;
        r0 |= r1;
        r0 = u64::from(low32(r0) ^ 1);
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn mov32_imm_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        first: u64,
        second: u64,
    ) -> u64 {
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

    #[inline(never)]
    fn mov32_imm_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        first: u64,
        second: u64,
    ) -> u64 {
        unprivileged();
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
        xor32_imm_zero_extend_check_unprivileged,
        mov32_imm_zero_extend_check,
        mov32_imm_zero_extend_check_unprivileged,
        => [LinuxSafe, XDP]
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
    fn arsh32_imm_sign_extend_positive_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r6 = random;
        r6 &= 4095;
        r6 <<= 32;
        r6 = (r6.cast_signed() >> 32).cast_unsigned();
        let _ = r6;
        0
    }

    #[inline(never)]
    fn arsh32_imm_sign_extend_negative_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r6 = random;
        r6 &= 4095;
        r6 = r6.wrapping_sub(4095);
        r6 <<= 32;
        r6 = (r6.cast_signed() >> 32).cast_unsigned();
        let _ = r6;
        0
    }

    #[inline(never)]
    fn arsh32_imm_sign_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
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
        arsh32_imm_sign_extend_check,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_subreg.c:604` to `:661`, the byte order conversions of a
/// register whose upper half holds a random number ("end16 (to_le) reg zero
/// extend check", "end32 (to_le) reg zero extend check", "end16 (to_be) reg
/// zero extend check", "end32 (to_be) reg zero extend check"): `le16`,
/// `le32`, `be16` and `be32` clear the upper half. `__success
/// __success_unpriv __retval(0)`: the kernel loads each program for both
/// loaders.
///
/// The unprivileged loader reads as `le_reg_zero_extend_check_1_unprivileged`,
/// `le_reg_zero_extend_check_2_unprivileged`,
/// `be_reg_zero_extend_check_1_unprivileged` and
/// `be_reg_zero_extend_check_2_unprivileged`: the kernel loads the programs for
/// it.
const _: () = {
    #[inline(never)]
    fn le_reg_zero_extend_check_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        high: u64,
        low: u64,
    ) -> u64 {
        let mut r6 = high;
        r6 <<= 32;
        let mut r0 = low;
        r0 |= r6;
        r0 = u64::from(low16(r0));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn le_reg_zero_extend_check_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        high: u64,
        low: u64,
    ) -> u64 {
        unprivileged();
        let mut r6 = high;
        r6 <<= 32;
        let mut r0 = low;
        r0 |= r6;
        r0 = u64::from(low16(r0));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn le_reg_zero_extend_check_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        high: u64,
        low: u64,
    ) -> u64 {
        let mut r6 = high;
        r6 <<= 32;
        let mut r0 = low;
        r0 |= r6;
        r0 = u64::from(low32(r0));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn le_reg_zero_extend_check_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        high: u64,
        low: u64,
    ) -> u64 {
        unprivileged();
        let mut r6 = high;
        r6 <<= 32;
        let mut r0 = low;
        r0 |= r6;
        r0 = u64::from(low32(r0));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn be_reg_zero_extend_check_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        high: u64,
        low: u64,
    ) -> u64 {
        let mut r6 = high;
        r6 <<= 32;
        let mut r0 = low;
        r0 |= r6;
        r0 = u64::from(low16(r0).swap_bytes());
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn be_reg_zero_extend_check_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        high: u64,
        low: u64,
    ) -> u64 {
        unprivileged();
        let mut r6 = high;
        r6 <<= 32;
        let mut r0 = low;
        r0 |= r6;
        r0 = u64::from(low16(r0).swap_bytes());
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn be_reg_zero_extend_check_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        high: u64,
        low: u64,
    ) -> u64 {
        let mut r6 = high;
        r6 <<= 32;
        let mut r0 = low;
        r0 |= r6;
        r0 = u64::from(low32(r0).swap_bytes());
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn be_reg_zero_extend_check_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        high: u64,
        low: u64,
    ) -> u64 {
        unprivileged();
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
        le_reg_zero_extend_check_1_unprivileged,
        le_reg_zero_extend_check_2,
        le_reg_zero_extend_check_2_unprivileged,
        be_reg_zero_extend_check_1,
        be_reg_zero_extend_check_1_unprivileged,
        be_reg_zero_extend_check_2,
        be_reg_zero_extend_check_2_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_subreg.c:680` to `:722`, the narrow loads of the frame
/// slot at `r10 - 4`, which holds `0xfaceb00c`, into a register whose
/// upper half holds a bit of its own ("ldx_b zero extend check", "ldx_h zero
/// extend check", "ldx_w zero extend check"): each load clears the upper
/// half. `__success __success_unpriv __retval(0)`: the kernel loads each
/// program for both loaders.
///
/// The unprivileged loader reads as `ldx_b_zero_extend_check_unprivileged`,
/// `ldx_h_zero_extend_check_unprivileged` and
/// `ldx_w_zero_extend_check_unprivileged`: the kernel loads the programs for
/// it.
const _: () = {
    #[inline(never)]
    fn ldx_b_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r7 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        let slot = low32(r7);
        let r1: u64 = 0x1000000000;
        let _r0 = random | r1;
        let mut r0 = u64::from(low8(u64::from(slot)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn ldx_b_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r7 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        let slot = low32(r7);
        let r1: u64 = 0x1000000000;
        let _r0 = random | r1;
        let mut r0 = u64::from(low8(u64::from(slot)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn ldx_h_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r7 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        let slot = low32(r7);
        let r1: u64 = 0x1000000000;
        let _r0 = random | r1;
        let mut r0 = u64::from(low16(u64::from(slot)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn ldx_h_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r7 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        let slot = low32(r7);
        let r1: u64 = 0x1000000000;
        let _r0 = random | r1;
        let mut r0 = u64::from(low16(u64::from(slot)));
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn ldx_w_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r7 = i64::from(0xfaceb00c_u32.cast_signed()).cast_unsigned();
        let slot = low32(r7);
        let r1: u64 = 0x1000000000;
        let _r0 = random | r1;
        let mut r0 = u64::from(slot);
        r0 >>= 32;
        r0
    }

    #[inline(never)]
    fn ldx_w_zero_extend_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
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
        ldx_b_zero_extend_check_unprivileged,
        ldx_h_zero_extend_check,
        ldx_h_zero_extend_check_unprivileged,
        ldx_w_zero_extend_check,
        ldx_w_zero_extend_check_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_subreg.c:743` to `:806`, `arsh_31_and`, `arsh_63_and`,
/// `arsh_31_or` and `arsh_63_or`, the shift-and-mask the compiler emits in
/// cilium's `bpf_wiregard.o`: an arithmetic shift by 31 (or 63) answers 0 or
/// -1, the mask `& -134` answers 0 or -134 and the mask `| 134` answers -1
/// or 134, so the division by the immediate zero stands on a dead path.
/// `__success __success_unpriv __retval(0)`: the kernel loads each program
/// for both loaders.
///
/// The unprivileged loader reads as `arsh_31_and_unprivileged`,
/// `arsh_63_and_unprivileged`, `arsh_31_or_unprivileged` and
/// `arsh_63_or_unprivileged`: the kernel loads the programs for it.
const _: () = {
    #[inline(never)]
    fn arsh_31_and(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        let r0 = u64::from(random);
        let mut r2 = u64::from(low32(r0));
        r2 = u64::from((low32(r2).cast_signed() >> 31).cast_unsigned());
        r2 = u64::from(low32(r2) & (-134_i32).cast_unsigned());
        if low32(r2).cast_signed() > -1 {
            return u64::from(0_u32);
        }
        if low32(r2) != (-136_i32).cast_unsigned() {
            return u64::from(0_u32);
        }
        ended()
    }

    #[inline(never)]
    fn arsh_31_and_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        unprivileged();
        let r0 = u64::from(random);
        let mut r2 = u64::from(low32(r0));
        r2 = u64::from((low32(r2).cast_signed() >> 31).cast_unsigned());
        r2 = u64::from(low32(r2) & (-134_i32).cast_unsigned());
        if low32(r2).cast_signed() > -1 {
            return u64::from(0_u32);
        }
        if low32(r2) != (-136_i32).cast_unsigned() {
            return u64::from(0_u32);
        }
        ended()
    }

    #[inline(never)]
    fn arsh_63_and(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r0 = random;
        let mut r2 = r0;
        r2 <<= 32;
        r2 = (r2.cast_signed() >> 63).cast_unsigned();
        r2 &= (-134_i64).cast_unsigned();
        if r2.cast_signed() > -1 {
            return 0;
        }
        if r2 != (-136_i64).cast_unsigned() {
            return 0;
        }
        ended()
    }

    #[inline(never)]
    fn arsh_63_and_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r0 = random;
        let mut r2 = r0;
        r2 <<= 32;
        r2 = (r2.cast_signed() >> 63).cast_unsigned();
        r2 &= (-134_i64).cast_unsigned();
        if r2.cast_signed() > -1 {
            return 0;
        }
        if r2 != (-136_i64).cast_unsigned() {
            return 0;
        }
        ended()
    }

    #[inline(never)]
    fn arsh_31_or(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        let r0 = u64::from(random);
        let mut r2 = u64::from(low32(r0));
        r2 = u64::from((low32(r2).cast_signed() >> 31).cast_unsigned());
        r2 = u64::from(low32(r2) | 134);
        if low32(r2).cast_signed() > -1 {
            return u64::from(0_u32);
        }
        if low32(r2) == (-1_i32).cast_unsigned() {
            return u64::from(0_u32);
        }
        ended()
    }

    #[inline(never)]
    fn arsh_31_or_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        unprivileged();
        let r0 = u64::from(random);
        let mut r2 = u64::from(low32(r0));
        r2 = u64::from((low32(r2).cast_signed() >> 31).cast_unsigned());
        r2 = u64::from(low32(r2) | 134);
        if low32(r2).cast_signed() > -1 {
            return u64::from(0_u32);
        }
        if low32(r2) == (-1_i32).cast_unsigned() {
            return u64::from(0_u32);
        }
        ended()
    }

    #[inline(never)]
    fn arsh_63_or(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r0 = random;
        let mut r2 = r0;
        r2 <<= 32;
        r2 = (r2.cast_signed() >> 63).cast_unsigned();
        r2 |= 134;
        if r2.cast_signed() > -1 {
            return 0;
        }
        if r2 == (-1_i64).cast_unsigned() {
            return 0;
        }
        ended()
    }

    #[inline(never)]
    fn arsh_63_or_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r0 = random;
        let mut r2 = r0;
        r2 <<= 32;
        r2 = (r2.cast_signed() >> 63).cast_unsigned();
        r2 |= 134;
        if r2.cast_signed() > -1 {
            return 0;
        }
        if r2 == (-1_i64).cast_unsigned() {
            return 0;
        }
        ended()
    }

    holds!(
        arsh_31_and,
        arsh_31_and_unprivileged,
        arsh_63_and,
        arsh_63_and_unprivileged,
        arsh_31_or,
        arsh_31_or_unprivileged,
        arsh_63_or,
        arsh_63_or_unprivileged,
        => [LinuxSafe, XDP]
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
    fn arsh32_imm1_value(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 42;
        let mut r1 = (-2147483648_i64).cast_unsigned();
        r1 = u64::from((low32(r1).cast_signed() >> 1).cast_unsigned());
        let r2: u64 = 0xC0000000;
        if r1 != r2 {
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn lsh32_reg0_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r6: u64 = 1;
        let mut r0 = random;
        let mut r1: u64 = 0x1000000000;
        r0 |= r1;
        r1 = u64::from(0_u32);
        r0 = u64::from(low32(r0).wrapping_shl(low32(r1)));
        r0 >>= 32;
        if r0 != 0 {
            return ended();
        }
        r6
    }

    #[inline(never)]
    fn rsh32_reg0_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r6: u64 = 1;
        let mut r0 = random;
        let mut r1: u64 = 0x1000000000;
        r0 |= r1;
        r1 = u64::from(0_u32);
        r0 = u64::from(low32(r0).wrapping_shr(low32(r1)));
        r0 >>= 32;
        if r0 != 0 {
            return ended();
        }
        r6
    }

    #[inline(never)]
    fn arsh32_reg0_zero_extend_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r6: u64 = 1;
        let mut r0 = random;
        let mut r1: u64 = 0x1000000000;
        r0 |= r1;
        r1 = u64::from(0_u32);
        r0 = u64::from(
            low32(r0)
                .cast_signed()
                .wrapping_shr(low32(r1))
                .cast_unsigned(),
        );
        r0 >>= 32;
        if r0 != 0 {
            return ended();
        }
        r6
    }

    #[inline(never)]
    fn lsh32_imm31_value(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 42;
        let mut r1: u64 = 1;
        r1 = u64::from(low32(r1) << 31);
        let r2: u64 = 0x80000000;
        if r1 != r2 {
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn rsh32_imm31_value(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 42;
        let mut r1 = (-2147483648_i64).cast_unsigned();
        r1 = u64::from(low32(r1) >> 31);
        if r1 != 1 {
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn arsh32_imm31_value(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 42;
        let mut r1 = (-2147483648_i64).cast_unsigned();
        r1 = u64::from((low32(r1).cast_signed() >> 31).cast_unsigned());
        let r2: u64 = 0xFFFFFFFF;
        if r1 != r2 {
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn lsh32_unknown_precise_bounds(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        let r6: u64 = 1;
        let mut r0 = u64::from(random);
        r0 = u64::from(low32(r0) & 3);
        r0 = u64::from(low32(r0) << 1);
        if low32(r0) >= 7 {
            return ended();
        }
        r6
    }

    #[inline(never)]
    fn rsh32_unknown_bounds(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        let r6: u64 = 1;
        let mut r0 = u64::from(random);
        r0 = u64::from(low32(r0) >> 28);
        if low32(r0) >= 16 {
            return ended();
        }
        r6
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
        rsh32_unknown_bounds,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_reg_equal.c:7`, `subreg_equality_1` ("check w reg equal
/// if r reg upper32 bits 0"): `r2` loads 4 bytes, so its upper half holds
/// zero, `w3 = w2` links `r3` to `r2`, and `w2 < 9` bounds `r3` too; the
/// read of `r1`, which the helper call leaves unwritten, stands on a dead
/// path. `__success`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn subreg_equality_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        time: u64,
    ) -> u64 {
        let r0 = time;
        let slot = r0;
        let r2 = u64::from(low32(slot));
        let r3 = u64::from(low32(r2));
        if low32(r2) >= 9 {
            return r0;
        }
        if r3 >= 9 {
            return ended();
        }
        r0
    }

    holds!(subreg_equality_1 => [LinuxSafe, XDP]);
};

/// `progs/verifier_reg_equal.c:33`, `subreg_equality_2` ("check w reg not
/// equal if r reg upper32 bits not 0"): `r2` holds a full random number, so
/// `w3 = w2` gives `r3` a value of its own, `w2 < 9` leaves `r3` unbounded,
/// and the walk reaches the read of `r1`, which the helper call leaves
/// unwritten. `__failure __msg("R1 !read_ok")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn subreg_equality_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        time: u64,
    ) -> u64 {
        let r0 = time;
        let r2 = r0;
        let r3 = u64::from(low32(r2));
        if low32(r2) >= 9 {
            return r0;
        }
        if r3 >= 9 {
            return ended();
        }
        r0
    }

    breaks!(subreg_equality_2 => [LinuxSafe, XDP]);
};

/// `progs/verifier_zext.c:26`, `zext_lost_across_checkpoint`: one branch
/// writes `r6 = 32` and the other `w6 = 32`, and the kernel keeps the zero
/// extension of the 32-bit write across the pruning checkpoint, so `r0 =
/// r6; r0 >>= 32` answers 0 on both paths. `__flag(BPF_F_TEST_STATE_FREQ)
/// __flag(BPF_F_TEST_RND_HI32) __success __retval(0)`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn zext_lost_across_checkpoint(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        time: u64,
    ) -> u64 {
        let r8 = time;
        let _r6: u64 = 0xdeadbeefcafebabe;
        let r6 = if r8 != 0 { u64::from(32_u32) } else { 32 };
        let mut r0 = r6;
        r0 >>= 32;
        r0
    }

    holds!(zext_lost_across_checkpoint => [LinuxSafe, XDP]);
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
    fn zext_alu32_hi_used(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        let r1 = u64::from(low32(r0));
        r0 = r1;
        r0
    }

    #[inline(never)]
    fn no_zext_alu32_hi_unused(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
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
    fn no_zext_mov64(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        let r1 = r0;
        r0 = r1;
        r0
    }

    #[inline(never)]
    fn zext_narrow_load_hi_used(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        let slot = r0;
        let r1 = u64::from(low32(slot));
        r0 = r1;
        r0
    }

    #[inline(never)]
    fn zext_atomic_fetch32_hi_used(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r1: u64 = 0;
        let slot = AtomicU32::new(low32(r1));
        r1 = u64::from(1_u32);
        r1 = u64::from(slot.fetch_add(low32(r1), SeqCst));
        r1
    }

    #[inline(never)]
    fn zext_cmpxchg32_hi_used(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn zext_cfg_hi_used_one_branch(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r0 = random;
        let r6 = u64::from(32_u32);
        if r0 == 0 {
            return 0;
        }
        r6
    }

    #[inline(never)]
    fn no_zext_other_reg_hi_used(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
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
        no_zext_other_reg_hi_used,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_zext.c:194`, `zext_ld_abs_hi_used`: the legacy packet
/// load `r0 = *(u8 *)skb[0]` writes a byte the kernel zero-extends
/// (`__msg("r0 = *(u8 *)skb[0]{{.*}}; zext")`). `__success __log_level(2)`:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn zext_ld_abs_hi_used(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let Some(&byte) = packet.first() else {
            return 0;
        };
        let mut r0 = u64::from(byte);
        let r7 = r0;
        r0 = r7;
        r0
    }

    pending!(zext_ld_abs_hi_used => [LinuxSafe, XDP]);
};

/// `progs/verifier_zext.c:209`, `helper_param_read_as_64bit`: the size
/// argument `w2 = 1` of `bpf_trace_printk` reads as a full register, so the
/// kernel zero-extends it (`__msg("w2 = 1{{ +}}; zext")`), and the format
/// points at the unwritten frame slot `r10 - 8`, which the privileged
/// loader reads. `__success __log_level(2)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn helper_param_read_as_64bit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(8);
        let r1 = r10.wrapping_offset(-8);
        let r2 = u64::from(1_u32);
        bpf_trace_printk(r1, u64::from(low32(r2)));
        0
    }

    holds!(helper_param_read_as_64bit => [LinuxSafe, XDP]);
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
    fn subprog_param_read_as_64bit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        let r0 = u64::from(random);
        let r1 = u64::from(low32(r0));
        let _ = subprog_reads_arg_as_64bit(r1);
        0
    }

    holds!(subprog_param_read_as_64bit => [LinuxSafe, XDP]);
};

/// `progs/verifier_zext.c:252`, `kfunc_param_read_per_btf`: the kfunc
/// `bpf_kfunc_call_test4(signed char a, short b, int c, long d)` reads
/// each argument per its type, and the kernel zero-extends the four 32-bit
/// writes (`__msg("w1 = 1{{ +}}; zext")` to `__msg("w4 = 1{{ +}}; zext")`).
/// `SEC("tc") __success __log_level(2)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn kfunc_param_read_per_btf(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let r1 = u64::from(1_u32);
        let r2 = u64::from(1_u32);
        let r3 = u64::from(1_u32);
        let r4 = u64::from(1_u32);
        bpf_kfunc_call_test4(
            i64::from(low8(r1).cast_signed()).cast_unsigned(),
            i64::from(low16(r2).cast_signed()).cast_unsigned(),
            i64::from(low32(r3).cast_signed()).cast_unsigned(),
            r4,
        );
        0
    }

    holds!(kfunc_param_read_per_btf => [LinuxSafe, XDP]);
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
    fn alu32_and_32bit_conditional(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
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
    fn alu32_and_64bit_conditional(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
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
    fn alu64_and_conditionals(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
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
        alu64_and_conditionals,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_zext.c:388`, `probe_mem`: `bpf_rdonly_cast(0, 0)`
/// answers untrusted read-only memory, the four loads through it translate
/// to probe loads, and the kernel keeps the zero extension of the 4, 2 and
/// 1 byte loads (`__arch_s390x`, `__xlated("4: r2 = *(u32 *)(r0 +0)")`,
/// `__xlated("5: w2 = w2")` and its siblings). `__success
/// __log_level(2)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn probe_mem(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0 = bpf_rdonly_cast(core::ptr::null(), 0);
        // SAFETY: the four loads read the untrusted memory the kfunc
        // answers, each a probe load the kernel translates.
        let (r1, r2, r3, r4) = unsafe {
            (
                r0.cast::<u64>().read_unaligned(),
                u64::from(r0.cast::<u32>().read_unaligned()),
                u64::from(r0.cast::<u16>().read_unaligned()),
                u64::from(r0.read()),
            )
        };
        r1.wrapping_add(r2).wrapping_add(r3).wrapping_add(r4)
    }

    pending!(probe_mem => [LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:4496`, the `INTERNAL` program of `tests[]` whose description
/// opens with `MOV`, which `test_bpf` loads through `bpf_prog_select_runtime`
/// with `bpf_check` uncalled:
///
/// - `:4496`, "MOV REG32" (`{ { 0, 65278 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn mov_reg32(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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

    holds!(mov_reg32 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:5013` to `:5024`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_MOV_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5013`, "ALU_MOV_X: dst = 2" (`{ { 0, 2 } }`): the kernel and uBPF load
///   it.
/// - `:5024`, "ALU_MOV_X: dst = 4294967295" (`{ { 0, 0xffffffff } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_mov_x_dst_2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r1 = u64::from(2_u32);
        let r0 = u64::from(low32(r1));
        r0
    }

    #[inline(never)]
    fn alu_mov_x_dst_4294967295(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = u64::from(0xffffffff_u32);
        let r0 = u64::from(low32(r1));
        r0
    }

    holds!(
        alu_mov_x_dst_2,
        alu_mov_x_dst_4294967295,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5058` to `:5125`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_MOV_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5058`, "ALU_MOV_K: dst = 2" (`{ { 0, 2 } }`): the kernel and uBPF load
///   it.
/// - `:5068`, "ALU_MOV_K: dst = 4294967295" (`{ { 0, 0xffffffff } }`): the
///   kernel and uBPF load it.
/// - `:5078`, "ALU_MOV_K: 0x0000ffffffff0000 = 0x00000000ffffffff" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:5094`, "ALU_MOV_K: small negative" (`{ { 0, -123 } }`): the kernel and
///   uBPF load it.
/// - `:5104`, "ALU_MOV_K: small negative zero extension" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
/// - `:5115`, "ALU_MOV_K: large negative" (`{ { 0, -123456789 } }`): the kernel
///   and uBPF load it.
/// - `:5125`, "ALU_MOV_K: large negative zero extension" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_mov_k_dst_2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0 = u64::from(2_u32);
        r0
    }

    #[inline(never)]
    fn alu_mov_k_dst_4294967295(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0xffffffff_u32);
        r0
    }

    #[inline(never)]
    fn alu_mov_k_0x0000ffffffff0000_0x00000000ffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu_mov_k_small_negative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0xffffff85_u32);
        r0
    }

    #[inline(never)]
    fn alu_mov_k_small_negative_zero_extension(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0xffffff85_u32);
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu_mov_k_large_negative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0xf8a432eb_u32);
        r0
    }

    #[inline(never)]
    fn alu_mov_k_large_negative_zero_extension(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu_mov_k_large_negative_zero_extension,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5313` to `:5337`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_ADD_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5313`, "ALU_ADD_X: 1 + 2 = 3" (`{ { 0, 3 } }`): the kernel and uBPF load
///   it.
/// - `:5325`, "ALU_ADD_X: 1 + 4294967294 = 4294967295" (`{ { 0, 0xffffffff }
///   }`): the kernel and uBPF load it.
/// - `:5337`, "ALU_ADD_X: 2 + 4294967294 = 0" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_add_x_1_2_3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(2_u32);
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_add_x_1_4294967294_4294967295(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(0xfffffffe_u32);
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_add_x_2_4294967294_0(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu_add_x_2_4294967294_0,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5395` to `:5491`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_ADD_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5395`, "ALU_ADD_K: 1 + 2 = 3" (`{ { 0, 3 } }`): the kernel and uBPF load
///   it.
/// - `:5406`, "ALU_ADD_K: 3 + 0 = 3" (`{ { 0, 3 } }`): the kernel and uBPF load
///   it.
/// - `:5417`, "ALU_ADD_K: 1 + 4294967294 = 4294967295" (`{ { 0, 0xffffffff }
///   }`): the kernel and uBPF load it.
/// - `:5428`, "ALU_ADD_K: 4294967294 + 2 = 0" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
/// - `:5443`, "ALU_ADD_K: 0 + (-1) = 0x00000000ffffffff" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:5459`, "ALU_ADD_K: 0 + 0xffff = 0xffff" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
/// - `:5475`, "ALU_ADD_K: 0 + 0x7fffffff = 0x7fffffff" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:5491`, "ALU_ADD_K: 0 + 0x80000000 = 0x80000000" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_add_k_1_2_3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 1;
        let r0 = u64::from(low32(r0).wrapping_add(2));
        r0
    }

    #[inline(never)]
    fn alu_add_k_3_0_3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 3;
        let r0 = u64::from(low32(r0).wrapping_add(0));
        r0
    }

    #[inline(never)]
    fn alu_add_k_1_4294967294_4294967295(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r0 = u64::from(low32(r0).wrapping_add(0xfffffffe));
        r0
    }

    #[inline(never)]
    fn alu_add_k_4294967294_2_0(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu_add_k_0_1_0x00000000ffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu_add_k_0_0xffff_0xffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu_add_k_0_0x7fffffff_0x7fffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu_add_k_0_0x80000000_0x80000000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu_add_k_0_0x80000000_0x80000000,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5507` to `:5663`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_ADD_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5507`, "ALU_ADD_K: 0 + 0x80008000 = 0x80008000" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:5663`, "ALU_ADD_K: 0 + 0x80008000 = 0xffffffff80008000" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_add_k_0_0x80008000_0x80008000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn alu_add_k_0_0x80008000_0xffffffff80008000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu_add_k_0_0x80008000_0xffffffff80008000,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5680` to `:5692`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_SUB_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5680`, "ALU_SUB_X: 3 - 1 = 2" (`{ { 0, 2 } }`): the kernel and uBPF load
///   it.
/// - `:5692`, "ALU_SUB_X: 4294967295 - 4294967294 = 1" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_sub_x_3_1_2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 3;
        let r1 = u64::from(1_u32);
        let r0 = u64::from(low32(r0).wrapping_sub(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_sub_x_4294967295_4294967294_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xffffffff;
        let r1 = u64::from(0xfffffffe_u32);
        let r0 = u64::from(low32(r0).wrapping_sub(low32(r1)));
        r0
    }

    holds!(
        alu_sub_x_3_1_2,
        alu_sub_x_4294967295_4294967294_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5729` to `:5751`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_SUB_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5729`, "ALU_SUB_K: 3 - 1 = 2" (`{ { 0, 2 } }`): the kernel and uBPF load
///   it.
/// - `:5740`, "ALU_SUB_K: 3 - 0 = 3" (`{ { 0, 3 } }`): the kernel and uBPF load
///   it.
/// - `:5751`, "ALU_SUB_K: 4294967295 - 4294967294 = 1" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_sub_k_3_1_2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 3;
        let r0 = u64::from(low32(r0).wrapping_sub(1));
        r0
    }

    #[inline(never)]
    fn alu_sub_k_3_0_3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 3;
        let r0 = u64::from(low32(r0).wrapping_sub(0));
        r0
    }

    #[inline(never)]
    fn alu_sub_k_4294967295_4294967294_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xffffffff;
        let r0 = u64::from(low32(r0).wrapping_sub(0xfffffffe));
        r0
    }

    holds!(
        alu_sub_k_3_1_2,
        alu_sub_k_3_0_3,
        alu_sub_k_4294967295_4294967294_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5807` to `:5831`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_MUL_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5807`, "ALU_MUL_X: 2 * 3 = 6" (`{ { 0, 6 } }`): the kernel and uBPF load
///   it.
/// - `:5819`, "ALU_MUL_X: 2 * 0x7FFFFFF8 = 0xFFFFFFF0" (`{ { 0, 0xfffffff0 }
///   }`): the kernel and uBPF load it.
/// - `:5831`, "ALU_MUL_X: -1 * -1 = 1" (`{ { 0, 1 } }`): the kernel and uBPF
///   load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_mul_x_2_3_6(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 2;
        let r1 = u64::from(3_u32);
        let r0 = u64::from(low32(r0).wrapping_mul(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_mul_x_2_0x7ffffff8_0xfffffff0(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 2;
        let r1 = u64::from(0x7ffffff8_u32);
        let r0 = u64::from(low32(r0).wrapping_mul(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_mul_x_1_1_1(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 0xffffffffffffffff;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = u64::from(low32(r0).wrapping_mul(low32(r1)));
        r0
    }

    holds!(
        alu_mul_x_2_3_6,
        alu_mul_x_2_0x7ffffff8_0xfffffff0,
        alu_mul_x_1_1_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5893` to `:5926`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_MUL_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5893`, "ALU_MUL_K: 2 * 3 = 6" (`{ { 0, 6 } }`): the kernel and uBPF load
///   it.
/// - `:5904`, "ALU_MUL_K: 3 * 1 = 3" (`{ { 0, 3 } }`): the kernel and uBPF load
///   it.
/// - `:5915`, "ALU_MUL_K: 2 * 0x7FFFFFF8 = 0xFFFFFFF0" (`{ { 0, 0xfffffff0 }
///   }`): the kernel and uBPF load it.
/// - `:5926`, "ALU_MUL_K: 1 * (-1) = 0x00000000ffffffff" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_mul_k_2_3_6(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 2;
        let r0 = u64::from(low32(r0).wrapping_mul(3));
        r0
    }

    #[inline(never)]
    fn alu_mul_k_3_1_3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 3;
        let r0 = u64::from(low32(r0).wrapping_mul(1));
        r0
    }

    #[inline(never)]
    fn alu_mul_k_2_0x7ffffff8_0xfffffff0(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 2;
        let r0 = u64::from(low32(r0).wrapping_mul(0x7ffffff8));
        r0
    }

    #[inline(never)]
    fn alu_mul_k_1_1_0x00000000ffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu_mul_k_1_1_0x00000000ffffffff,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:6407` to `:6419`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_AND_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:6407`, "ALU_AND_X: 3 & 2 = 2" (`{ { 0, 2 } }`): the kernel and uBPF load
///   it.
/// - `:6419`, "ALU_AND_X: 0xffffffff & 0xffffffff = 0xffffffff" (`{ { 0,
///   0xffffffff } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_and_x_3_2_2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 3;
        let r1 = u64::from(2_u32);
        let r0 = u64::from(low32(r0) & low32(r1));
        r0
    }

    #[inline(never)]
    fn alu_and_x_0xffffffff_0xffffffff_0xffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xffffffff;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = u64::from(low32(r0) & low32(r1));
        r0
    }

    holds!(
        alu_and_x_3_2_2,
        alu_and_x_0xffffffff_0xffffffff_0xffffffff,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:6456` to `:6500`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_AND_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:6456`, "ALU_AND_K: 3 & 2 = 2" (`{ { 0, 2 } }`): the kernel and uBPF load
///   it.
/// - `:6467`, "ALU_AND_K: 0xffffffff & 0xffffffff = 0xffffffff" (`{ { 0,
///   0xffffffff } }`): the kernel and uBPF load it.
/// - `:6478`, "ALU_AND_K: Small immediate" (`{ { 0, 4 } }`): the kernel and
///   uBPF load it.
/// - `:6489`, "ALU_AND_K: Large immediate" (`{ { 0, 0xa1b2c3d4 } }`): the
///   kernel and uBPF load it.
/// - `:6500`, "ALU_AND_K: Zero extension" (`{ { 0, 1 } }`): the kernel and uBPF
///   load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_and_k_3_2_2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 3;
        let r0 = u64::from(low32(r0) & 2);
        r0
    }

    #[inline(never)]
    fn alu_and_k_0xffffffff_0xffffffff_0xffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xffffffff;
        let r0 = u64::from(low32(r0) & 0xffffffff);
        r0
    }

    #[inline(never)]
    fn alu_and_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0x1020304_u32);
        let r0 = u64::from(low32(r0) & 15);
        r0
    }

    #[inline(never)]
    fn alu_and_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0xf1f2f3f4_u32);
        let r0 = u64::from(low32(r0) & 0xafbfcfdf);
        r0
    }

    #[inline(never)]
    fn alu_and_k_zero_extension(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu_and_k_zero_extension,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:6619` to `:6631`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_OR_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:6619`, "ALU_OR_X: 1 | 2 = 3" (`{ { 0, 3 } }`): the kernel and uBPF load
///   it.
/// - `:6631`, "ALU_OR_X: 0x0 | 0xffffffff = 0xffffffff" (`{ { 0, 0xffffffff }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_or_x_1_2_3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(2_u32);
        let r0 = u64::from(low32(r0) | low32(r1));
        r0
    }

    #[inline(never)]
    fn alu_or_x_0x0_0xffffffff_0xffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = u64::from(low32(r0) | low32(r1));
        r0
    }

    holds!(
        alu_or_x_1_2_3,
        alu_or_x_0x0_0xffffffff_0xffffffff,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:6668` to `:6712`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_OR_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:6668`, "ALU_OR_K: 1 | 2 = 3" (`{ { 0, 3 } }`): the kernel and uBPF load
///   it.
/// - `:6679`, "ALU_OR_K: 0 & 0xffffffff = 0xffffffff" (`{ { 0, 0xffffffff }
///   }`): the kernel and uBPF load it.
/// - `:6690`, "ALU_OR_K: Small immediate" (`{ { 0, 0x1020305 } }`): the kernel
///   and uBPF load it.
/// - `:6701`, "ALU_OR_K: Large immediate" (`{ { 0, 0xa1b2c3d4 } }`): the kernel
///   and uBPF load it.
/// - `:6712`, "ALU_OR_K: Zero extension" (`{ { 0, 1 } }`): the kernel and uBPF
///   load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_or_k_1_2_3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 1;
        let r0 = u64::from(low32(r0) | 2);
        r0
    }

    #[inline(never)]
    fn alu_or_k_0_0xffffffff_0xffffffff(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        let r0 = u64::from(low32(r0) | 0xffffffff);
        r0
    }

    #[inline(never)]
    fn alu_or_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0x1020304_u32);
        let r0 = u64::from(low32(r0) | 1);
        r0
    }

    #[inline(never)]
    fn alu_or_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0x1020304_u32);
        let r0 = u64::from(low32(r0) | 0xa0b0c0d0);
        r0
    }

    #[inline(never)]
    fn alu_or_k_zero_extension(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu_or_k_zero_extension,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:6831` to `:6843`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_XOR_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:6831`, "ALU_XOR_X: 5 ^ 6 = 3" (`{ { 0, 3 } }`): the kernel and uBPF load
///   it.
/// - `:6843`, "ALU_XOR_X: 0x1 ^ 0xffffffff = 0xfffffffe" (`{ { 0, 0xfffffffe }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_xor_x_5_6_3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 5;
        let r1 = u64::from(6_u32);
        let r0 = u64::from(low32(r0) ^ low32(r1));
        r0
    }

    #[inline(never)]
    fn alu_xor_x_0x1_0xffffffff_0xfffffffe(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(0xffffffff_u32);
        let r0 = u64::from(low32(r0) ^ low32(r1));
        r0
    }

    holds!(
        alu_xor_x_5_6_3,
        alu_xor_x_0x1_0xffffffff_0xfffffffe,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:6880` to `:6924`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_XOR_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:6880`, "ALU_XOR_K: 5 ^ 6 = 3" (`{ { 0, 3 } }`): the kernel and uBPF load
///   it.
/// - `:6891`, "ALU_XOR_K: 1 ^ 0xffffffff = 0xfffffffe" (`{ { 0, 0xfffffffe }
///   }`): the kernel and uBPF load it.
/// - `:6902`, "ALU_XOR_K: Small immediate" (`{ { 0, 0x102030b } }`): the kernel
///   and uBPF load it.
/// - `:6913`, "ALU_XOR_K: Large immediate" (`{ { 0, 0x5e4d3c2b } }`): the
///   kernel and uBPF load it.
/// - `:6924`, "ALU_XOR_K: Zero extension" (`{ { 0, 1 } }`): the kernel and uBPF
///   load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_xor_k_5_6_3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 5;
        let r0 = u64::from(low32(r0) ^ 6);
        r0
    }

    #[inline(never)]
    fn alu_xor_k_1_0xffffffff_0xfffffffe(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r0 = u64::from(low32(r0) ^ 0xffffffff);
        r0
    }

    #[inline(never)]
    fn alu_xor_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0x1020304_u32);
        let r0 = u64::from(low32(r0) ^ 15);
        r0
    }

    #[inline(never)]
    fn alu_xor_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0xf1f2f3f4_u32);
        let r0 = u64::from(low32(r0) ^ 0xafbfcfdf);
        r0
    }

    #[inline(never)]
    fn alu_xor_k_zero_extension(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu_xor_k_zero_extension,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7043` to `:7067`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_LSH_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7043`, "ALU_LSH_X: 1 << 1 = 2" (`{ { 0, 2 } }`): the kernel and uBPF
///   load it.
/// - `:7055`, "ALU_LSH_X: 1 << 31 = 0x80000000" (`{ { 0, 0x80000000 } }`): the
///   kernel and uBPF load it.
/// - `:7067`, "ALU_LSH_X: 0x12345678 << 12 = 0x45678000" (`{ { 0, 0x45678000 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_lsh_x_1_1_2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(1_u32);
        let r0 = u64::from(low32(r0).wrapping_shl(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_lsh_x_1_31_0x80000000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r1 = u64::from(31_u32);
        let r0 = u64::from(low32(r0).wrapping_shl(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_lsh_x_0x12345678_12_0x45678000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0x12345678_u32);
        let r1 = u64::from(12_u32);
        let r0 = u64::from(low32(r0).wrapping_shl(low32(r1)));
        r0
    }

    holds!(
        alu_lsh_x_1_1_2,
        alu_lsh_x_1_31_0x80000000,
        alu_lsh_x_0x12345678_12_0x45678000,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7204` to `:7237`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_LSH_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7204`, "ALU_LSH_K: 1 << 1 = 2" (`{ { 0, 2 } }`): the kernel and uBPF
///   load it.
/// - `:7215`, "ALU_LSH_K: 1 << 31 = 0x80000000" (`{ { 0, 0x80000000 } }`): the
///   kernel and uBPF load it.
/// - `:7226`, "ALU_LSH_K: 0x12345678 << 12 = 0x45678000" (`{ { 0, 0x45678000 }
///   }`): the kernel and uBPF load it.
/// - `:7237`, "ALU_LSH_K: 0x12345678 << 0 = 0x12345678" (`{ { 0, 0x12345678 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_lsh_k_1_1_2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 1;
        let r0 = u64::from(low32(r0) << 1);
        r0
    }

    #[inline(never)]
    fn alu_lsh_k_1_31_0x80000000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        let r0 = u64::from(low32(r0) << 31);
        r0
    }

    #[inline(never)]
    fn alu_lsh_k_0x12345678_12_0x45678000(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0x12345678_u32);
        let r0 = u64::from(low32(r0) << 12);
        r0
    }

    #[inline(never)]
    fn alu_lsh_k_0x12345678_0_0x12345678(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0x12345678_u32);
        let r0 = u64::from(low32(r0) << 0);
        r0
    }

    holds!(
        alu_lsh_k_1_1_2,
        alu_lsh_k_1_31_0x80000000,
        alu_lsh_k_0x12345678_12_0x45678000,
        alu_lsh_k_0x12345678_0_0x12345678,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7351` to `:7375`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_RSH_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7351`, "ALU_RSH_X: 2 >> 1 = 1" (`{ { 0, 1 } }`): the kernel and uBPF
///   load it.
/// - `:7363`, "ALU_RSH_X: 0x80000000 >> 31 = 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
/// - `:7375`, "ALU_RSH_X: 0x12345678 >> 20 = 0x123" (`{ { 0, 291 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_rsh_x_2_1_1(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 2;
        let r1 = u64::from(1_u32);
        let r0 = u64::from(low32(r0).wrapping_shr(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_rsh_x_0x80000000_31_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x80000000;
        let r1 = u64::from(31_u32);
        let r0 = u64::from(low32(r0).wrapping_shr(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_rsh_x_0x12345678_20_0x123(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0x12345678_u32);
        let r1 = u64::from(20_u32);
        let r0 = u64::from(low32(r0).wrapping_shr(low32(r1)));
        r0
    }

    holds!(
        alu_rsh_x_2_1_1,
        alu_rsh_x_0x80000000_31_1,
        alu_rsh_x_0x12345678_20_0x123,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7512` to `:7545`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_RSH_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7512`, "ALU_RSH_K: 2 >> 1 = 1" (`{ { 0, 1 } }`): the kernel and uBPF
///   load it.
/// - `:7523`, "ALU_RSH_K: 0x80000000 >> 31 = 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
/// - `:7534`, "ALU_RSH_K: 0x12345678 >> 20 = 0x123" (`{ { 0, 291 } }`): the
///   kernel and uBPF load it.
/// - `:7545`, "ALU_RSH_K: 0x12345678 >> 0 = 0x12345678" (`{ { 0, 0x12345678 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_rsh_k_2_1_1(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 2;
        let r0 = u64::from(low32(r0) >> 1);
        r0
    }

    #[inline(never)]
    fn alu_rsh_k_0x80000000_31_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x80000000;
        let r0 = u64::from(low32(r0) >> 31);
        r0
    }

    #[inline(never)]
    fn alu_rsh_k_0x12345678_20_0x123(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0x12345678_u32);
        let r0 = u64::from(low32(r0) >> 20);
        r0
    }

    #[inline(never)]
    fn alu_rsh_k_0x12345678_0_0x12345678(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0x12345678_u32);
        let r0 = u64::from(low32(r0) >> 0);
        r0
    }

    holds!(
        alu_rsh_k_2_1_1,
        alu_rsh_k_0x80000000_31_1,
        alu_rsh_k_0x12345678_20_0x123,
        alu_rsh_k_0x12345678_0_0x12345678,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7659`, the `INTERNAL` program of `tests[]` whose description
/// opens with `ALU32_ARSH_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7659`, "ALU32_ARSH_X: -1234 >> 7 = -10" (`{ { 0, -10 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_arsh_x_1234_7_10(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    holds!(alu32_arsh_x_1234_7_10 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:7784` to `:7795`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU32_ARSH_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7784`, "ALU32_ARSH_K: -1234 >> 7 = -10" (`{ { 0, -10 } }`): the kernel
///   and uBPF load it.
/// - `:7795`, "ALU32_ARSH_K: -1234 >> 0 = -1234" (`{ { 0, -1234 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_arsh_k_1234_7_10(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0xfffffb2e_u32);
        let r0 = u64::from((low32(r0).cast_signed() >> 7).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn alu32_arsh_k_1234_0_1234(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0xfffffb2e_u32);
        let r0 = u64::from((low32(r0).cast_signed() >> 0).cast_unsigned());
        r0
    }

    holds!(
        alu32_arsh_k_1234_7_10,
        alu32_arsh_k_1234_0_1234,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:7898` to `:7909`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_NEG`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7898`, "ALU_NEG: -(3) = -3" (`{ { 0, -3 } }`): the kernel and uBPF load
///   it.
/// - `:7909`, "ALU_NEG: -(-3) = 3" (`{ { 0, 3 } }`): the kernel and uBPF load
///   it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_neg_neg_3_neg_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(3_u32);
        let r0 = u64::from(low32(r0).wrapping_neg());
        r0
    }

    #[inline(never)]
    fn alu_neg_neg_neg_3_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0xfffffffd_u32);
        let r0 = u64::from(low32(r0).wrapping_neg());
        r0
    }

    holds!(
        alu_neg_neg_3_neg_3,
        alu_neg_neg_neg_3_3,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12086` to `:12087`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_IMM_AND`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12086`, "ALU32_IMM_AND to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12087`, "ALU32_IMM_AND to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_and_to_r8_no_clobbering(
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
    fn alu32_imm_and_to_r9_no_clobbering(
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
        alu32_imm_and_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12088` to `:12089`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_IMM_OR`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12088`, "ALU32_IMM_OR to R8: no clobbering" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
/// - `:12089`, "ALU32_IMM_OR to R9: no clobbering" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_or_to_r8_no_clobbering(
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
    fn alu32_imm_or_to_r9_no_clobbering(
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
        alu32_imm_or_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12090` to `:12091`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_IMM_XOR`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12090`, "ALU32_IMM_XOR to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12091`, "ALU32_IMM_XOR to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_xor_to_r8_no_clobbering(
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
    fn alu32_imm_xor_to_r9_no_clobbering(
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
        alu32_imm_xor_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12092` to `:12093`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_IMM_LSH`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12092`, "ALU32_IMM_LSH to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12093`, "ALU32_IMM_LSH to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_lsh_to_r8_no_clobbering(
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
    fn alu32_imm_lsh_to_r9_no_clobbering(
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
        alu32_imm_lsh_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12094` to `:12095`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_IMM_RSH`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12094`, "ALU32_IMM_RSH to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12095`, "ALU32_IMM_RSH to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_rsh_to_r8_no_clobbering(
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
    fn alu32_imm_rsh_to_r9_no_clobbering(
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
        alu32_imm_rsh_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12096` to `:12097`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_IMM_ARSH`, which `test_bpf` loads
/// through `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12096`, "ALU32_IMM_ARSH to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12097`, "ALU32_IMM_ARSH to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_arsh_to_r8_no_clobbering(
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
    fn alu32_imm_arsh_to_r9_no_clobbering(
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
        alu32_imm_arsh_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12098` to `:12099`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_IMM_ADD`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12098`, "ALU32_IMM_ADD to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12099`, "ALU32_IMM_ADD to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_add_to_r8_no_clobbering(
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
    fn alu32_imm_add_to_r9_no_clobbering(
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
        alu32_imm_add_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12100` to `:12101`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_IMM_SUB`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12100`, "ALU32_IMM_SUB to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12101`, "ALU32_IMM_SUB to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_sub_to_r8_no_clobbering(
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
    fn alu32_imm_sub_to_r9_no_clobbering(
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
        alu32_imm_sub_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12102` to `:12103`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_IMM_MUL`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12102`, "ALU32_IMM_MUL to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12103`, "ALU32_IMM_MUL to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_mul_to_r8_no_clobbering(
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
    fn alu32_imm_mul_to_r9_no_clobbering(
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
        alu32_imm_mul_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12104` to `:12105`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_IMM_DIV`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12104`, "ALU32_IMM_DIV to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12105`, "ALU32_IMM_DIV to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_div_to_r8_no_clobbering(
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
    fn alu32_imm_div_to_r9_no_clobbering(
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
        alu32_imm_div_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12106` to `:12107`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_IMM_MOD`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12106`, "ALU32_IMM_MOD to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12107`, "ALU32_IMM_MOD to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_imm_mod_to_r8_no_clobbering(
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
    fn alu32_imm_mod_to_r9_no_clobbering(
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
        alu32_imm_mod_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12132` to `:12133`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_REG_AND`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12132`, "ALU32_REG_AND to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12133`, "ALU32_REG_AND to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_and_to_r8_no_clobbering(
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
    fn alu32_reg_and_to_r9_no_clobbering(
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
        alu32_reg_and_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12134` to `:12135`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_REG_OR`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12134`, "ALU32_REG_OR to R8: no clobbering" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
/// - `:12135`, "ALU32_REG_OR to R9: no clobbering" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_or_to_r8_no_clobbering(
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
    fn alu32_reg_or_to_r9_no_clobbering(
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
        alu32_reg_or_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12136` to `:12137`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_REG_XOR`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12136`, "ALU32_REG_XOR to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12137`, "ALU32_REG_XOR to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_xor_to_r8_no_clobbering(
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
    fn alu32_reg_xor_to_r9_no_clobbering(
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
        alu32_reg_xor_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12138` to `:12139`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_REG_LSH`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12138`, "ALU32_REG_LSH to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12139`, "ALU32_REG_LSH to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_lsh_to_r8_no_clobbering(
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
    fn alu32_reg_lsh_to_r9_no_clobbering(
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
        alu32_reg_lsh_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12140` to `:12141`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_REG_RSH`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12140`, "ALU32_REG_RSH to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12141`, "ALU32_REG_RSH to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_rsh_to_r8_no_clobbering(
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
    fn alu32_reg_rsh_to_r9_no_clobbering(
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
        alu32_reg_rsh_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12142` to `:12143`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_REG_ARSH`, which `test_bpf` loads
/// through `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12142`, "ALU32_REG_ARSH to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12143`, "ALU32_REG_ARSH to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_arsh_to_r8_no_clobbering(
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
    fn alu32_reg_arsh_to_r9_no_clobbering(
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
        alu32_reg_arsh_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12144` to `:12145`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_REG_ADD`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12144`, "ALU32_REG_ADD to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12145`, "ALU32_REG_ADD to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_add_to_r8_no_clobbering(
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
    fn alu32_reg_add_to_r9_no_clobbering(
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
        alu32_reg_add_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12146` to `:12147`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_REG_SUB`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12146`, "ALU32_REG_SUB to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12147`, "ALU32_REG_SUB to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_sub_to_r8_no_clobbering(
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
    fn alu32_reg_sub_to_r9_no_clobbering(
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
        alu32_reg_sub_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12148` to `:12149`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_REG_MUL`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12148`, "ALU32_REG_MUL to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12149`, "ALU32_REG_MUL to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_mul_to_r8_no_clobbering(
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
    fn alu32_reg_mul_to_r9_no_clobbering(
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
        alu32_reg_mul_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12150` to `:12151`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_REG_DIV`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12150`, "ALU32_REG_DIV to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12151`, "ALU32_REG_DIV to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_div_to_r8_no_clobbering(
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
    fn alu32_reg_div_to_r9_no_clobbering(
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
        alu32_reg_div_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12152` to `:12153`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `ALU32_REG_MOD`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12152`, "ALU32_REG_MOD to R8: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12153`, "ALU32_REG_MOD to R9: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_reg_mod_to_r8_no_clobbering(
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
    fn alu32_reg_mod_to_r9_no_clobbering(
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
        alu32_reg_mod_to_r9_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12233`, the `INTERNAL` program of `tests[]` whose
/// description opens with `ALU32_MOV_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12233`, "ALU32_MOV_X: src preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_mov_x_src_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    holds!(alu32_mov_x_src_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12234`, the `INTERNAL` program of `tests[]` whose
/// description opens with `ALU32_AND_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12234`, "ALU32_AND_X: src preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_and_x_src_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    holds!(alu32_and_x_src_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12235`, the `INTERNAL` program of `tests[]` whose
/// description opens with `ALU32_OR_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12235`, "ALU32_OR_X: src preserved in zext" (`{ { 0, 0 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_or_x_src_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    holds!(alu32_or_x_src_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12236`, the `INTERNAL` program of `tests[]` whose
/// description opens with `ALU32_XOR_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12236`, "ALU32_XOR_X: src preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_xor_x_src_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    holds!(alu32_xor_x_src_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12237`, the `INTERNAL` program of `tests[]` whose
/// description opens with `ALU32_ADD_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12237`, "ALU32_ADD_X: src preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_add_x_src_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    holds!(alu32_add_x_src_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12238`, the `INTERNAL` program of `tests[]` whose
/// description opens with `ALU32_SUB_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12238`, "ALU32_SUB_X: src preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_sub_x_src_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    holds!(alu32_sub_x_src_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12239`, the `INTERNAL` program of `tests[]` whose
/// description opens with `ALU32_MUL_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12239`, "ALU32_MUL_X: src preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu32_mul_x_src_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    holds!(alu32_mul_x_src_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12469` to `:12541`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_alu32_<op>_imm_regs` writes through
/// `__bpf_fill_alu_imm_regs(self, op, F_ALU32)` (`{ { 0, 1 } }`), which
/// `test_bpf` loads through `bpf_prog_select_runtime` with `bpf_check`
/// uncalled: for each register `R0` to `R9`, `rd = 0x76543210 ll`, `wd
/// <op>= 0x01234567` (`0x01234567 & 31` for the shifts), and the two 32-bit
/// comparisons of [`fill_registers`] with the low 32 bits of
/// `__bpf_alu_result`, 102 instructions:
///
/// - `:12469`, "ALU32_MOV_K: registers".
/// - `:12477`, "ALU32_AND_K: registers".
/// - `:12485`, "ALU32_OR_K: registers".
/// - `:12493`, "ALU32_XOR_K: registers".
/// - `:12501`, "ALU32_LSH_K: registers".
/// - `:12509`, "ALU32_RSH_K: registers".
/// - `:12517`, "ALU32_ARSH_K: registers".
/// - `:12525`, "ALU32_ADD_K: registers".
/// - `:12533`, "ALU32_SUB_K: registers".
/// - `:12541`, "ALU32_MUL_K: registers".
///
/// `bpf_check` walks every register as a constant for a socket filter of the
/// privileged loader, and uBPF `validate` admits the instructions: the kernel
/// and uBPF load each program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro registers($($line:literal $name:ident: $op:ident $imm:literal, |$r:ident| $insn:expr;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                fill_registers!(
                    0x76543210,
                    zext32(alu_result(0x76543210, $imm, $op, F_ALU32).unwrap()),
                    |$r| $insn
                )
            }
        )+

        pending!($($name),+ => [EBPF, LinuxSafe, XDP]);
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

/// `lib/test_bpf.c:12679` to `:12751`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_alu32_<op>_reg_pairs` writes through
/// `__bpf_fill_alu_reg_pairs(self, op, true)` (`{ { 0, 1 } }`), which
/// `test_bpf` loads through `bpf_prog_select_runtime` with `bpf_check`
/// uncalled: for each pair of `rd` and `rs`, `rd = 0x76543210 ll`, `rs =
/// 0x01234567 ll` (`& 31` for the shifts), `wd <op>= ws`, and the two 32-bit
/// comparisons of [`fill_pairs`] with the low 32 bits of `__bpf_alu_result`,
/// 1202 instructions:
///
/// - `:12679`, "ALU32_MOV_X: register combinations".
/// - `:12687`, "ALU32_AND_X: register combinations".
/// - `:12695`, "ALU32_OR_X: register combinations".
/// - `:12703`, "ALU32_XOR_X: register combinations".
/// - `:12711`, "ALU32_LSH_X: register combinations".
/// - `:12719`, "ALU32_RSH_X: register combinations".
/// - `:12727`, "ALU32_ARSH_X: register combinations".
/// - `:12735`, "ALU32_ADD_X: register combinations".
/// - `:12743`, "ALU32_SUB_X: register combinations".
/// - `:12751`, "ALU32_MUL_X: register combinations".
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
                    0x76543210_u64,
                    $src,
                    zext32(alu_result(0x76543210, $src, $op, 0).unwrap()),
                    zext32(alu_result($src, $src, $op, 0).unwrap()),
                    |$x, $y| $insn
                )
            }
        )+

        pending!($($name),+ => [EBPF, LinuxSafe, XDP]);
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

/// `lib/test_bpf.c:12825` to `:12865`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_alu32_<op>_imm` and `bpf_fill_alu32_<op>_reg` write through
/// `__bpf_fill_alu_shift(self, op, mode, F_ALU32)` (`{ { 0, 1 } }`,
/// `FLAG_NO_DATA`), which `test_bpf` loads through `bpf_prog_select_runtime`
/// with `bpf_check` uncalled: `r0 = 0`, then for each of the four values of
/// `regs[]` the `ld_imm64` of `r3` and, for each amount 0 to 31, `r1 = r3`,
/// `r2 = imm`, the shift of `w1` by `imm` (by `w2` for `BPF_X`), `r4 = val
/// ll` with the low 32 bits of `__bpf_alu_result` on the value narrowed the
/// way the operation reads it (`(s32)` for `BPF_ARSH`, `(u32)` for the
/// others), and `if r1 == r4 goto +1; exit`; then `r0 = 1; exit`, 907
/// instructions:
///
/// - `:12825`, "ALU32_LSH_K: all shift values".
/// - `:12833`, "ALU32_RSH_K: all shift values".
/// - `:12841`, "ALU32_ARSH_K: all shift values".
/// - `:12849`, "ALU32_LSH_X: all shift values".
/// - `:12857`, "ALU32_RSH_X: all shift values".
/// - `:12865`, "ALU32_ARSH_X: all shift values".
///
/// `bpf_check` walks every shift of a constant by an amount below 32 for a
/// socket filter of the privileged loader, and uBPF `validate` admits the
/// instructions: the kernel and uBPF load each program.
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

        pending!($($name),+ => [EBPF, LinuxSafe, XDP]);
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

/// `lib/test_bpf.c:12905` to `:12921`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_alu32_<op>_same_reg` writes through
/// `__bpf_fill_alu_shift_same_reg(self, op, F_ALU32)` (`{ { 0, 1 } }`,
/// `FLAG_NO_DATA`), which `test_bpf` loads through `bpf_prog_select_runtime`
/// with `bpf_check` uncalled: `r0 = 0`, then for each value 0 to 31, `r1 =
/// val`, the shift of `w1` by itself, `r2 = res ll` with the low 32 bits of
/// `__bpf_alu_result`, and `if r1 == r2 goto +1; exit`; then `r0 = 1; exit`,
/// 195 instructions:
///
/// - `:12905`, "ALU32_LSH_X: all shift values with the same register".
/// - `:12913`, "ALU32_RSH_X: all shift values with the same register".
/// - `:12921`, "ALU32_ARSH_X: all shift values with the same register".
///
/// `bpf_check` walks every shift of a constant by itself for a socket filter
/// of the privileged loader, and uBPF `validate` admits the instructions: the
/// kernel and uBPF load each program.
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
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let r0: u64 = 0;
                same!(r0 $op;
                    0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24
                    25 26 27 28 29 30 31);
                let r0: u64 = 1;
                r0
            }
        )+

        pending!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    same_register! {
        12905 alu32_lsh_x_all_shift_values_with_the_same_register: BPF_LSH;
        12913 alu32_rsh_x_all_shift_values_with_the_same_register: BPF_RSH;
        12921 alu32_arsh_x_all_shift_values_with_the_same_register: BPF_ARSH;
    }
};

/// `lib/test_bpf.c:13030` to `:13084`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_alu32_<op>_imm` writes through `__bpf_fill_alu32_imm(self,
/// op, 0)` (`{ { 0, 1 } }`, `FLAG_NO_DATA`, `NR_PATTERN_RUNS`), which
/// `test_bpf` loads through `bpf_prog_select_runtime` with `bpf_check`
/// uncalled: `r0 = 0`, then for each operand pair of [`fill_pattern`] over
/// 64 destination and 32 source bits (blocks 1 and 5, 14112 pairs) the group
/// of `__bpf_emit_alu32_imm`, `r1 = dst ll`, `r3 = (u32)res ll` with the
/// value of `__bpf_alu_result` under `F_ALU32`, `w1 <op>= (s32)imm` and `if
/// r1 == r3 goto +1; exit`; then `r0 = 1; exit`, 98787 instructions each, the
/// huge bodies of the block:
///
/// - `:13030`, "ALU32_MOV_K: all immediate value magnitudes".
/// - `:13039`, "ALU32_AND_K: all immediate value magnitudes".
/// - `:13048`, "ALU32_OR_K: all immediate value magnitudes".
/// - `:13057`, "ALU32_XOR_K: all immediate value magnitudes".
/// - `:13066`, "ALU32_ADD_K: all immediate value magnitudes".
/// - `:13075`, "ALU32_SUB_K: all immediate value magnitudes".
/// - `:13084`, "ALU32_MUL_K: all immediate value magnitudes".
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
                    if let Some(res) = alu_result(dst.cast_unsigned(), k, $op, F_ALU32) {
                        let r1 = dst.cast_unsigned();
                        let r3 = zext32(res);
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
        13030 alu32_mov_k_all_immediate_value_magnitudes
            / alu32_mov_k_all_immediate_value_magnitudes_kernel: BPF_MOV,
            |_x, k| u64::from(low32(k));
        13039 alu32_and_k_all_immediate_value_magnitudes
            / alu32_and_k_all_immediate_value_magnitudes_kernel: BPF_AND,
            |x, k| u64::from(low32(x) & low32(k));
        13048 alu32_or_k_all_immediate_value_magnitudes
            / alu32_or_k_all_immediate_value_magnitudes_kernel: BPF_OR,
            |x, k| u64::from(low32(x) | low32(k));
        13057 alu32_xor_k_all_immediate_value_magnitudes
            / alu32_xor_k_all_immediate_value_magnitudes_kernel: BPF_XOR,
            |x, k| u64::from(low32(x) ^ low32(k));
        13066 alu32_add_k_all_immediate_value_magnitudes
            / alu32_add_k_all_immediate_value_magnitudes_kernel: BPF_ADD,
            |x, k| u64::from(low32(x).wrapping_add(low32(k)));
        13075 alu32_sub_k_all_immediate_value_magnitudes
            / alu32_sub_k_all_immediate_value_magnitudes_kernel: BPF_SUB,
            |x, k| u64::from(low32(x).wrapping_sub(low32(k)));
        13084 alu32_mul_k_all_immediate_value_magnitudes
            / alu32_mul_k_all_immediate_value_magnitudes_kernel: BPF_MUL,
            |x, k| u64::from(low32(x).wrapping_mul(low32(k)));
    }
};

/// `lib/test_bpf.c:13212` to `:13266`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_alu32_<op>_reg` writes through `__bpf_fill_alu32_reg(self,
/// op)` (`{ { 0, 1 } }`, `FLAG_NO_DATA`, `NR_PATTERN_RUNS`), which
/// `test_bpf` loads through `bpf_prog_select_runtime` with `bpf_check`
/// uncalled: `r0 = 0`, then for each operand pair of [`fill_pattern`] over
/// 64 destination and 64 source bits (blocks 1 and 5, 22176 pairs) the group
/// of `__bpf_emit_alu32_reg`, `r1 = dst ll`, `r2 = src ll`, `r3 = (u32)res
/// ll` with the value of `__bpf_alu_result` on the low 32 bits of both
/// operands, `w1 <op>= w2` and `if r1 == r3 goto +1; exit`; then `r0 = 1;
/// exit`, 199587 instructions each, the huge bodies of the block:
///
/// - `:13212`, "ALU32_MOV_X: all register value magnitudes".
/// - `:13221`, "ALU32_AND_X: all register value magnitudes".
/// - `:13230`, "ALU32_OR_X: all register value magnitudes".
/// - `:13239`, "ALU32_XOR_X: all register value magnitudes".
/// - `:13248`, "ALU32_ADD_X: all register value magnitudes".
/// - `:13257`, "ALU32_SUB_X: all register value magnitudes".
/// - `:13266`, "ALU32_MUL_X: all register value magnitudes".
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
                    let narrow_dst = zext32(dst.cast_unsigned());
                    let narrow_src = zext32(src.cast_unsigned());
                    if let Some(res) = alu_result(narrow_dst, narrow_src, $op, 0) {
                        let r1 = dst.cast_unsigned();
                        let r2 = src.cast_unsigned();
                        let r3 = zext32(res);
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
        13212 alu32_mov_x_all_register_value_magnitudes
            / alu32_mov_x_all_register_value_magnitudes_kernel: BPF_MOV,
            |_x, y| u64::from(low32(y));
        13221 alu32_and_x_all_register_value_magnitudes
            / alu32_and_x_all_register_value_magnitudes_kernel: BPF_AND,
            |x, y| u64::from(low32(x) & low32(y));
        13230 alu32_or_x_all_register_value_magnitudes
            / alu32_or_x_all_register_value_magnitudes_kernel: BPF_OR,
            |x, y| u64::from(low32(x) | low32(y));
        13239 alu32_xor_x_all_register_value_magnitudes
            / alu32_xor_x_all_register_value_magnitudes_kernel: BPF_XOR,
            |x, y| u64::from(low32(x) ^ low32(y));
        13248 alu32_add_x_all_register_value_magnitudes
            / alu32_add_x_all_register_value_magnitudes_kernel: BPF_ADD,
            |x, y| u64::from(low32(x).wrapping_add(low32(y)));
        13257 alu32_sub_x_all_register_value_magnitudes
            / alu32_sub_x_all_register_value_magnitudes_kernel: BPF_SUB,
            |x, y| u64::from(low32(x).wrapping_sub(low32(y)));
        13266 alu32_mul_x_all_register_value_magnitudes
            / alu32_mul_x_all_register_value_magnitudes_kernel: BPF_MUL,
            |x, y| u64::from(low32(x).wrapping_mul(low32(y)));
    }
};
