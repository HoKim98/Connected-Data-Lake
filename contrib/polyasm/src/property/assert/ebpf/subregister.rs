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
