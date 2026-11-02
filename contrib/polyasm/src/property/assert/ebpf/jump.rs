//! Jumps: the conditional jumps on the full registers and on the `w`
//! registers, `jset`, the long `gotol`, the jumps across local functions,
//! the jump padding the JIT shrinks, and the ranges the kernel deduces on
//! each side of a branch.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `verifier/jump.c`: "jump test 1" to "jump test 8", "jump/call test 9",
//!   "jump/call test 10", "jump/call test 11", "jump & dead code elimination".
//! - `verifier/jmp32.c`: "jset32: BPF_K", "jset32: BPF_X", "jset32: ignores
//!   upper bits", "jset32: min/max deduction", and the "BPF_K", "BPF_X" and
//!   "min/max deduction" programs of `jeq32`, `jne32`, `jge32`, `jgt32`,
//!   `jle32`, `jlt32`, `jsge32`, `jsgt32`, `jsle32` and `jslt32`; "jgt32: range
//!   bound deduction, reg op imm", "jgt32: range bound deduction, reg1 op reg2,
//!   reg1 unknown", "jle32: range bound deduction, reg1 op reg2, reg2 unknown",
//!   "jeq32/jne32: bounds checking".
//! - `verifier/jset.c`: "jset: functional", "jset: sign-extend", "jset: known
//!   const compare", "jset: known const compare bad", "jset: unknown const
//!   compare taken", "jset: unknown const compare not taken", "jset: half-known
//!   const compare", "jset: range".
//! - `verifier/jit.c`: "jit: jsgt, jslt", "jit: torturous jumps, imm8 nop jmp
//!   and pure jump padding", "jit: torturous jumps, imm32 nop jmp and jmp_cond
//!   padding", "jit: torturous jumps in subprog".
//! - `progs/verifier_gotol.c`: `gotol_small_imm`, `gotol_large_imm`,
//!   `dummy_test`.
//! - `progs/verifier_or_jmp32_k.c`: `or_jmp32_k`.
//! - `progs/verifier_jit_convergence.c`: `btf_jit_convergence_je_jmp`.
//!
//! The family gathers, below the kernel tree, the `INTERNAL` programs of
//! `tests[]` of `lib/test_bpf.c` that jump (`JMP_*`, `JMP32_*`, the jump over
//! an unreachable `exit`, the jumps backwards, the short and long relative
//! jumps and the conditional jumps with a constant decision), each under its
//! description in snake case, with the reading the module doc of the eBPF
//! checks gives these programs, and the 97 programs its `.fill_helper`
//! functions write for the jumps: every immediate and register magnitude of
//! each comparison (`__bpf_fill_jmp_imm`, `__bpf_fill_jmp32_imm`,
//! `__bpf_fill_jmp_reg`, `__bpf_fill_jmp32_reg`), the long conditional jumps
//! (`__bpf_fill_max_jmp`) and the staggered jumps
//! (`__bpf_fill_staggered_jumps`).

use super::*;

/// `MAX_STAGGERED_JMP_SIZE` of `lib/test_bpf.c`, `(0x7fff / 3) & ~1`: the
/// size of each staggered sequence, whose program returns one more.
const STAGGERED_SIZE: i64 = (0x7fff / 3) & !1;

/// The side a conditional jump of a `.fill_helper` program of
/// `lib/test_bpf.c` takes: `64` compares the full registers, the immediate
/// sign-extended into 64 bits, and `32` compares their low 32 bits, signed
/// where the operation compares signed values.
#[rustc_macro_transparency = "semiopaque"]
macro taken {
    (64 BPF_JSET $x:expr, $y:expr) => { $x & $y != 0 },
    (64 BPF_JEQ $x:expr, $y:expr) => { $x == $y },
    (64 BPF_JNE $x:expr, $y:expr) => { $x != $y },
    (64 BPF_JGT $x:expr, $y:expr) => { $x > $y },
    (64 BPF_JGE $x:expr, $y:expr) => { $x >= $y },
    (64 BPF_JLT $x:expr, $y:expr) => { $x < $y },
    (64 BPF_JLE $x:expr, $y:expr) => { $x <= $y },
    (64 BPF_JSGT $x:expr, $y:expr) => { $x.cast_signed() > $y.cast_signed() },
    (64 BPF_JSGE $x:expr, $y:expr) => { $x.cast_signed() >= $y.cast_signed() },
    (64 BPF_JSLT $x:expr, $y:expr) => { $x.cast_signed() < $y.cast_signed() },
    (64 BPF_JSLE $x:expr, $y:expr) => { $x.cast_signed() <= $y.cast_signed() },
    (32 BPF_JSET $x:expr, $y:expr) => { low32($x) & low32($y) != 0 },
    (32 BPF_JEQ $x:expr, $y:expr) => { low32($x) == low32($y) },
    (32 BPF_JNE $x:expr, $y:expr) => { low32($x) != low32($y) },
    (32 BPF_JGT $x:expr, $y:expr) => { low32($x) > low32($y) },
    (32 BPF_JGE $x:expr, $y:expr) => { low32($x) >= low32($y) },
    (32 BPF_JLT $x:expr, $y:expr) => { low32($x) < low32($y) },
    (32 BPF_JLE $x:expr, $y:expr) => { low32($x) <= low32($y) },
    (32 BPF_JSGT $x:expr, $y:expr) => { low32($x).cast_signed() > low32($y).cast_signed() },
    (32 BPF_JSGE $x:expr, $y:expr) => { low32($x).cast_signed() >= low32($y).cast_signed() },
    (32 BPF_JSLT $x:expr, $y:expr) => { low32($x).cast_signed() < low32($y).cast_signed() },
    (32 BPF_JSLE $x:expr, $y:expr) => { low32($x).cast_signed() <= low32($y).cast_signed() },
}

/// The tail of a group of `__bpf_emit_jmp_imm` and its three siblings: `if r1
/// <op> src goto +1`, then `goto +1` where the comparison misses its
/// reference (`match` false), then `exit`, so the group falls into the next
/// group exactly where the comparison takes the side `match` names.
#[rustc_macro_transparency = "semiopaque"]
macro decided($r0:ident, $matched:expr, $taken:expr) {
    if $matched {
        if !($taken) {
            return $r0;
        }
    } else if $taken {
        return $r0;
    }
}

/// `BPF_DIRECT_PKT_R2` and the load `r7 = *(u64 *)(r2 + 0)` of
/// `test_verifier.c`: `r0 = 0`, then `r4 = r2 + 8; if r4 <= r3 goto +1;
/// exit` returns the 0 of `r0` where the packet ends before 8 bytes, and
/// `r7` reads the first 8 bytes of the packet.
#[rustc_macro_transparency = "semiopaque"]
macro direct_packet_r7($packet:ident, $r0:ident) {{
    if 8 > $packet.len() {
        return $r0;
    }
    u64::from_le_bytes([
        $packet[0], $packet[1], $packet[2], $packet[3], $packet[4], $packet[5],
        $packet[6], $packet[7],
    ])
}}

/// `BPF_RAND_UEXT_R7` of `test_verifier.c`: `r7 = bpf_get_prandom_u32();
/// r7 <<= 33; r7 >>= 33`, a random number below `0x80000000`.
#[inline(always)]
fn rand_uext_r7(random: u64) -> u64 {
    let mut r7 = random;
    r7 <<= 33;
    r7 >>= 33;
    r7
}

/// `BPF_RAND_SEXT_R7` of `test_verifier.c`: `r7 = bpf_get_prandom_u32();
/// r7 |= 0x80000000; r7 <<= 32; r7 s>>= 32`, a random negative `u32`
/// sign-extended into 64 bits; the 64-bit `|=` sign-extends its immediate
/// (`0xffffffff80000000`).
#[inline(always)]
fn rand_sext_r7(random: u64) -> u64 {
    let mut r7 = random;
    r7 |= i64::from(0x80000000_u32.cast_signed()).cast_unsigned();
    r7 <<= 32;
    r7 = (r7.cast_signed() >> 32).cast_unsigned();
    r7
}

/// `verifier/jump.c:2`, "jump test 1": `r2 = r10` spills the context
/// pointer `r1` into `r2 - 8`, then six comparisons of `r1` with 0 to 5 each
/// skip one store of a constant into `r2 - 8`, `r2 - 16` or `r2 - 32`.
/// `.result = ACCEPT`, `.errstr_unpriv = "R1 pointer comparison"`,
/// `.result_unpriv = REJECT`: the kernel ends the load for the unprivileged
/// loader.
///
/// The unprivileged loader reads as `jump_test_1_unprivileged`: the kernel ends
/// the load for it.
const _: () = {
    #[inline(never)]
    fn jump_test_1(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 32];
        let r2 = frame.len();
        let r1 = address(context);
        frame[r2 - 8..r2].copy_from_slice(&r1.to_le_bytes());
        if r1 != 0 {
            frame[r2 - 8..r2].copy_from_slice(&0_u64.to_le_bytes());
        }
        if r1 != 1 {
            frame[r2 - 16..r2 - 8].copy_from_slice(&1_u64.to_le_bytes());
        }
        if r1 != 2 {
            frame[r2 - 8..r2].copy_from_slice(&2_u64.to_le_bytes());
        }
        if r1 != 3 {
            frame[r2 - 16..r2 - 8].copy_from_slice(&3_u64.to_le_bytes());
        }
        if r1 != 4 {
            frame[r2 - 8..r2].copy_from_slice(&4_u64.to_le_bytes());
        }
        if r1 != 5 {
            frame[r2 - 32..r2 - 24].copy_from_slice(&5_u64.to_le_bytes());
        }
        0
    }

    #[inline(never)]
    fn jump_test_1_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 32];
        let r2 = frame.len();
        let r1 = address(context);
        frame[r2 - 8..r2].copy_from_slice(&r1.to_le_bytes());
        if r1 != 0 {
            frame[r2 - 8..r2].copy_from_slice(&0_u64.to_le_bytes());
        }
        if r1 != 1 {
            frame[r2 - 16..r2 - 8].copy_from_slice(&1_u64.to_le_bytes());
        }
        if r1 != 2 {
            frame[r2 - 8..r2].copy_from_slice(&2_u64.to_le_bytes());
        }
        if r1 != 3 {
            frame[r2 - 16..r2 - 8].copy_from_slice(&3_u64.to_le_bytes());
        }
        if r1 != 4 {
            frame[r2 - 8..r2].copy_from_slice(&4_u64.to_le_bytes());
        }
        if r1 != 5 {
            frame[r2 - 32..r2 - 24].copy_from_slice(&5_u64.to_le_bytes());
        }
        0
    }

    pending!(jump_test_1 => [LinuxSafe, XDP]);
    breaks!(jump_test_1_unprivileged => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:26`, "jump test 2": `r2 = r10`, then a chain of
/// comparisons of the context pointer `r1` with 0 to 5, each storing 0 into
/// one of `r2 - 8`, `r2 - 16`, `r2 - 32`, `r2 - 40`, `r2 - 48` or `r2 - 56`
/// and jumping to `r0 = 0; exit`. `.result = ACCEPT`, `.errstr_unpriv = "R1
/// pointer comparison"`, `.result_unpriv = REJECT`: the kernel ends the load
/// for the unprivileged loader.
///
/// The unprivileged loader reads as `jump_test_2_unprivileged`: the kernel ends
/// the load for it.
const _: () = {
    #[inline(never)]
    fn jump_test_2(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 56];
        let r2 = frame.len();
        let r1 = address(context);
        if r1 != 0 {
            frame[r2 - 8..r2].copy_from_slice(&0_u64.to_le_bytes());
        } else if r1 != 1 {
            frame[r2 - 16..r2 - 8].copy_from_slice(&0_u64.to_le_bytes());
        } else if r1 != 2 {
            frame[r2 - 32..r2 - 24].copy_from_slice(&0_u64.to_le_bytes());
        } else if r1 != 3 {
            frame[r2 - 40..r2 - 32].copy_from_slice(&0_u64.to_le_bytes());
        } else if r1 != 4 {
            frame[r2 - 48..r2 - 40].copy_from_slice(&0_u64.to_le_bytes());
        } else if r1 != 5 {
            frame[r2 - 56..r2 - 48].copy_from_slice(&0_u64.to_le_bytes());
        }
        0
    }

    #[inline(never)]
    fn jump_test_2_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 56];
        let r2 = frame.len();
        let r1 = address(context);
        if r1 != 0 {
            frame[r2 - 8..r2].copy_from_slice(&0_u64.to_le_bytes());
        } else if r1 != 1 {
            frame[r2 - 16..r2 - 8].copy_from_slice(&0_u64.to_le_bytes());
        } else if r1 != 2 {
            frame[r2 - 32..r2 - 24].copy_from_slice(&0_u64.to_le_bytes());
        } else if r1 != 3 {
            frame[r2 - 40..r2 - 32].copy_from_slice(&0_u64.to_le_bytes());
        } else if r1 != 4 {
            frame[r2 - 48..r2 - 40].copy_from_slice(&0_u64.to_le_bytes());
        } else if r1 != 5 {
            frame[r2 - 56..r2 - 48].copy_from_slice(&0_u64.to_le_bytes());
        }
        0
    }

    pending!(jump_test_2 => [LinuxSafe, XDP]);
    breaks!(jump_test_2_unprivileged => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:55`, "jump test 3": the chain of "jump test 2" also
/// moves `r2` down to the slot it stores, and the program deletes the key
/// `r2` points to from the map of 8-byte keys (`.fixup_map_hash_8b`).
/// `.result = ACCEPT, .retval = -ENOENT`, `.errstr_unpriv = "R1 pointer
/// comparison"`, `.result_unpriv = REJECT`: the kernel ends the load for
/// the unprivileged loader.
///
/// The unprivileged loader reads as `jump_test_3_unprivileged`: the kernel ends
/// the load for it.
const _: () = {
    static MAP_HASH_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1, 0);

    #[inline(never)]
    fn jump_test_3(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let map = &raw const MAP_HASH_8B;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 56];
        let mut r2 = frame.len();
        let r1 = address(context);
        if r1 != 0 {
            frame[r2 - 8..r2].copy_from_slice(&0_u64.to_le_bytes());
            r2 -= 8;
        } else if r1 != 1 {
            frame[r2 - 16..r2 - 8].copy_from_slice(&0_u64.to_le_bytes());
            r2 -= 16;
        } else if r1 != 2 {
            frame[r2 - 32..r2 - 24].copy_from_slice(&0_u64.to_le_bytes());
            r2 -= 32;
        } else if r1 != 3 {
            frame[r2 - 40..r2 - 32].copy_from_slice(&0_u64.to_le_bytes());
            r2 -= 40;
        } else if r1 != 4 {
            frame[r2 - 48..r2 - 40].copy_from_slice(&0_u64.to_le_bytes());
            r2 -= 48;
        } else {
            frame[r2 - 56..r2 - 48].copy_from_slice(&0_u64.to_le_bytes());
            r2 -= 56;
        }
        bpf_map_delete_elem(map, frame.as_ptr().wrapping_add(r2))
            .cast_signed()
            .cast_unsigned()
    }

    #[inline(never)]
    fn jump_test_3_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map = &raw const MAP_HASH_8B;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 56];
        let mut r2 = frame.len();
        let r1 = address(context);
        if r1 != 0 {
            frame[r2 - 8..r2].copy_from_slice(&0_u64.to_le_bytes());
            r2 -= 8;
        } else if r1 != 1 {
            frame[r2 - 16..r2 - 8].copy_from_slice(&0_u64.to_le_bytes());
            r2 -= 16;
        } else if r1 != 2 {
            frame[r2 - 32..r2 - 24].copy_from_slice(&0_u64.to_le_bytes());
            r2 -= 32;
        } else if r1 != 3 {
            frame[r2 - 40..r2 - 32].copy_from_slice(&0_u64.to_le_bytes());
            r2 -= 40;
        } else if r1 != 4 {
            frame[r2 - 48..r2 - 40].copy_from_slice(&0_u64.to_le_bytes());
            r2 -= 48;
        } else {
            frame[r2 - 56..r2 - 48].copy_from_slice(&0_u64.to_le_bytes());
            r2 -= 56;
        }
        bpf_map_delete_elem(map, frame.as_ptr().wrapping_add(r2))
            .cast_signed()
            .cast_unsigned()
    }

    pending!(jump_test_3 => [LinuxSafe, XDP]);
    breaks!(jump_test_3_unprivileged => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:91`, "jump test 4": 40 comparisons of the context
/// pointer `r1` with the immediate `BPF_REG_10` (10), each jumping 1, 2, 3
/// or 4 instructions ahead onto another comparison (the last four by 0),
/// then `r0 = 0; exit`. The jumps cross, so the body steps the program
/// counter `pc`. `.result = ACCEPT`, `.errstr_unpriv = "R1 pointer
/// comparison"`, `.result_unpriv = REJECT`: the kernel ends the load for
/// the unprivileged loader.
///
/// The unprivileged loader reads as `jump_test_4_unprivileged`: the kernel ends
/// the load for it.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro steps($pc:ident, $r1:ident; $($index:literal: $off:literal),+ $(,)?) {
        $(
            if $pc == $index {
                $pc = if $r1 == 10 { $index + 1 + $off } else { $index + 1 };
            }
        )+
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn jump_test_4(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        let mut pc: u32 = 0;
        steps!(
            pc, r1;
            0: 1, 1: 2, 2: 3, 3: 4, 4: 1, 5: 2, 6: 3, 7: 4,
            8: 1, 9: 2, 10: 3, 11: 4, 12: 1, 13: 2, 14: 3, 15: 4,
            16: 1, 17: 2, 18: 3, 19: 4, 20: 1, 21: 2, 22: 3, 23: 4,
            24: 1, 25: 2, 26: 3, 27: 4, 28: 1, 29: 2, 30: 3, 31: 4,
            32: 1, 33: 2, 34: 3, 35: 4, 36: 0, 37: 0, 38: 0, 39: 0,
        );
        0
    }

    #[allow(unused_assignments)]
    #[inline(never)]
    fn jump_test_4_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        let mut pc: u32 = 0;
        steps!(
            pc, r1;
            0: 1, 1: 2, 2: 3, 3: 4, 4: 1, 5: 2, 6: 3, 7: 4,
            8: 1, 9: 2, 10: 3, 11: 4, 12: 1, 13: 2, 14: 3, 15: 4,
            16: 1, 17: 2, 18: 3, 19: 4, 20: 1, 21: 2, 22: 3, 23: 4,
            24: 1, 25: 2, 26: 3, 27: 4, 28: 1, 29: 2, 30: 3, 31: 4,
            32: 1, 33: 2, 34: 3, 35: 4, 36: 0, 37: 0, 38: 0, 39: 0,
        );
        0
    }

    pending!(jump_test_4 => [LinuxSafe, XDP]);
    breaks!(jump_test_4_unprivileged => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:141`, "jump test 5": `r2 = r10; r3 = r2`, then five
/// times `if r1 >= 0` on the context pointer stores either `r2` or `r3`, both
/// the frame pointer, into `r2 - 8`, then `r0 = 0`. `.result = ACCEPT`,
/// `.errstr_unpriv = "R1 pointer comparison"`, `.result_unpriv = REJECT`:
/// the kernel ends the load for the unprivileged loader.
///
/// The unprivileged loader reads as `jump_test_5_unprivileged`: the kernel ends
/// the load for it.
const _: () = {
    #[allow(unused_comparisons)]
    #[inline(never)]
    fn jump_test_5(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r2 = frame.len();
        let r10 = address(frame.as_ptr_range().end);
        let r3 = r10;
        let r1 = address(context);
        if r1 >= 0 {
            frame[r2 - 8..r2].copy_from_slice(&r10.to_le_bytes());
        } else {
            frame[r2 - 8..r2].copy_from_slice(&r3.to_le_bytes());
        }
        let _r0: u64 = 0;
        if r1 >= 0 {
            frame[r2 - 8..r2].copy_from_slice(&r10.to_le_bytes());
        } else {
            frame[r2 - 8..r2].copy_from_slice(&r3.to_le_bytes());
        }
        let _r0: u64 = 0;
        if r1 >= 0 {
            frame[r2 - 8..r2].copy_from_slice(&r10.to_le_bytes());
        } else {
            frame[r2 - 8..r2].copy_from_slice(&r3.to_le_bytes());
        }
        let _r0: u64 = 0;
        if r1 >= 0 {
            frame[r2 - 8..r2].copy_from_slice(&r10.to_le_bytes());
        } else {
            frame[r2 - 8..r2].copy_from_slice(&r3.to_le_bytes());
        }
        let _r0: u64 = 0;
        if r1 >= 0 {
            frame[r2 - 8..r2].copy_from_slice(&r10.to_le_bytes());
        } else {
            frame[r2 - 8..r2].copy_from_slice(&r3.to_le_bytes());
        }
        0
    }

    #[allow(unused_comparisons)]
    #[inline(never)]
    fn jump_test_5_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r2 = frame.len();
        let r10 = address(frame.as_ptr_range().end);
        let r3 = r10;
        let r1 = address(context);
        if r1 >= 0 {
            frame[r2 - 8..r2].copy_from_slice(&r10.to_le_bytes());
        } else {
            frame[r2 - 8..r2].copy_from_slice(&r3.to_le_bytes());
        }
        let _r0: u64 = 0;
        if r1 >= 0 {
            frame[r2 - 8..r2].copy_from_slice(&r10.to_le_bytes());
        } else {
            frame[r2 - 8..r2].copy_from_slice(&r3.to_le_bytes());
        }
        let _r0: u64 = 0;
        if r1 >= 0 {
            frame[r2 - 8..r2].copy_from_slice(&r10.to_le_bytes());
        } else {
            frame[r2 - 8..r2].copy_from_slice(&r3.to_le_bytes());
        }
        let _r0: u64 = 0;
        if r1 >= 0 {
            frame[r2 - 8..r2].copy_from_slice(&r10.to_le_bytes());
        } else {
            frame[r2 - 8..r2].copy_from_slice(&r3.to_le_bytes());
        }
        let _r0: u64 = 0;
        if r1 >= 0 {
            frame[r2 - 8..r2].copy_from_slice(&r10.to_le_bytes());
        } else {
            frame[r2 - 8..r2].copy_from_slice(&r3.to_le_bytes());
        }
        0
    }

    pending!(jump_test_5 => [LinuxSafe, XDP]);
    breaks!(jump_test_5_unprivileged => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:182`, "jump test 6": `r0 = 1; r1 = 2; goto +2` reaches
/// `if r0 != r1 goto +16`, which jumps over 16 `goto +0` onto `goto -20`, and
/// that jump lands on `r0 = 2; exit`. `.result = ACCEPT, .retval = 2`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jump_test_6(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 1;
        let r1: u64 = 2;
        'insn22: {
            if r0 != r1 {
                break 'insn22;
            }
            // insns 6 to 21: `goto +0`
        }
        // insn 22: `goto -20` lands on insn 3
        r0 = 2;
        r0
    }

    holds!(jump_test_6 => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:212` and `:241`, "jump test 7" and "jump test 8": `r0 =
/// 1` reaches `if r0 != 2 goto +16` (by immediate in the first program, by
/// `r1 = 2` in the second), which jumps over 16 `r0 = 42` onto `goto -20`, and
/// that jump lands on `r0 = 3; exit`. `.result = ACCEPT, .retval = 3`: the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn jump_test_7(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 1;
        'insn21: {
            if r0 != 2 {
                break 'insn21;
            }
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
        }
        r0 = 3;
        r0
    }

    #[inline(never)]
    fn jump_test_8(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 1;
        let r1: u64 = 2;
        'insn21: {
            if r0 != r1 {
                break 'insn21;
            }
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
        }
        r0 = 3;
        r0
    }

    holds!(jump_test_7, jump_test_8 => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:271`, "jump/call test 9": the call at insn 21 starts a
/// local function at insn 2, so the main function holds insns 0 and 1, and
/// its `goto +2` at insn 1 jumps into that local function at insn 4.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = REJECT`, `.errstr = "jump out of
/// range from insn 1 to 4"`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn jump_call_test_9(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let _r0: u64 = 1;
        ended()
    }

    breaks!(jump_call_test_9 => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:302`, "jump/call test 10": the call at insn 1 starts a
/// local function at insn 4 and the call at insn 21 one at insn 2, so the
/// main function holds insns 0 and 1 and its last instruction, the call,
/// falls through into the next function. `BPF_PROG_TYPE_SCHED_CLS`,
/// `.result = REJECT`, `.errstr = "last insn is not an exit or jmp"`: the
/// kernel ends the load.
const _: () = {
    #[inline(never)]
    fn jump_call_test_10(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let _r0: u64 = 1;
        ended()
    }

    breaks!(jump_call_test_10 => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:333`, "jump/call test 11": the main function calls the
/// local function at insn 6 and returns 3; that function compares `r0 = 1`
/// with 2, jumps over 26 `r0 = 42` and calls the local function at insn 4,
/// which returns 3. `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT, .retval =
/// 3`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn subprog_4() -> u64 {
        3
    }

    #[inline(never)]
    fn subprog_6() -> u64 {
        let r0: u64 = 1;
        'insn34: {
            if r0 != 2 {
                break 'insn34;
            }
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
            let _r0: u64 = 42;
        }
        subprog_4()
    }

    #[inline(never)]
    fn jump_call_test_11(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let _r0: u64 = 1;
        let _r0 = subprog_6();
        3
    }

    holds!(jump_call_test_11 => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:377`, "jump & dead code elimination": `r3 = --0 | 32767`
/// passes `r3 s>= 0` and `r3 s<= 0x8000`, so `r3 += -32767` answers 0 and
/// `if r3 <= 0` always jumps over `r0 = r4`, a read of the unwritten `r4`.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT, .retval = 2`: the kernel
/// loads the program.
const _: () = {
    #[inline(never)]
    fn jump_dead_code_elimination(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut r0: u64 = 1;
        let mut r3: u64 = 0;
        r3 = r3.wrapping_neg();
        r3 = r3.wrapping_neg();
        r3 |= 32767;
        if r3.cast_signed() < 0 {
            return r0;
        }
        if r3.cast_signed() > 0x8000 {
            return r0;
        }
        r3 = r3.wrapping_add_signed(-32767);
        r0 = 2;
        if r3 > 0 {
            r0 = ended();
        }
        r0
    }

    holds!(jump_dead_code_elimination => [LinuxSafe, XDP]);
};

/// `verifier/jmp32.c:2`, "jset32: BPF_K": `if w7 & -2` leaves for the
/// `exit` of `r0 = 0`, and `if w7 & 1` jumps over it to `r0 = 2`, the high
/// half of the packet word staying out of both comparisons.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT`, `.retvals` 0, 2, 2 for the
/// packet words `1ULL << 63`, `1`, `1ULL << 63 | 1`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn jset32_bpf_k(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r0: u64 = 0;
        let r7 = direct_packet_r7!(packet, r0);
        if low32(r7) & (-2_i32).cast_unsigned() != 0 {
            return r0;
        }
        if low32(r7) & 1 == 0 {
            return r0;
        }
        2
    }

    holds!(jset32_bpf_k => [LinuxSafe, XDP]);
};

/// `verifier/jmp32.c:33`, "jset32: BPF_X": the register form of "jset32:
/// BPF_K" with `r8 = 0x8000000000000000` and `r8 = 0x8000000000000001`.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT`, `.retvals` 0, 2, 2: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jset32_bpf_x(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r0: u64 = 0;
        let r7 = direct_packet_r7!(packet, r0);
        let mut r8: u64 = 0x8000000000000000;
        if low32(r7) & low32(r8) != 0 {
            return r0;
        }
        r8 = 0x8000000000000001;
        if low32(r7) & low32(r8) == 0 {
            return r0;
        }
        2
    }

    holds!(jset32_bpf_x => [LinuxSafe, XDP]);
};

/// `verifier/jmp32.c:65`, "jset32: ignores upper bits": `r7 & r8` of the
/// two `0x8000000000000000` jumps over the `exit`, and `w7 & w8` answers 0,
/// so the program reaches `r0 = 2`. `.result = ACCEPT, .retval = 2`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jset32_ignores_upper_bits(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        let r7: u64 = 0x8000000000000000;
        let r8: u64 = 0x8000000000000000;
        if r7 & r8 == 0 {
            return r0;
        }
        if low32(r7) & low32(r8) == 0 {
            r0 = 2;
        }
        r0
    }

    holds!(jset32_ignores_upper_bits => [LinuxSafe, XDP]);
};

/// `verifier/jmp32.c:80`, `:144` and `:208`, "jset32: min/max deduction",
/// "jeq32: min/max deduction" and "jne32: min/max deduction": a random `r7`
/// below `0x80000000` that passes `w7 & 0x10`, `w7 == 0x10` or `w7 ==
/// 0x10` reaches `w7 >= 0x10`, `w7 s>= 0xf` or `r7 == 0x10`, so the read of
/// the unwritten `r9` stands on a dead path (the unprivileged form
/// translates it to `nospec`). `.result = ACCEPT`: the kernel loads each
/// program.
const _: () = {
    #[inline(never)]
    fn jset32_min_max_deduction(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r7 = rand_uext_r7(random);
        let r0: u64 = 0;
        if low32(r7) & 0x10 == 0 {
            return r0;
        }
        if low32(r7) < 0x10 {
            let _r8 = ended();
        }
        r0
    }

    #[inline(never)]
    fn jeq32_min_max_deduction(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r7 = rand_uext_r7(random);
        let r0: u64 = 0;
        if low32(r7) != 0x10 {
            return r0;
        }
        if low32(r7).cast_signed() < 0xf {
            let _r8 = ended();
        }
        r0
    }

    #[inline(never)]
    fn jne32_min_max_deduction(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r7 = rand_uext_r7(random);
        let r0: u64 = 0;
        if low32(r7) != 0x10 {
            return r0;
        }
        if r7 != 0x10 {
            let _r8 = ended();
        }
        r0
    }

    holds!(
        jset32_min_max_deduction,
        jeq32_min_max_deduction,
        => [LinuxSafe, XDP]
    );
    pending!(jne32_min_max_deduction => [LinuxSafe, XDP]);
};

/// `verifier/jmp32.c:94` to `:738`, the "BPF_K" and "BPF_X" programs of
/// `jeq32`, `jne32`, `jge32`, `jgt32`, `jle32`, `jlt32`, `jsge32`, `jsgt32`,
/// `jsle32` and `jslt32`: the first 8 bytes of the packet in `r7` meet one
/// `w` comparison with an immediate or with the low half of `r8`, whose
/// high half the comparison leaves out, and the taken branch jumps over the
/// `exit` of `r0 = 0` to the return of 2. Each row spells one program: its
/// line, its name, `r7` and the `r8` it loads, then the comparison.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT`, `.retvals` of 0 and 2 over
/// two or three packet words: the kernel loads each program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro jmp32($(
        $line:literal $name:ident($r7:ident $(, $r8:ident = $value:expr)?):
            $condition:expr;
    )+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
                packet: &[u8],
            ) -> u64 {
                let r0: u64 = 0;
                let $r7 = direct_packet_r7!(packet, r0);
                $(let $r8: u64 = $value;)?
                if $condition {
                    u64::from(2_u32)
                } else {
                    r0
                }
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    jmp32! {
        94 jeq32_bpf_k(r7): low32(r7) == (-1_i32).cast_unsigned();
        117 jeq32_bpf_x(r7, r8 = 0x7000000000000001):
            low32(r7) == low32(r8);
        158 jne32_bpf_k(r7): low32(r7) != (-1_i32).cast_unsigned();
        181 jne32_bpf_x(r7, r8 = 0x8000000000000001):
            low32(r7) != low32(r8);
        222 jge32_bpf_k(r7): low32(r7) >= u32::MAX - 1;
        248 jge32_bpf_x(r7, r8 = u64::from(u32::MAX) | 1 << 32):
            low32(r7) >= low32(r8);
        292 jgt32_bpf_k(r7): low32(r7) > u32::MAX - 1;
        318 jgt32_bpf_x(r7, r8 = u64::from(u32::MAX - 1) | 1 << 32):
            low32(r7) > low32(r8);
        362 jle32_bpf_k(r7): low32(r7) <= i32::MAX.cast_unsigned();
        388 jle32_bpf_x(
            r7,
            r8 = u64::from((i32::MAX - 1).cast_unsigned()) | 2 << 32
        ): low32(r7) <= low32(r8);
        432 jlt32_bpf_k(r7): low32(r7) < i32::MAX.cast_unsigned();
        458 jlt32_bpf_x(r7, r8 = u64::from(i32::MAX.cast_unsigned()) | 2 << 32):
            low32(r7) < low32(r8);
        502 jsge32_bpf_k(r7): low32(r7).cast_signed() >= -1;
        528 jsge32_bpf_x(r7, r8 = u64::from((-1_i32).cast_unsigned()) | 2 << 32):
            low32(r7).cast_signed() >= low32(r8).cast_signed();
        572 jsgt32_bpf_k(r7): low32(r7).cast_signed() > -1;
        598 jsgt32_bpf_x(r7, r8 = 0x7ffffffe | 1 << 32):
            low32(r7).cast_signed() > low32(r8).cast_signed();
        642 jsle32_bpf_k(r7): low32(r7).cast_signed() <= -1;
        668 jsle32_bpf_x(r7, r8 = 0x7ffffffe | 1 << 32):
            low32(r7).cast_signed() <= low32(r8).cast_signed();
        712 jslt32_bpf_k(r7): low32(r7).cast_signed() < -1;
        738 jslt32_bpf_x(r7, r8 = 0x7fffffff | 1 << 32):
            low32(r7).cast_signed() < low32(r8).cast_signed();
    }
};

/// `verifier/jmp32.c:275` to `:765`, the "min/max deduction" programs of
/// `jge32`, `jgt32`, `jle32`, `jlt32`, `jsge32`, `jsgt32`, `jsle32` and
/// `jslt32`: a random `r7` (`BPF_RAND_UEXT_R7` below `0x80000000`,
/// `BPF_RAND_SEXT_R7` a negative `u32` sign-extended) that passes the `w`
/// comparison with `r8` (the `exit` of `w0 = 2` on the other side) meets a
/// second comparison the first decides, so the load through the scalar `r0`
/// stands on a dead path (the unprivileged form translates it to `nospec`).
/// Each row spells one program: its line, its name, `r7` and `r8`, then the
/// first and the second comparison. `.result = ACCEPT, .retval = 2`: the
/// kernel loads each program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro deduction($(
        $line:literal $name:ident($r7:ident = $random:ident, $r8:ident = $value:expr):
            $first:expr, $second:expr;
    )+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
                random: u64,
            ) -> u64 {
                let $r7 = $random(random);
                let r0 = u64::from(2_u32);
                let $r8: u64 = $value;
                if !($first) {
                    return r0;
                }
                if !($second) {
                    return ended();
                }
                r0
            }
        )+
    }

    deduction! {
        275 jge32_min_max_deduction(r7 = rand_uext_r7, r8 = 0x7ffffff0 | 1 << 32):
            low32(r7) >= low32(r8), low32(r7) >= 0x7ffffff0;
        345 jgt32_min_max_deduction(r7 = rand_uext_r7, r8 = 0x7ffffff0 | 1 << 32):
            low32(r7) > low32(r8), r7 > 0x7ffffff0;
        415 jle32_min_max_deduction(r7 = rand_uext_r7, r8 = 0x7ffffff0 | 1 << 32):
            low32(r7) <= low32(r8), low32(r7) <= 0x7ffffff0;
        485 jlt32_min_max_deduction(r7 = rand_uext_r7, r8 = 0x7ffffff0 | 1 << 32):
            low32(r7) < low32(r8), r7.cast_signed() < 0x7ffffff0;
        555 jsge32_min_max_deduction(r7 = rand_uext_r7, r8 = 0x7ffffff0 | 1 << 32):
            low32(r7).cast_signed() >= low32(r8).cast_signed(),
            r7.cast_signed() >= 0x7ffffff0;
        625 jsgt32_min_max_deduction(
            r7 = rand_sext_r7,
            r8 = u64::from((-2_i32).cast_unsigned()) | 1 << 32
        ):
            low32(r7).cast_signed() > low32(r8).cast_signed(),
            r7.cast_signed() > -2;
        695 jsle32_min_max_deduction(r7 = rand_uext_r7, r8 = 0x7ffffff0 | 1 << 32):
            low32(r7).cast_signed() <= low32(r8).cast_signed(),
            r7.cast_signed() <= 0x7ffffff0;
        765 jslt32_min_max_deduction(
            r7 = rand_sext_r7,
            r8 = u64::from((-1_i32).cast_unsigned()) | 1 << 32
        ):
            low32(r7).cast_signed() < low32(r8).cast_signed(),
            low32(r7).cast_signed() < -1;
    }

    holds!(
        jge32_min_max_deduction,
        jgt32_min_max_deduction,
        jle32_min_max_deduction,
        jslt32_min_max_deduction,
        => [LinuxSafe, XDP]
    );
    pending!(
        jlt32_min_max_deduction,
        jsge32_min_max_deduction,
        jsgt32_min_max_deduction,
        jsle32_min_max_deduction,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/jmp32.c:782`, `:809` and `:837`, "jgt32: range bound
/// deduction, reg op imm", "jgt32: range bound deduction, reg1 op reg2, reg1
/// unknown" and "jle32: range bound deduction, reg1 op reg2, reg2 unknown":
/// the cgroup class id in `w0` passes `w0 > 1` (by immediate and by `w2 =
/// 1`) or `w2 <= w0` on the side that keeps it at 1 or below, so the byte
/// store through the 48-byte map value moved by `w0` stays inside the value.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT`: the kernel loads each
/// program.
const _: () = {
    #[inline(never)]
    fn jgt32_range_bound_deduction_reg_op_imm(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut [u8; 48]>,
        classid: u64,
    ) -> u64 {
        let _key: u64 = 0;
        if let Some(r0) = value {
            let r8 = r0.as_mut_ptr();
            let r0 = classid;
            if low32(r0) <= 1 {
                let mut r6 = u64::from(low32(r0));
                r6 <<= 32;
                r6 >>= 32;
                let r8 = r8.wrapping_add(offset(r6));
                // SAFETY: the store writes 1 byte at `r8`, the access the
                // kernel checks against the 48 bytes of the value.
                unsafe { r8.write(0) };
            }
        }
        u64::from(0_u32)
    }

    #[inline(never)]
    fn jgt32_range_bound_deduction_reg1_op_reg2_reg1_unknown(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut [u8; 48]>,
        classid: u64,
    ) -> u64 {
        let _key: u64 = 0;
        if let Some(r0) = value {
            let r8 = r0.as_mut_ptr();
            let r0 = classid;
            let r2 = u64::from(1_u32);
            if low32(r0) <= low32(r2) {
                let mut r6 = u64::from(low32(r0));
                r6 <<= 32;
                r6 >>= 32;
                let r8 = r8.wrapping_add(offset(r6));
                // SAFETY: the store writes 1 byte at `r8`, the access the
                // kernel checks against the 48 bytes of the value.
                unsafe { r8.write(0) };
            }
        }
        u64::from(0_u32)
    }

    #[inline(never)]
    fn jle32_range_bound_deduction_reg1_op_reg2_reg2_unknown(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut [u8; 48]>,
        classid: u64,
    ) -> u64 {
        let _key: u64 = 0;
        if let Some(r0) = value {
            let r8 = r0.as_mut_ptr();
            let r0 = classid;
            let r2 = u64::from(1_u32);
            if low32(r2) > low32(r0) {
                let mut r6 = u64::from(low32(r0));
                r6 <<= 32;
                r6 >>= 32;
                let r8 = r8.wrapping_add(offset(r6));
                // SAFETY: the store writes 1 byte at `r8`, the access the
                // kernel checks against the 48 bytes of the value.
                unsafe { r8.write(0) };
            }
        }
        u64::from(0_u32)
    }

    holds!(
        jgt32_range_bound_deduction_reg_op_imm,
        jgt32_range_bound_deduction_reg1_op_reg2_reg1_unknown,
        jle32_range_bound_deduction_reg1_op_reg2_reg2_unknown,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/jmp32.c:865`, "jeq32/jne32: bounds checking": `w2 = --0 |
/// 563` fails `w2 != 8` and returns 1, so `r2 s>= 500` and the read of the
/// unwritten `r4` stand on a dead path. `BPF_PROG_TYPE_SCHED_CLS`, `.result
/// = ACCEPT, .retval = 1`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jeq32_jne32_bounds_checking(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let r6: u64 = 563;
        let mut r2: u64 = 0;
        r2 = r2.wrapping_neg();
        r2 = r2.wrapping_neg();
        r2 = u64::from(low32(r2) | low32(r6));
        if low32(r2) != 8 {
            return 1;
        }
        if r2.cast_signed() >= 500 {
            return ended();
        }
        2
    }

    holds!(jeq32_jne32_bounds_checking => [LinuxSafe, XDP]);
};

/// `verifier/jset.c:2`, "jset: functional": the packet word in `r7` passes
/// `r7 & 0x8000000000000001`, fails `r7 & 0x4000000000000000`, passes `r7 &
/// -1` and passes `r7 & 0x80000000`, whose immediate sign-extends to
/// `0xffffffff80000000`; every other side leaves for the `exit` of `r0 = 0`.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT`, `.retvals` 2, 2, 2, 2, 2,
/// 0, 0 over seven packet words: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jset_functional(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r0: u64 = 0;
        let r7 = direct_packet_r7!(packet, r0);
        let mut r8: u64 = 0x8000000000000001;
        if r7 & r8 == 0 {
            return r0;
        }
        r8 = 0x4000000000000000;
        if r7 & r8 != 0 {
            return r0;
        }
        if r7 & i64::from(-1_i32).cast_unsigned() == 0 {
            return r0;
        }
        if r7 & i64::from(0x80000000_u32.cast_signed()).cast_unsigned() == 0 {
            return r0;
        }
        2
    }

    holds!(jset_functional => [LinuxSafe, XDP]);
};

/// `verifier/jset.c:59`, "jset: sign-extend": `r7 & 0x80000000` reads the
/// sign-extended `0xffffffff80000000`, so the packet bytes `{ 1, 0, 0, 0, 0,
/// 0, 0, 1 }` pass it. `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT,
/// .retval = 2`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jset_sign_extend(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r0: u64 = 0;
        let r7 = direct_packet_r7!(packet, r0);
        if r7 & i64::from(0x80000000_u32.cast_signed()).cast_unsigned() == 0 {
            return r0;
        }
        2
    }

    holds!(jset_sign_extend => [LinuxSafe, XDP]);
};

/// `verifier/jset.c:77`, "jset: known const compare": `r0 = 1` passes `r0 &
/// 1`, so the read of the unwritten `r9` stands on a dead path (the
/// unprivileged form translates it to `nospec`).
/// `BPF_PROG_TYPE_SOCKET_FILTER`, `.retval = 1, .result = ACCEPT`: the
/// kernel loads the program for both loaders.
const _: () = {
    #[inline(never)]
    fn jset_known_const_compare(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        if r0 & 1 == 0 {
            let _r8 = ended();
        }
        r0
    }

    holds!(jset_known_const_compare => [LinuxSafe, XDP]);
};

/// `verifier/jset.c:90`, "jset: known const compare bad": `r0 = 0` fails
/// `r0 & 1`, so the program reads the unwritten `r9`.
/// `BPF_PROG_TYPE_SOCKET_FILTER`, `.errstr = "!read_ok"`, `.result =
/// REJECT` for both loaders: the kernel ends the load.
///
/// The unprivileged loader reads as
/// `jset_known_const_compare_bad_unprivileged`: the kernel ends the load for
/// it.
const _: () = {
    #[inline(never)]
    fn jset_known_const_compare_bad(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        if r0 & 1 == 0 {
            let _r8 = ended();
        }
        r0
    }

    #[inline(never)]
    fn jset_known_const_compare_bad_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r0: u64 = 0;
        if r0 & 1 == 0 {
            let _r8 = ended();
        }
        r0
    }

    breaks!(
        jset_known_const_compare_bad,
        jset_known_const_compare_bad_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/jset.c:104` and `:119`, "jset: unknown const compare taken"
/// and "jset: unknown const compare not taken": a random `r0` meets `r0 &
/// 1`, and the read of the unwritten `r9` stands on the taken side or on
/// the other side, a side the random number reaches.
/// `BPF_PROG_TYPE_SOCKET_FILTER`, `.errstr = "!read_ok"`, `.result =
/// REJECT` for both loaders: the kernel ends the load of both programs.
///
/// The unprivileged loader reads as
/// `jset_unknown_const_compare_taken_unprivileged` and
/// `jset_unknown_const_compare_not_taken_unprivileged`: the kernel ends both
/// loads for it.
const _: () = {
    #[inline(never)]
    fn jset_unknown_const_compare_taken(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r0 = random;
        if r0 & 1 != 0 {
            let _r8 = ended();
        }
        r0
    }

    #[inline(never)]
    fn jset_unknown_const_compare_taken_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r0 = random;
        if r0 & 1 != 0 {
            let _r8 = ended();
        }
        r0
    }

    #[inline(never)]
    fn jset_unknown_const_compare_not_taken(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r0 = random;
        if r0 & 1 == 0 {
            let _r8 = ended();
        }
        r0
    }

    #[inline(never)]
    fn jset_unknown_const_compare_not_taken_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let r0 = random;
        if r0 & 1 == 0 {
            let _r8 = ended();
        }
        r0
    }

    breaks!(
        jset_unknown_const_compare_taken,
        jset_unknown_const_compare_taken_unprivileged,
        jset_unknown_const_compare_not_taken,
        jset_unknown_const_compare_not_taken_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/jset.c:133`, "jset: half-known const compare": a random `r0 |
/// 2` always passes `r0 & 3`, so the read of the unwritten `r9` stands on a
/// dead path (the unprivileged form translates it to `nospec`).
/// `BPF_PROG_TYPE_SOCKET_FILTER`, `.result = ACCEPT`: the kernel loads the
/// program for both loaders.
const _: () = {
    #[inline(never)]
    fn jset_half_known_const_compare(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        r0 |= 2;
        if r0 & 3 == 0 {
            let _r8 = ended();
        }
        let r0: u64 = 0;
        r0
    }

    holds!(jset_half_known_const_compare => [LinuxSafe, XDP]);
};

/// `verifier/jset.c:147`, "jset: range": a random byte `r1 & 0xff` that
/// fails `r1 & 0xf0` stays below `0x10`, and one that passes `r1 & 0xf0`
/// and `r1 & 0x10` reaches `0x10`, so both reads of the unwritten `r9` stand
/// on dead paths (the unprivileged form translates them to `nospec`).
/// `BPF_PROG_TYPE_SOCKET_FILTER`, `.result = ACCEPT`: the kernel loads the
/// program for both loaders.
const _: () = {
    #[inline(never)]
    fn jset_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r1 = random;
        let r0: u64 = 0;
        r1 &= 0xff;
        if r1 & 0xf0 == 0 {
            if r1 >= 0x10 {
                let _r8 = ended();
            }
            return r0;
        }
        if r1 & 0x10 == 0 {
            return r0;
        }
        if r1 < 0x10 {
            let _r8 = ended();
        }
        r0
    }

    holds!(jset_range => [LinuxSafe, XDP]);
};

/// `verifier/jit.c:177`, "jit: jsgt, jslt": `r1 = 0x80000000` (the 64-bit
/// immediate load keeps it positive) passes `r1 s> r2` and `r2 s< r1` over
/// `r2 = 0`, each other side returning 1. `.result = ACCEPT, .retval = 2`:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jit_jsgt_jslt(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r1: u64 = 0x80000000;
        let r2: u64 = 0x0;
        if r1.cast_signed() <= r2.cast_signed() {
            return 1;
        }
        if r2.cast_signed() >= r1.cast_signed() {
            return 1;
        }
        2
    }

    holds!(jit_jsgt_jslt => [LinuxSafe, XDP]);
};

/// `verifier/jit.c:196`, `:204` and `:212`, the programs
/// `bpf_fill_torturous_jumps` of `test_verifier.c` fills ("jit: torturous
/// jumps, imm8 nop jmp and pure jump padding", "jit: torturous jumps, imm32
/// nop jmp and jmp_cond padding", "jit: torturous jumps in subprog"). The
/// first compares a random `r0` with 1 to 128 (`hlen`), each match jumping
/// 128 ahead into a ladder of `goto` that ends at `r0 = 1; exit` (259
/// instructions); the second compares it with 1 to 2048 (`jmp_off`), each
/// match jumping 2048 ahead into runs of 16 `goto` that end at `r0 = 2;
/// exit` (4100 instructions); the third calls both as local functions,
/// stores the byte 0 at `r10 - 32` and returns 3. The `goto` ladders move no
/// value, so each body reads them as the `break` to their end.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT` with `.retval` 1, 2 and 3:
/// the kernel loads each program.
const _: () = {
    /// `if r0 == i goto +off` for every `i` from the base up through the sum
    /// of the bits, in increasing order.
    #[rustc_macro_transparency = "semiopaque"]
    macro jeq {
        ($r0:ident, $label:lifetime, $index:expr;) => {
            if $r0 == $index {
                break $label;
            }
        },
        ($r0:ident, $label:lifetime, $index:expr; $bit:literal $($rest:literal)*) => {
            jeq!($r0, $label, $index; $($rest)*);
            jeq!($r0, $label, $index + $bit; $($rest)*);
        },
    }

    #[inline(never)]
    fn jit_torturous_jumps_imm8_nop_jmp_and_pure_jump_padding(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        random: u64,
    ) -> u64 {
        let r0 = random;
        'insn257: {
            jeq!(r0, 'insn257, 1; 64 32 16 8 4 2 1);
        }
        1
    }

    #[inline(never)]
    fn jit_torturous_jumps_imm32_nop_jmp_and_jmp_cond_padding(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        random: u64,
    ) -> u64 {
        let r0 = random;
        'insn4098: {
            jeq!(r0, 'insn4098, 1; 1024 512 256 128 64 32 16 8 4 2 1);
        }
        2
    }

    #[inline(never)]
    fn jit_torturous_jumps_in_subprog(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        random_1: u64,
        random_2: u64,
    ) -> u64 {
        let _r0 = jit_torturous_jumps_imm8_nop_jmp_and_pure_jump_padding(
            context, random_1,
        );
        let _r0 = jit_torturous_jumps_imm32_nop_jmp_and_jmp_cond_padding(
            context, random_2,
        );
        let mut _frame = [0_u8; 32];
        let r10 = _frame.len();
        _frame[r10 - 32] = 0;
        3
    }

    holds!(
        jit_torturous_jumps_imm8_nop_jmp_and_pure_jump_padding,
        jit_torturous_jumps_imm32_nop_jmp_and_jmp_cond_padding,
        jit_torturous_jumps_in_subprog,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_gotol.c:12`, `gotol_small_imm` ("gotol, small_imm"):
/// `r0 = bpf_ktime_get_ns()` other than 0 takes `gotol` to `r0 = 1`, then
/// two more `gotol` to `exit`; 0 takes `r0 = 2`. `__success __success_unpriv
/// __retval(1)`: the kernel loads the program for both loaders.
///
/// The unprivileged loader reads as `gotol_small_imm_unprivileged`: the kernel
/// loads the program for it.
const _: () = {
    #[inline(never)]
    fn gotol_small_imm(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        time: u64,
    ) -> u64 {
        let mut r0 = time;
        if r0 == 0 {
            r0 = 2;
        } else {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn gotol_small_imm_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        time: u64,
    ) -> u64 {
        unprivileged();
        let mut r0 = time;
        if r0 == 0 {
            r0 = 2;
        } else {
            r0 = 1;
        }
        r0
    }

    holds!(gotol_small_imm, gotol_small_imm_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_gotol.c:35`, `gotol_large_imm` ("gotol, large_imm"):
/// `gotol 1f` reaches `gotol 0b`, which jumps back over 40000 `r0 += 1`
/// (`.rept 40000`) to `r0 = 0`, so the program returns 40000 through 40004
/// instructions, past the 4096 (`BPF_MAXINSNS`) an unprivileged loader
/// takes. `__success __failure_unpriv __retval(40000)`: the kernel ends the
/// load for the unprivileged loader.
///
/// The unprivileged loader reads as `gotol_large_imm_unprivileged`: the kernel
/// ends the load for it.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro twice($($body:tt)*) {
        $($body)* $($body)*
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro five($($body:tt)*) {
        $($body)* $($body)* $($body)* $($body)* $($body)*
    }

    #[inline(never)]
    fn gotol_large_imm(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0;
        // 40000 = 5 * 5 * 5 * 5 * 2 * 2 * 2 * 2 * 2 * 2 copies
        five! { five! { five! { five! {
        twice! { twice! { twice! { twice! { twice! { twice! {
            r0 = r0.wrapping_add(1);
        } } } } } }
        } } } }
        r0
    }

    #[inline(never)]
    fn gotol_large_imm_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0;
        // 40000 = 5 * 5 * 5 * 5 * 2 * 2 * 2 * 2 * 2 * 2 copies
        five! { five! { five! { five! {
        twice! { twice! { twice! { twice! { twice! { twice! {
            r0 = r0.wrapping_add(1);
        } } } } } }
        } } } }
        r0
    }

    holds!(gotol_large_imm => [LinuxSafe, XDP]);
    breaks!(gotol_large_imm_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_gotol.c:56`, `dummy_test` ("cpuv4 is not supported by
/// compiler or jit, use a dummy test"): the program of the `#else`
/// branch returns 0. `__success`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn dummy_test(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        0
    }

    holds!(dummy_test => [LinuxSafe, XDP]);
};

/// `progs/verifier_or_jmp32_k.c:13`, `or_jmp32_k` ("or_jmp32_k: bit ops +
/// branch on unknown value"): `w0 = (0xffffffff / 1) & (-1 >> 1) | 2`
/// answers `0x7fffffff`, which fails `w0 != 0x7ffffffd`, reaches `w0 -=
/// 0x7ffffff0` (`0xf`), passes `w0 s>= 0xe`, reaches `w0 -= 0xe` (1), passes
/// `w0 == 1` and stores through the scalar `r0 = 5`. `__failure __msg("R0
/// invalid mem access 'scalar'")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn or_jmp32_k(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        r0 = div64(r0, 1);
        let _r1: u64 = 0;
        let mut r1 = u64::from((-1_i32).cast_unsigned());
        r1 = u64::from(low32(r1) >> 1);
        r0 = u64::from(low32(r0) & low32(r1));
        r0 = u64::from(low32(r0) | 2);
        if low32(r0) == 0x7ffffffd {
            return 1;
        }
        r0 = u64::from(low32(r0).wrapping_sub(0x7ffffff0));
        if low32(r0).cast_signed() < 0xe {
            return 3;
        }
        r0 = u64::from(low32(r0).wrapping_sub(0xe));
        if low32(r0) != 1 {
            return 4;
        }
        let _r0: u64 = 5;
        ended()
    }

    breaks!(or_jmp32_k => [LinuxSafe, XDP]);
};

/// `progs/verifier_jit_convergence.c:24`, `btf_jit_convergence_je_jmp`
/// ("bpf_jit_convergence je <-> jmp"): five `if r0 == 0` to `4` of a random
/// `r0` meet at `l20` past two more random calls; the program looks up the
/// 256-byte value (`struct value_t`) of key 0, and a random `r7` other than
/// 0 bounds `r1 = r7 + 0x98 + (*(u32 *)(value + 0x90) * 0xa8) - r7 + 8` (or
/// `+ 0x10`) by `0xb20`, choosing between the increment of the first value
/// word (`l9`) and the copy of the value word at 4 into `r10 - 8` (`l8`); a
/// random `r7` of 0 with a random `r1` of 0 stores 3 into `r10 - 16`
/// instead. `__success __retval(0) __arch_x86_64 __jited("	pushq	%rbp")`:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn btf_jit_convergence_je_jmp(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
        value: Option<&mut [u8; 256]>,
        random_r7: u64,
        random_r1: u64,
    ) -> u64 {
        let r0 = random;
        'l20: {
            if r0 == 0 {
                break 'l20;
            }
            if r0 == 1 {
                break 'l20;
            }
            if r0 == 2 {
                break 'l20;
            }
            if r0 == 3 {
                break 'l20;
            }
            if r0 == 4 {
                break 'l20;
            }
            // `call bpf_get_prandom_u32` twice, answers the lookup
            // overwrites
        }
        let mut frame = [0_u8; 16];
        let r10 = frame.len();
        let r1: u64 = 0;
        frame[r10 - 8..r10].copy_from_slice(&r1.to_le_bytes());
        let Some(r6) = value else {
            return 0;
        };
        let r0 = random_r7;
        let r7 = r0;
        let goto_l9 = if r0 != 0x0 {
            let mut r1 = r7;
            r1 = r1.wrapping_add(0x98);
            let mut r2 = u64::from(u32::from_le_bytes([
                r6[0x90], r6[0x91], r6[0x92], r6[0x93],
            ]));
            let mut r3 = r7;
            r3 &= 0x1;
            r2 = r2.wrapping_mul(0xa8);
            if r3 != 0x0 {
                r1 = r1.wrapping_add(r2);
                r1 = r1.wrapping_sub(r7);
                r1 = r1.wrapping_add(0x8);
                if r1 <= 0xb20 {
                    r1 = r1.wrapping_add(r7);
                } else {
                    r1 = 0x0;
                }
            } else {
                r1 = r1.wrapping_add(r2);
                r1 = r1.wrapping_sub(r7);
                r1 = r1.wrapping_add(0x10);
                if r1 <= 0xb20 {
                    r1 = r1.wrapping_add(r7);
                } else {
                    r1 = 0x0;
                }
            }
            r1 != 0x0
        } else {
            let r1 = random_r1;
            if r1 == 0x0 {
                let r1: u64 = 0x3;
                frame[r10 - 16..r10 - 8].copy_from_slice(&r1.to_le_bytes());
                return 0;
            }
            true
        };
        if goto_l9 {
            let mut r2 = u64::from_le_bytes([
                r6[0], r6[1], r6[2], r6[3], r6[4], r6[5], r6[6], r6[7],
            ]);
            r2 = r2.wrapping_add(0x1);
            r6[..8].copy_from_slice(&r2.to_le_bytes());
        } else {
            let r1 =
                u64::from(u32::from_le_bytes([r6[4], r6[5], r6[6], r6[7]]));
            frame[r10 - 8..r10].copy_from_slice(&r1.to_le_bytes());
        }
        0
    }

    pending!(btf_jit_convergence_je_jmp => [LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9909` to `:9935`, the `INTERNAL` programs of `tests[]`
/// "JMP_EXIT", "JMP_JA: Unconditional jump: if (true) return 1" and
/// "JMP32_JA: Unconditional jump: if (true) return 1", which `test_bpf` loads
/// through `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9909`, "JMP_EXIT" (`{ { 0, 0x4711 } }`): `w0 = 0x4711; exit` followed by
///   `w0 = 0x4712`, an instruction no edge reaches and the last instruction of
///   the program, which `check_subprogs` ends (`last insn is not an exit or
///   jmp`).
/// - `:9921` and `:9935`, "JMP_JA: Unconditional jump: if (true) return 1" and
///   "JMP32_JA: Unconditional jump: if (true) return 1" (`{ { 0, 1 } }`): `w0 =
///   0`, then `goto +1` (`gotol +1` for the second) over an `exit` no edge
///   reaches, which `check_cfg` ends (`unreachable insn 2`), onto `w0 = 1;
///   exit`; the `exit` stands in the block `unreachable_instruction` guards
///   inside the labeled block of the jump.
///
/// uBPF `validate` admits the three programs, which run to the value of their
/// row, and the kernel ends each of them before it walks a path.
const _: () = {
    #[inline(never)]
    fn jmp_exit(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0 = u64::from(0x4711_u32);
        if unreachable_instruction() {
            let _r0 = u64::from(0x4712_u32);
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn jmp_ja_unconditional_jump_if_true_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        'insn3: {
            if unreachable_instruction() {
                return r0;
            }
            break 'insn3;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp32_ja_unconditional_jump_if_true_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        'insn3: {
            if unreachable_instruction() {
                return r0;
            }
            break 'insn3;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        jmp_exit,
        jmp_ja_unconditional_jump_if_true_return_1,
        jmp32_ja_unconditional_jump_if_true_return_1,
        => [EBPF]
    );
    breaks!(
        jmp_exit,
        jmp_ja_unconditional_jump_if_true_return_1,
        jmp32_ja_unconditional_jump_if_true_return_1,
        => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:14349` to `:14403`, the `INTERNAL` programs of `tests[]`
/// "Short relative jump: offset=0" to "Short relative jump: offset=4"
/// (`{ { 0, 0 } }`, `FLAG_NO_DATA`, `FLAG_VERIFIER_ZEXT`), which `test_bpf`
/// loads through `bpf_prog_select_runtime` with `bpf_check` uncalled: `r0 =
/// 0`, then `if r0 == 0 goto +N` over `N` copies of `w0 += 1` onto `exit`,
/// and past the `exit` the instruction `w0 = -1`, which no edge reaches and
/// which ends the program without an `exit`.
///
/// uBPF `validate` admits each program, which returns 0, and the kernel ends
/// each one before it walks a path (`last insn is not an exit or jmp`): the
/// last instruction stands in the block `unreachable_instruction` guards,
/// right before the expression of the `exit`, and falls into [`ended`].
const _: () = {
    #[inline(never)]
    fn short_relative_jump_offset_0(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        'insn2: {
            if r0 == 0 {
                break 'insn2;
            }
        }
        if unreachable_instruction() {
            let _r0 = u64::from(0xffffffff_u32);
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn short_relative_jump_offset_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        'insn3: {
            if r0 == 0 {
                break 'insn3;
            }
            r0 = u64::from(low32(r0).wrapping_add(1));
        }
        if unreachable_instruction() {
            let _r0 = u64::from(0xffffffff_u32);
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn short_relative_jump_offset_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        'insn4: {
            if r0 == 0 {
                break 'insn4;
            }
            r0 = u64::from(low32(r0).wrapping_add(1));
            r0 = u64::from(low32(r0).wrapping_add(1));
        }
        if unreachable_instruction() {
            let _r0 = u64::from(0xffffffff_u32);
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn short_relative_jump_offset_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        'insn5: {
            if r0 == 0 {
                break 'insn5;
            }
            r0 = u64::from(low32(r0).wrapping_add(1));
            r0 = u64::from(low32(r0).wrapping_add(1));
            r0 = u64::from(low32(r0).wrapping_add(1));
        }
        if unreachable_instruction() {
            let _r0 = u64::from(0xffffffff_u32);
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn short_relative_jump_offset_4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        'insn6: {
            if r0 == 0 {
                break 'insn6;
            }
            r0 = u64::from(low32(r0).wrapping_add(1));
            r0 = u64::from(low32(r0).wrapping_add(1));
            r0 = u64::from(low32(r0).wrapping_add(1));
            r0 = u64::from(low32(r0).wrapping_add(1));
        }
        if unreachable_instruction() {
            let _r0 = u64::from(0xffffffff_u32);
            return ended();
        }
        r0
    }

    holds!(
        short_relative_jump_offset_0,
        short_relative_jump_offset_1,
        short_relative_jump_offset_2,
        short_relative_jump_offset_3,
        short_relative_jump_offset_4,
        => [EBPF]
    );
    breaks!(
        short_relative_jump_offset_0,
        short_relative_jump_offset_1,
        short_relative_jump_offset_2,
        short_relative_jump_offset_3,
        short_relative_jump_offset_4,
        => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9398` to `:9424`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `JMP32_JEQ_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9398`, "JMP32_JEQ_K: Small immediate" (`{ { 0, 123 } }`): the kernel and
///   uBPF load it.
/// - `:9411`, "JMP32_JEQ_K: Large immediate" (`{ { 0, 0xbc614e } }`): the
///   kernel and uBPF load it.
/// - `:9424`, "JMP32_JEQ_K: negative immediate" (`{ { 0, -123 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jeq_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(123_u32);
        'insn4: {
            'insn3: {
                if low32(r0) == 321 {
                    break 'insn3;
                }
                if low32(r0) == 123 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jeq_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xbc614e_u32);
        'insn4: {
            'insn3: {
                if low32(r0) == 24910 {
                    break 'insn3;
                }
                if low32(r0) == 0xbc614e {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jeq_k_negative_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xffffff85_u32);
        'insn4: {
            'insn3: {
                if low32(r0) == 123 {
                    break 'insn3;
                }
                if low32(r0) == 0xffffff85 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(
        jmp32_jeq_k_small_immediate,
        jmp32_jeq_k_large_immediate,
        jmp32_jeq_k_negative_immediate,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9438`, the `INTERNAL` program of `tests[]` whose description
/// opens with `JMP32_JEQ_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9438`, "JMP32_JEQ_X" (`{ { 0, 1234 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jeq_x(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = u64::from(1234_u32);
        let r1 = u64::from(4321_u32);
        'insn6: {
            'insn5: {
                if low32(r0) == low32(r1) {
                    break 'insn5;
                }
                let r1 = u64::from(1234_u32);
                if low32(r0) == low32(r1) {
                    break 'insn6;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(jmp32_jeq_x => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9454` to `:9480`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `JMP32_JNE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9454`, "JMP32_JNE_K: Small immediate" (`{ { 0, 123 } }`): the kernel and
///   uBPF load it.
/// - `:9467`, "JMP32_JNE_K: Large immediate" (`{ { 0, 0xbc614e } }`): the
///   kernel and uBPF load it.
/// - `:9480`, "JMP32_JNE_K: negative immediate" (`{ { 0, -123 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jne_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(123_u32);
        'insn4: {
            'insn3: {
                if low32(r0) != 123 {
                    break 'insn3;
                }
                if low32(r0) != 321 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jne_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xbc614e_u32);
        'insn4: {
            'insn3: {
                if low32(r0) != 0xbc614e {
                    break 'insn3;
                }
                if low32(r0) != 24910 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jne_k_negative_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xffffff85_u32);
        'insn4: {
            'insn3: {
                if low32(r0) != 0xffffff85 {
                    break 'insn3;
                }
                if low32(r0) != 123 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(
        jmp32_jne_k_small_immediate,
        jmp32_jne_k_large_immediate,
        jmp32_jne_k_negative_immediate,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9494`, the `INTERNAL` program of `tests[]` whose description
/// opens with `JMP32_JNE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9494`, "JMP32_JNE_X" (`{ { 0, 1234 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jne_x(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = u64::from(1234_u32);
        let r1 = u64::from(1234_u32);
        'insn6: {
            'insn5: {
                if low32(r0) != low32(r1) {
                    break 'insn5;
                }
                let r1 = u64::from(4321_u32);
                if low32(r0) != low32(r1) {
                    break 'insn6;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(jmp32_jne_x => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9510` to `:9536`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `JMP32_JSET_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9510`, "JMP32_JSET_K: Small immediate" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
/// - `:9523`, "JMP32_JSET_K: Large immediate" (`{ { 0, 0x40000000 } }`): the
///   kernel and uBPF load it.
/// - `:9536`, "JMP32_JSET_K: negative immediate" (`{ { 0, -123 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jset_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(1_u32);
        'insn4: {
            'insn3: {
                if low32(r0) & 2 != 0 {
                    break 'insn3;
                }
                if low32(r0) & 3 != 0 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jset_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0x40000000_u32);
        'insn4: {
            'insn3: {
                if low32(r0) & 0x3fffffff != 0 {
                    break 'insn3;
                }
                if low32(r0) & 0x60000000 != 0 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jset_k_negative_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xffffff85_u32);
        'insn3: {
            if low32(r0) & 0xffffffff != 0 {
                break 'insn3;
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(
        jmp32_jset_k_small_immediate,
        jmp32_jset_k_large_immediate,
        jmp32_jset_k_negative_immediate,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9549`, the `INTERNAL` program of `tests[]` whose description
/// opens with `JMP32_JSET_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9549`, "JMP32_JSET_X" (`{ { 0, 8 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jset_x(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = u64::from(8_u32);
        let r1 = u64::from(7_u32);
        'insn6: {
            'insn5: {
                if low32(r0) & low32(r1) != 0 {
                    break 'insn5;
                }
                let r1 = u64::from(10_u32);
                if low32(r0) != low32(r1) {
                    break 'insn6;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(jmp32_jset_x => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9565` to `:9578`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `JMP32_JGT_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9565`, "JMP32_JGT_K: Small immediate" (`{ { 0, 123 } }`): the kernel and
///   uBPF load it.
/// - `:9578`, "JMP32_JGT_K: Large immediate" (`{ { 0, 0xfffffffe } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jgt_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(123_u32);
        'insn4: {
            'insn3: {
                if low32(r0) > 123 {
                    break 'insn3;
                }
                if low32(r0) > 122 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jgt_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xfffffffe_u32);
        'insn4: {
            'insn3: {
                if low32(r0).gt(&0xffffffff) {
                    break 'insn3;
                }
                if low32(r0) > 0xfffffffd {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(
        jmp32_jgt_k_small_immediate,
        jmp32_jgt_k_large_immediate,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9592`, the `INTERNAL` program of `tests[]` whose description
/// opens with `JMP32_JGT_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9592`, "JMP32_JGT_X" (`{ { 0, 0xfffffffe } }`): the kernel and uBPF load
///   it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jgt_x(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = u64::from(0xfffffffe_u32);
        let r1 = u64::from(0xffffffff_u32);
        'insn6: {
            'insn5: {
                if low32(r0) > low32(r1) {
                    break 'insn5;
                }
                let r1 = u64::from(0xfffffffd_u32);
                if low32(r0) > low32(r1) {
                    break 'insn6;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(jmp32_jgt_x => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9608` to `:9621`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `JMP32_JGE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9608`, "JMP32_JGE_K: Small immediate" (`{ { 0, 123 } }`): the kernel and
///   uBPF load it.
/// - `:9621`, "JMP32_JGE_K: Large immediate" (`{ { 0, 0xfffffffe } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jge_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(123_u32);
        'insn4: {
            'insn3: {
                if low32(r0) >= 124 {
                    break 'insn3;
                }
                if low32(r0) >= 123 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jge_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xfffffffe_u32);
        'insn4: {
            'insn3: {
                if low32(r0) >= 0xffffffff {
                    break 'insn3;
                }
                if low32(r0) >= 0xfffffffe {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(
        jmp32_jge_k_small_immediate,
        jmp32_jge_k_large_immediate,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9635`, the `INTERNAL` program of `tests[]` whose description
/// opens with `JMP32_JGE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9635`, "JMP32_JGE_X" (`{ { 0, 0xfffffffe } }`): the kernel and uBPF load
///   it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jge_x(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = u64::from(0xfffffffe_u32);
        let r1 = u64::from(0xffffffff_u32);
        'insn6: {
            'insn5: {
                if low32(r0) >= low32(r1) {
                    break 'insn5;
                }
                let r1 = u64::from(0xfffffffe_u32);
                if low32(r0) >= low32(r1) {
                    break 'insn6;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(jmp32_jge_x => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9651` to `:9664`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `JMP32_JLT_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9651`, "JMP32_JLT_K: Small immediate" (`{ { 0, 123 } }`): the kernel and
///   uBPF load it.
/// - `:9664`, "JMP32_JLT_K: Large immediate" (`{ { 0, 0xfffffffe } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jlt_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(123_u32);
        'insn4: {
            'insn3: {
                if low32(r0) < 123 {
                    break 'insn3;
                }
                if low32(r0) < 124 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jlt_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xfffffffe_u32);
        'insn4: {
            'insn3: {
                if low32(r0) < 0xfffffffd {
                    break 'insn3;
                }
                if low32(r0) < 0xffffffff {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(
        jmp32_jlt_k_small_immediate,
        jmp32_jlt_k_large_immediate,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9678`, the `INTERNAL` program of `tests[]` whose description
/// opens with `JMP32_JLT_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9678`, "JMP32_JLT_X" (`{ { 0, 0xfffffffe } }`): the kernel and uBPF load
///   it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jlt_x(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = u64::from(0xfffffffe_u32);
        let r1 = u64::from(0xfffffffd_u32);
        'insn6: {
            'insn5: {
                if low32(r0) < low32(r1) {
                    break 'insn5;
                }
                let r1 = u64::from(0xffffffff_u32);
                if low32(r0) < low32(r1) {
                    break 'insn6;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(jmp32_jlt_x => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9694` to `:9707`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `JMP32_JLE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9694`, "JMP32_JLE_K: Small immediate" (`{ { 0, 123 } }`): the kernel and
///   uBPF load it.
/// - `:9707`, "JMP32_JLE_K: Large immediate" (`{ { 0, 0xfffffffe } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jle_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(123_u32);
        'insn4: {
            'insn3: {
                if low32(r0) <= 122 {
                    break 'insn3;
                }
                if low32(r0) <= 123 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jle_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xfffffffe_u32);
        'insn4: {
            'insn3: {
                if low32(r0) <= 0xfffffffd {
                    break 'insn3;
                }
                if low32(r0) <= 0xfffffffe {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(
        jmp32_jle_k_small_immediate,
        jmp32_jle_k_large_immediate,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9721`, the `INTERNAL` program of `tests[]` whose description
/// opens with `JMP32_JLE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9721`, "JMP32_JLE_X" (`{ { 0, 0xfffffffe } }`): the kernel and uBPF load
///   it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jle_x(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = u64::from(0xfffffffe_u32);
        let r1 = u64::from(0xfffffffd_u32);
        'insn6: {
            'insn5: {
                if low32(r0) <= low32(r1) {
                    break 'insn5;
                }
                let r1 = u64::from(0xfffffffe_u32);
                if low32(r0) <= low32(r1) {
                    break 'insn6;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(jmp32_jle_x => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9737` to `:9750`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `JMP32_JSGT_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9737`, "JMP32_JSGT_K: Small immediate" (`{ { 0, -123 } }`): the kernel
///   and uBPF load it.
/// - `:9750`, "JMP32_JSGT_K: Large immediate" (`{ { 0, -12345678 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsgt_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xffffff85_u32);
        'insn4: {
            'insn3: {
                if low32(r0).cast_signed() > -123 {
                    break 'insn3;
                }
                if low32(r0).cast_signed() > -124 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jsgt_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xff439eb2_u32);
        'insn4: {
            'insn3: {
                if low32(r0).cast_signed() > -12345678 {
                    break 'insn3;
                }
                if low32(r0).cast_signed() > -12345679 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(
        jmp32_jsgt_k_small_immediate,
        jmp32_jsgt_k_large_immediate,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9764`, the `INTERNAL` program of `tests[]` whose description
/// opens with `JMP32_JSGT_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9764`, "JMP32_JSGT_X" (`{ { 0, -12345678 } }`): the kernel and uBPF load
///   it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsgt_x(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = u64::from(0xff439eb2_u32);
        let r1 = u64::from(0xff439eb2_u32);
        'insn6: {
            'insn5: {
                if low32(r0).cast_signed() > low32(r1).cast_signed() {
                    break 'insn5;
                }
                let r1 = u64::from(0xff439eb1_u32);
                if low32(r0).cast_signed() > low32(r1).cast_signed() {
                    break 'insn6;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(jmp32_jsgt_x => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9780` to `:9793`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `JMP32_JSGE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9780`, "JMP32_JSGE_K: Small immediate" (`{ { 0, -123 } }`): the kernel
///   and uBPF load it.
/// - `:9793`, "JMP32_JSGE_K: Large immediate" (`{ { 0, -12345678 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsge_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xffffff85_u32);
        'insn4: {
            'insn3: {
                if low32(r0).cast_signed() >= -122 {
                    break 'insn3;
                }
                if low32(r0).cast_signed() >= -123 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jsge_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xff439eb2_u32);
        'insn4: {
            'insn3: {
                if low32(r0).cast_signed() >= -12345677 {
                    break 'insn3;
                }
                if low32(r0).cast_signed() >= -12345678 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(
        jmp32_jsge_k_small_immediate,
        jmp32_jsge_k_large_immediate,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9807`, the `INTERNAL` program of `tests[]` whose description
/// opens with `JMP32_JSGE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9807`, "JMP32_JSGE_X" (`{ { 0, -12345678 } }`): the kernel and uBPF load
///   it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsge_x(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = u64::from(0xff439eb2_u32);
        let r1 = u64::from(0xff439eb3_u32);
        'insn6: {
            'insn5: {
                if low32(r0).cast_signed() >= low32(r1).cast_signed() {
                    break 'insn5;
                }
                let r1 = u64::from(0xff439eb2_u32);
                if low32(r0).cast_signed() >= low32(r1).cast_signed() {
                    break 'insn6;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(jmp32_jsge_x => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9823` to `:9836`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `JMP32_JSLT_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9823`, "JMP32_JSLT_K: Small immediate" (`{ { 0, -123 } }`): the kernel
///   and uBPF load it.
/// - `:9836`, "JMP32_JSLT_K: Large immediate" (`{ { 0, -12345678 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jslt_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xffffff85_u32);
        'insn4: {
            'insn3: {
                if low32(r0).cast_signed() < -123 {
                    break 'insn3;
                }
                if low32(r0).cast_signed() < -122 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jslt_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xff439eb2_u32);
        'insn4: {
            'insn3: {
                if low32(r0).cast_signed() < -12345678 {
                    break 'insn3;
                }
                if low32(r0).cast_signed() < -12345677 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(
        jmp32_jslt_k_small_immediate,
        jmp32_jslt_k_large_immediate,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9850`, the `INTERNAL` program of `tests[]` whose description
/// opens with `JMP32_JSLT_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9850`, "JMP32_JSLT_X" (`{ { 0, -12345678 } }`): the kernel and uBPF load
///   it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jslt_x(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = u64::from(0xff439eb2_u32);
        let r1 = u64::from(0xff439eb2_u32);
        'insn6: {
            'insn5: {
                if low32(r0).cast_signed() < low32(r1).cast_signed() {
                    break 'insn5;
                }
                let r1 = u64::from(0xff439eb3_u32);
                if low32(r0).cast_signed() < low32(r1).cast_signed() {
                    break 'insn6;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(jmp32_jslt_x => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9866` to `:9879`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `JMP32_JSLE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9866`, "JMP32_JSLE_K: Small immediate" (`{ { 0, -123 } }`): the kernel
///   and uBPF load it.
/// - `:9879`, "JMP32_JSLE_K: Large immediate" (`{ { 0, -12345678 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsle_k_small_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xffffff85_u32);
        'insn4: {
            'insn3: {
                if low32(r0).cast_signed() <= -124 {
                    break 'insn3;
                }
                if low32(r0).cast_signed() <= -123 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jsle_k_large_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(0xff439eb2_u32);
        'insn4: {
            'insn3: {
                if low32(r0).cast_signed() <= -12345679 {
                    break 'insn3;
                }
                if low32(r0).cast_signed() <= -12345678 {
                    break 'insn4;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(
        jmp32_jsle_k_small_immediate,
        jmp32_jsle_k_large_immediate,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9893`, the `INTERNAL` program of `tests[]` whose description
/// opens with `JMP32_JSLE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9893`, "JMP32_JSLE_X" (`{ { 0, -12345678 } }`): the kernel and uBPF load
///   it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsle_x(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = u64::from(0xff439eb2_u32);
        let r1 = u64::from(0xff439eb1_u32);
        'insn6: {
            'insn5: {
                if low32(r0).cast_signed() <= low32(r1).cast_signed() {
                    break 'insn5;
                }
                let r1 = u64::from(0xff439eb2_u32);
                if low32(r0).cast_signed() <= low32(r1).cast_signed() {
                    break 'insn6;
                }
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    holds!(jmp32_jsle_x => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9949` to `:9963`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `JMP_JSLT_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9949`, "JMP_JSLT_K: Signed jump: if (-2 < -1) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:9963`, "JMP_JSLT_K: Signed jump: if (-1 < -1) return 0" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jslt_k_signed_jump_if_2_1_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xfffffffffffffffe;
        if r1.cast_signed() >= -1 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jslt_k_signed_jump_if_1_1_return_0(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(1_u32);
        let r1: u64 = 0xffffffffffffffff;
        if r1.cast_signed() >= -1 {
            return r0;
        }
        let r0 = u64::from(0_u32);
        r0
    }

    holds!(
        jmp_jslt_k_signed_jump_if_2_1_return_1,
        jmp_jslt_k_signed_jump_if_1_1_return_0,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9978` to `:9992`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `JMP_JSGT_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9978`, "JMP_JSGT_K: Signed jump: if (-1 > -2) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:9992`, "JMP_JSGT_K: Signed jump: if (-1 > -1) return 0" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jsgt_k_signed_jump_if_1_2_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        if r1.cast_signed() <= -2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsgt_k_signed_jump_if_1_1_return_0(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(1_u32);
        let r1: u64 = 0xffffffffffffffff;
        if r1.cast_signed() <= -1 {
            return r0;
        }
        let r0 = u64::from(0_u32);
        r0
    }

    holds!(
        jmp_jsgt_k_signed_jump_if_1_2_return_1,
        jmp_jsgt_k_signed_jump_if_1_1_return_0,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10007` to `:10055`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JSLE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10007`, "JMP_JSLE_K: Signed jump: if (-2 <= -1) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:10021`, "JMP_JSLE_K: Signed jump: if (-1 <= -1) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:10035`, "JMP_JSLE_K: Signed jump: value walk 1" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:10055`, "JMP_JSLE_K: Signed jump: value walk 2" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jsle_k_signed_jump_if_2_1_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xfffffffffffffffe;
        if r1.cast_signed() > -1 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsle_k_signed_jump_if_1_1_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        if r1.cast_signed() > -1 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsle_k_signed_jump_value_walk_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        'insn11: {
            'insn10: {
                if r1.cast_signed() <= 0 {
                    break 'insn10;
                }
                let r1 = r1.wrapping_sub(1);
                if r1.cast_signed() <= 0 {
                    break 'insn10;
                }
                let r1 = r1.wrapping_sub(1);
                if r1.cast_signed() <= 0 {
                    break 'insn10;
                }
                let r1 = r1.wrapping_sub(1);
                if r1.cast_signed() <= 0 {
                    break 'insn11;
                }
            }
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsle_k_signed_jump_value_walk_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        'insn9: {
            'insn8: {
                if r1.cast_signed() <= 0 {
                    break 'insn8;
                }
                let r1 = r1.wrapping_sub(2);
                if r1.cast_signed() <= 0 {
                    break 'insn8;
                }
                let r1 = r1.wrapping_sub(2);
                if r1.cast_signed() <= 0 {
                    break 'insn9;
                }
            }
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        jmp_jsle_k_signed_jump_if_2_1_return_1,
        jmp_jsle_k_signed_jump_if_1_1_return_1,
        jmp_jsle_k_signed_jump_value_walk_1,
        jmp_jsle_k_signed_jump_value_walk_2,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10074` to `:10122`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JSGE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10074`, "JMP_JSGE_K: Signed jump: if (-1 >= -2) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:10088`, "JMP_JSGE_K: Signed jump: if (-1 >= -1) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:10102`, "JMP_JSGE_K: Signed jump: value walk 1" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:10122`, "JMP_JSGE_K: Signed jump: value walk 2" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jsge_k_signed_jump_if_1_2_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        if r1.cast_signed() < -2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsge_k_signed_jump_if_1_1_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        if r1.cast_signed() < -1 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsge_k_signed_jump_value_walk_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xfffffffffffffffd;
        'insn11: {
            'insn10: {
                if r1.cast_signed() >= 0 {
                    break 'insn10;
                }
                let r1 = r1.wrapping_add(1);
                if r1.cast_signed() >= 0 {
                    break 'insn10;
                }
                let r1 = r1.wrapping_add(1);
                if r1.cast_signed() >= 0 {
                    break 'insn10;
                }
                let r1 = r1.wrapping_add(1);
                if r1.cast_signed() >= 0 {
                    break 'insn11;
                }
            }
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsge_k_signed_jump_value_walk_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xfffffffffffffffd;
        'insn9: {
            'insn8: {
                if r1.cast_signed() >= 0 {
                    break 'insn8;
                }
                let r1 = r1.wrapping_add(2);
                if r1.cast_signed() >= 0 {
                    break 'insn8;
                }
                let r1 = r1.wrapping_add(2);
                if r1.cast_signed() >= 0 {
                    break 'insn9;
                }
            }
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        jmp_jsge_k_signed_jump_if_1_2_return_1,
        jmp_jsge_k_signed_jump_if_1_1_return_1,
        jmp_jsge_k_signed_jump_value_walk_1,
        jmp_jsge_k_signed_jump_value_walk_2,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10141` to `:10155`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JGT_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10141`, "JMP_JGT_K: if (3 > 2) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
/// - `:10155`, "JMP_JGT_K: Unsigned jump: if (-1 > 1) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jgt_k_if_3_2_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 <= 2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jgt_k_unsigned_jump_if_neg_1_gt_1_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        if r1 <= 1 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        jmp_jgt_k_if_3_2_return_1,
        jmp_jgt_k_unsigned_jump_if_neg_1_gt_1_return_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10170`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP_JLT_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10170`, "JMP_JLT_K: if (2 < 3) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jlt_k_if_2_3_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 2;
        if r1 >= 3 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jlt_k_if_2_3_return_1 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:10184`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP_JGT_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10184`, "JMP_JGT_K: Unsigned jump: if (1 < -1) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jgt_k_unsigned_jump_if_1_lt_neg_1_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 1;
        if r1 >= 0xffffffffffffffff {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jgt_k_unsigned_jump_if_1_lt_neg_1_return_1 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:10199`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP_JGE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10199`, "JMP_JGE_K: if (3 >= 2) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jge_k_if_3_2_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 < 2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jge_k_if_3_2_return_1 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:10214`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP_JLE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10214`, "JMP_JLE_K: if (2 <= 3) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jle_k_if_2_3_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 2;
        if r1 > 3 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jle_k_if_2_3_return_1 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:10244`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP_JGE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10244`, "JMP_JGE_K: if (3 >= 3) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jge_k_if_3_3_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 < 3 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jge_k_if_3_3_return_1 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:10274`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP_JLE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10274`, "JMP_JLE_K: if (3 <= 3) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jle_k_if_3_3_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 > 3 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jle_k_if_3_3_return_1 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:10289`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP_JNE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10289`, "JMP_JNE_K: if (3 != 2) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jne_k_if_3_2_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 == 2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jne_k_if_3_2_return_1 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:10304`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP_JEQ_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10304`, "JMP_JEQ_K: if (3 == 3) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jeq_k_if_3_3_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 != 3 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jeq_k_if_3_3_return_1 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:10319` to `:10333`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JSET_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10319`, "JMP_JSET_K: if (0x3 & 0x2) return 1" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:10333`, "JMP_JSET_K: if (0x3 & 0xffffffff) return 1" (`{ { 0, 1 } }`):
///   the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jset_k_if_0x3_0x2_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 & 2 == 0 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jset_k_if_0x3_0xffffffff_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 & 0xffffffffffffffff == 0 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        jmp_jset_k_if_0x3_0x2_return_1,
        jmp_jset_k_if_0x3_0xffffffff_return_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10348` to `:10363`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JSGT_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10348`, "JMP_JSGT_X: Signed jump: if (-1 > -2) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:10363`, "JMP_JSGT_X: Signed jump: if (-1 > -1) return 0" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jsgt_x_signed_jump_if_1_2_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        let r2: u64 = 0xfffffffffffffffe;
        if r1.cast_signed() <= r2.cast_signed() {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsgt_x_signed_jump_if_1_1_return_0(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(1_u32);
        let r1: u64 = 0xffffffffffffffff;
        let r2: u64 = 0xffffffffffffffff;
        if r1.cast_signed() <= r2.cast_signed() {
            return r0;
        }
        let r0 = u64::from(0_u32);
        r0
    }

    holds!(
        jmp_jsgt_x_signed_jump_if_1_2_return_1,
        jmp_jsgt_x_signed_jump_if_1_1_return_0,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10379` to `:10394`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JSLT_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10379`, "JMP_JSLT_X: Signed jump: if (-2 < -1) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:10394`, "JMP_JSLT_X: Signed jump: if (-1 < -1) return 0" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jslt_x_signed_jump_if_2_1_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        let r2: u64 = 0xfffffffffffffffe;
        if r2.cast_signed() >= r1.cast_signed() {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jslt_x_signed_jump_if_1_1_return_0(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(1_u32);
        let r1: u64 = 0xffffffffffffffff;
        let r2: u64 = 0xffffffffffffffff;
        if r1.cast_signed() >= r2.cast_signed() {
            return r0;
        }
        let r0 = u64::from(0_u32);
        r0
    }

    holds!(
        jmp_jslt_x_signed_jump_if_2_1_return_1,
        jmp_jslt_x_signed_jump_if_1_1_return_0,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10410` to `:10425`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JSGE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10410`, "JMP_JSGE_X: Signed jump: if (-1 >= -2) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:10425`, "JMP_JSGE_X: Signed jump: if (-1 >= -1) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jsge_x_signed_jump_if_1_2_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        let r2: u64 = 0xfffffffffffffffe;
        if r1.cast_signed() < r2.cast_signed() {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsge_x_signed_jump_if_1_1_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        let r2: u64 = 0xffffffffffffffff;
        if r1.cast_signed() < r2.cast_signed() {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        jmp_jsge_x_signed_jump_if_1_2_return_1,
        jmp_jsge_x_signed_jump_if_1_1_return_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10441` to `:10456`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JSLE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10441`, "JMP_JSLE_X: Signed jump: if (-2 <= -1) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:10456`, "JMP_JSLE_X: Signed jump: if (-1 <= -1) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jsle_x_signed_jump_if_2_1_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        let r2: u64 = 0xfffffffffffffffe;
        if r2.cast_signed() > r1.cast_signed() {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsle_x_signed_jump_if_1_1_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        let r2: u64 = 0xffffffffffffffff;
        if r1.cast_signed() > r2.cast_signed() {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        jmp_jsle_x_signed_jump_if_2_1_return_1,
        jmp_jsle_x_signed_jump_if_1_1_return_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10472` to `:10487`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JGT_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10472`, "JMP_JGT_X: if (3 > 2) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
/// - `:10487`, "JMP_JGT_X: Unsigned jump: if (-1 > 1) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jgt_x_if_3_2_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 2;
        if r1 <= r2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jgt_x_unsigned_jump_if_1_1_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        let r2: u64 = 1;
        if r1 <= r2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        jmp_jgt_x_if_3_2_return_1,
        jmp_jgt_x_unsigned_jump_if_1_1_return_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10503` to `:10518`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JLT_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10503`, "JMP_JLT_X: if (2 < 3) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
/// - `:10518`, "JMP_JLT_X: Unsigned jump: if (1 < -1) return 1" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jlt_x_if_2_3_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 2;
        if r2 >= r1 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jlt_x_unsigned_jump_if_1_1_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        let r2: u64 = 1;
        if r2 >= r1 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        jmp_jlt_x_if_2_3_return_1,
        jmp_jlt_x_unsigned_jump_if_1_1_return_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10534` to `:10549`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JGE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10534`, "JMP_JGE_X: if (3 >= 2) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
/// - `:10549`, "JMP_JGE_X: if (3 >= 3) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jge_x_if_3_2_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 2;
        if r1 < r2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jge_x_if_3_3_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 3;
        if r1 < r2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        jmp_jge_x_if_3_2_return_1,
        jmp_jge_x_if_3_3_return_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10565` to `:10580`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JLE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10565`, "JMP_JLE_X: if (2 <= 3) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
/// - `:10580`, "JMP_JLE_X: if (3 <= 3) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jle_x_if_2_3_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 2;
        if r2 > r1 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jle_x_if_3_3_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 3;
        if r1 > r2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        jmp_jle_x_if_2_3_return_1,
        jmp_jle_x_if_3_3_return_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10595` to `:10625`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JGE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10595`, "JMP_JGE_X: ldimm64 test 1" (`{ { 0, 0xeeeeeeee } }`): the
///   kernel and uBPF load it.
/// - `:10611`, "JMP_JGE_X: ldimm64 test 2" (`{ { 0, 0xffffffff } }`): the
///   kernel and uBPF load it.
/// - `:10625`, "JMP_JGE_X: ldimm64 test 3" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jge_x_ldimm64_test_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 2;
        'insn8: {
            if r1 >= r2 {
                break 'insn8;
            }
            let _r0: u64 = 0xffffffffffffffff;
        }
        let r0: u64 = 0xeeeeeeeeeeeeeeee;
        r0
    }

    #[inline(never)]
    fn jmp_jge_x_ldimm64_test_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 2;
        'insn6: {
            if r1 >= r2 {
                break 'insn6;
            }
        }
        let r0: u64 = 0xffffffffffffffff;
        r0
    }

    #[inline(never)]
    fn jmp_jge_x_ldimm64_test_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(1_u32);
        let r1: u64 = 3;
        let r2: u64 = 2;
        'insn10: {
            if r1 >= r2 {
                break 'insn10;
            }
            let _r0: u64 = 0xffffffffffffffff;
            r0 = 0xeeeeeeeeeeeeeeee;
        }
        r0
    }

    holds!(
        jmp_jge_x_ldimm64_test_1,
        jmp_jge_x_ldimm64_test_2,
        jmp_jge_x_ldimm64_test_3,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10640` to `:10669`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JLE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10640`, "JMP_JLE_X: ldimm64 test 1" (`{ { 0, 0xeeeeeeee } }`): the
///   kernel and uBPF load it.
/// - `:10655`, "JMP_JLE_X: ldimm64 test 2" (`{ { 0, 0xffffffff } }`): the
///   kernel and uBPF load it.
/// - `:10669`, "JMP_JLE_X: ldimm64 test 3" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jle_x_ldimm64_test_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 2;
        'insn8: {
            if r2 <= r1 {
                break 'insn8;
            }
            let _r0: u64 = 0xffffffffffffffff;
        }
        let r0: u64 = 0xeeeeeeeeeeeeeeee;
        r0
    }

    #[inline(never)]
    fn jmp_jle_x_ldimm64_test_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 2;
        'insn6: {
            if r2 <= r1 {
                break 'insn6;
            }
        }
        let r0: u64 = 0xffffffffffffffff;
        r0
    }

    #[inline(never)]
    fn jmp_jle_x_ldimm64_test_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = u64::from(1_u32);
        let r1: u64 = 3;
        let r2: u64 = 2;
        'insn10: {
            if r2 <= r1 {
                break 'insn10;
            }
            let _r0: u64 = 0xffffffffffffffff;
            r0 = 0xeeeeeeeeeeeeeeee;
        }
        r0
    }

    holds!(
        jmp_jle_x_ldimm64_test_1,
        jmp_jle_x_ldimm64_test_2,
        jmp_jle_x_ldimm64_test_3,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10685`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP_JNE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10685`, "JMP_JNE_X: if (3 != 2) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jne_x_if_3_2_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 2;
        if r1 == r2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jne_x_if_3_2_return_1 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:10701`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP_JEQ_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10701`, "JMP_JEQ_X: if (3 == 3) return 1" (`{ { 0, 1 } }`): the kernel
///   and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jeq_x_if_3_3_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 3;
        if r1 != r2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jeq_x_if_3_3_return_1 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:10717` to `:10732`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JMP_JSET_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:10717`, "JMP_JSET_X: if (0x3 & 0x2) return 1" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:10732`, "JMP_JSET_X: if (0x3 & 0xffffffff) return 1" (`{ { 0, 1 } }`):
///   the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp_jset_x_if_0x3_0x2_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 2;
        if r1 & r2 == 0 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jset_x_if_0x3_0xffffffff_return_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 0xffffffff;
        if r1 & r2 == 0 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        jmp_jset_x_if_0x3_0x2_return_1,
        jmp_jset_x_if_0x3_0xffffffff_return_1,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:11857` to `:11932`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `JNE`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:11857`, "JNE signed compare, test 1" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
/// - `:11873`, "JNE signed compare, test 2" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
/// - `:11889`, "JNE signed compare, test 3" (`{ { 0, 2 } }`): the kernel and
///   uBPF load it.
/// - `:11906`, "JNE signed compare, test 4" (`{ { 0, 2 } }`): the kernel and
///   uBPF load it.
/// - `:11919`, "JNE signed compare, test 5" (`{ { 0, 1 } }`): the kernel and
///   uBPF load it.
/// - `:11932`, "JNE signed compare, test 6" (`{ { 0, 2 } }`): the kernel and
///   uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jne_signed_compare_test_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = u64::from(0xfefbbc12_u32);
        let r3 = u64::from(0xffff0000_u32);
        let r2 = r1;
        let r2 = r2 & r3;
        let mut r0 = u64::from(1_u32);
        'insn7: {
            if r2 != 0xfffffffffefb0000 {
                break 'insn7;
            }
            r0 = u64::from(2_u32);
        }
        r0
    }

    #[inline(never)]
    fn jne_signed_compare_test_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = u64::from(0xfefbbc12_u32);
        let r3 = u64::from(0xffff0000_u32);
        let r2 = r1;
        let r2 = r2 & r3;
        let mut r0 = u64::from(1_u32);
        'insn7: {
            if r2 != 0xfffffffffefb0000 {
                break 'insn7;
            }
            r0 = u64::from(2_u32);
        }
        r0
    }

    #[inline(never)]
    fn jne_signed_compare_test_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = u64::from(0xfefbbc12_u32);
        let r3 = u64::from(0xffff0000_u32);
        let r4 = u64::from(0xfefb0000_u32);
        let r2 = r1;
        let r2 = r2 & r3;
        let mut r0 = u64::from(1_u32);
        'insn8: {
            if r2 != r4 {
                break 'insn8;
            }
            r0 = u64::from(2_u32);
        }
        r0
    }

    #[inline(never)]
    fn jne_signed_compare_test_4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1: u64 = 0xfffffffffefb0000;
        let mut r0 = u64::from(1_u32);
        'insn5: {
            if r1 != 0xfffffffffefb0000 {
                break 'insn5;
            }
            r0 = u64::from(2_u32);
        }
        r0
    }

    #[inline(never)]
    fn jne_signed_compare_test_5(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1: u64 = 0xfefb0000;
        let mut r0 = u64::from(1_u32);
        'insn5: {
            if r1 != 0xfffffffffefb0000 {
                break 'insn5;
            }
            r0 = u64::from(2_u32);
        }
        r0
    }

    #[inline(never)]
    fn jne_signed_compare_test_6(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1: u64 = 0x7efb0000;
        let mut r0 = u64::from(1_u32);
        'insn5: {
            if r1 != 0x7efb0000 {
                break 'insn5;
            }
            r0 = u64::from(2_u32);
        }
        r0
    }

    holds!(
        jne_signed_compare_test_1,
        jne_signed_compare_test_2,
        jne_signed_compare_test_3,
        jne_signed_compare_test_4,
        jne_signed_compare_test_5,
        jne_signed_compare_test_6,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12308`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JEQ_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12308`, "JMP32_JEQ_K: operand preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jeq_k_operand_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        'insn5: {
            if low32(r0) == 1234 {
                break 'insn5;
            }
            break 'insn5;
        }
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jeq_k_operand_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12309`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JNE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12309`, "JMP32_JNE_K: operand preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jne_k_operand_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        'insn5: {
            if low32(r0) != 1234 {
                break 'insn5;
            }
            break 'insn5;
        }
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jne_k_operand_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12310`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JSET_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12310`, "JMP32_JSET_K: operand preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jset_k_operand_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        'insn5: {
            if low32(r0) & 1234 != 0 {
                break 'insn5;
            }
            break 'insn5;
        }
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jset_k_operand_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12311`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JGT_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12311`, "JMP32_JGT_K: operand preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jgt_k_operand_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        'insn5: {
            if low32(r0) > 1234 {
                break 'insn5;
            }
            break 'insn5;
        }
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jgt_k_operand_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12312`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JGE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12312`, "JMP32_JGE_K: operand preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jge_k_operand_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        'insn5: {
            if low32(r0) >= 1234 {
                break 'insn5;
            }
            break 'insn5;
        }
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jge_k_operand_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12313`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JLT_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12313`, "JMP32_JLT_K: operand preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jlt_k_operand_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        'insn5: {
            if low32(r0) < 1234 {
                break 'insn5;
            }
            break 'insn5;
        }
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jlt_k_operand_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12314`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JLE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12314`, "JMP32_JLE_K: operand preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jle_k_operand_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        'insn5: {
            if low32(r0) <= 1234 {
                break 'insn5;
            }
            break 'insn5;
        }
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jle_k_operand_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12315`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JSGT_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12315`, "JMP32_JSGT_K: operand preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsgt_k_operand_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        'insn5: {
            if low32(r0).cast_signed() > 1234 {
                break 'insn5;
            }
            break 'insn5;
        }
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jsgt_k_operand_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12316`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JSGE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12316`, "JMP32_JSGE_K: operand preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsge_k_operand_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        'insn5: {
            if low32(r0).cast_signed() >= 1234 {
                break 'insn5;
            }
            break 'insn5;
        }
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jsge_k_operand_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12317`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JSLT_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12317`, "JMP32_JSLT_K: operand preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jslt_k_operand_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        'insn5: {
            if low32(r0).cast_signed() < 1234 {
                break 'insn5;
            }
            break 'insn5;
        }
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jslt_k_operand_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12318`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JSLE_K`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12318`, "JMP32_JSLE_K: operand preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsle_k_operand_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        'insn5: {
            if low32(r0).cast_signed() <= 1234 {
                break 'insn5;
            }
            break 'insn5;
        }
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jsle_k_operand_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12343`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JEQ_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12343`, "JMP32_JEQ_X: operands preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jeq_x_operands_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1: u64 = 0xfedcba9876543210;
        let r2 = r0;
        let r3 = r1;
        'insn8: {
            if low32(r0) == 1 {
                break 'insn8;
            }
            break 'insn8;
        }
        let r0 = r0.wrapping_sub(r2);
        let r1 = r1.wrapping_sub(r3);
        let r0 = r0 | r1;
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jeq_x_operands_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12344`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JNE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12344`, "JMP32_JNE_X: operands preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jne_x_operands_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1: u64 = 0xfedcba9876543210;
        let r2 = r0;
        let r3 = r1;
        'insn8: {
            if low32(r0) != 1 {
                break 'insn8;
            }
            break 'insn8;
        }
        let r0 = r0.wrapping_sub(r2);
        let r1 = r1.wrapping_sub(r3);
        let r0 = r0 | r1;
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jne_x_operands_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12345`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JSET_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12345`, "JMP32_JSET_X: operands preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jset_x_operands_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1: u64 = 0xfedcba9876543210;
        let r2 = r0;
        let r3 = r1;
        'insn8: {
            if low32(r0) & 1 != 0 {
                break 'insn8;
            }
            break 'insn8;
        }
        let r0 = r0.wrapping_sub(r2);
        let r1 = r1.wrapping_sub(r3);
        let r0 = r0 | r1;
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jset_x_operands_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12346`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JGT_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12346`, "JMP32_JGT_X: operands preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jgt_x_operands_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1: u64 = 0xfedcba9876543210;
        let r2 = r0;
        let r3 = r1;
        'insn8: {
            if low32(r0) > 1 {
                break 'insn8;
            }
            break 'insn8;
        }
        let r0 = r0.wrapping_sub(r2);
        let r1 = r1.wrapping_sub(r3);
        let r0 = r0 | r1;
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jgt_x_operands_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12347`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JGE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12347`, "JMP32_JGE_X: operands preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jge_x_operands_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1: u64 = 0xfedcba9876543210;
        let r2 = r0;
        let r3 = r1;
        'insn8: {
            if low32(r0) >= 1 {
                break 'insn8;
            }
            break 'insn8;
        }
        let r0 = r0.wrapping_sub(r2);
        let r1 = r1.wrapping_sub(r3);
        let r0 = r0 | r1;
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jge_x_operands_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12348`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JLT_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12348`, "JMP32_JLT_X: operands preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jlt_x_operands_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1: u64 = 0xfedcba9876543210;
        let r2 = r0;
        let r3 = r1;
        'insn8: {
            if low32(r0) < 1 {
                break 'insn8;
            }
            break 'insn8;
        }
        let r0 = r0.wrapping_sub(r2);
        let r1 = r1.wrapping_sub(r3);
        let r0 = r0 | r1;
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jlt_x_operands_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12349`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JLE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12349`, "JMP32_JLE_X: operands preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jle_x_operands_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1: u64 = 0xfedcba9876543210;
        let r2 = r0;
        let r3 = r1;
        'insn8: {
            if low32(r0) <= 1 {
                break 'insn8;
            }
            break 'insn8;
        }
        let r0 = r0.wrapping_sub(r2);
        let r1 = r1.wrapping_sub(r3);
        let r0 = r0 | r1;
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jle_x_operands_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12350`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JSGT_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12350`, "JMP32_JSGT_X: operands preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsgt_x_operands_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1: u64 = 0xfedcba9876543210;
        let r2 = r0;
        let r3 = r1;
        'insn8: {
            if low32(r0).cast_signed() > 1 {
                break 'insn8;
            }
            break 'insn8;
        }
        let r0 = r0.wrapping_sub(r2);
        let r1 = r1.wrapping_sub(r3);
        let r0 = r0 | r1;
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jsgt_x_operands_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12351`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JSGE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12351`, "JMP32_JSGE_X: operands preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsge_x_operands_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1: u64 = 0xfedcba9876543210;
        let r2 = r0;
        let r3 = r1;
        'insn8: {
            if low32(r0).cast_signed() >= 1 {
                break 'insn8;
            }
            break 'insn8;
        }
        let r0 = r0.wrapping_sub(r2);
        let r1 = r1.wrapping_sub(r3);
        let r0 = r0 | r1;
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jsge_x_operands_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12352`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JSLT_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12352`, "JMP32_JSLT_X: operands preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jslt_x_operands_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1: u64 = 0xfedcba9876543210;
        let r2 = r0;
        let r3 = r1;
        'insn8: {
            if low32(r0).cast_signed() < 1 {
                break 'insn8;
            }
            break 'insn8;
        }
        let r0 = r0.wrapping_sub(r2);
        let r1 = r1.wrapping_sub(r3);
        let r0 = r0 | r1;
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jslt_x_operands_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12353`, the `INTERNAL` program of `tests[]` whose
/// description opens with `JMP32_JSLE_X`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12353`, "JMP32_JSLE_X: operands preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsle_x_operands_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789acbdef;
        let r1: u64 = 0xfedcba9876543210;
        let r2 = r0;
        let r3 = r1;
        'insn8: {
            if low32(r0).cast_signed() <= 1 {
                break 'insn8;
            }
            break 'insn8;
        }
        let r0 = r0.wrapping_sub(r2);
        let r1 = r1.wrapping_sub(r3);
        let r0 = r0 | r1;
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(jmp32_jsle_x_operands_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:14120` to `:14336`, the `INTERNAL` programs of `tests[]`
/// under "Conditional jumps with constant decision", which `test_bpf` loads
/// through `bpf_prog_select_runtime` with `bpf_check` uncalled: `r0 = 1`, then
/// a jump over `r0 = 0` on a comparison of `r1`, the context pointer the socket
/// filter receives, with an immediate at the end of the range of the comparison
/// or with itself, so the comparison takes one side for every value of the
/// register, then `exit`.
///
/// - `:14120`, "JMP_JSET_K: imm = 0 -> never taken" (`{ { 0, 0 } }`, ``): the
///   kernel and uBPF load it.
/// - `:14132`, "JMP_JLT_K: imm = 0 -> never taken" (`{ { 0, 0 } }`, ``): the
///   kernel and uBPF load it.
/// - `:14144`, "JMP_JGE_K: imm = 0 -> always taken" (`{ { 0, 1 } }`, ``): the
///   kernel and uBPF load it.
/// - `:14156`, "JMP_JGT_K: imm = 0xffffffff -> never taken" (`{ { 0, 0 } }`,
///   ``): the kernel and uBPF load it.
/// - `:14168`, "JMP_JLE_K: imm = 0xffffffff -> always taken" (`{ { 0, 1 } }`,
///   ``): the kernel and uBPF load it.
/// - `:14180`, "JMP32_JSGT_K: imm = 0x7fffffff -> never taken" (`{ { 0, 0 } }`,
///   ``): the kernel and uBPF load it.
/// - `:14192`, "JMP32_JSGE_K: imm = -0x80000000 -> always taken" (`{ { 0, 1 }
///   }`, ``): the kernel and uBPF load it.
/// - `:14204`, "JMP32_JSLT_K: imm = -0x80000000 -> never taken" (`{ { 0, 0 }
///   }`, ``): the kernel and uBPF load it.
/// - `:14216`, "JMP32_JSLE_K: imm = 0x7fffffff -> always taken" (`{ { 0, 1 }
///   }`, ``): the kernel and uBPF load it.
/// - `:14228`, "JMP_JEQ_X: dst = src -> always taken" (`{ { 0, 1 } }`, ``): the
///   kernel and uBPF load it.
/// - `:14240`, "JMP_JGE_X: dst = src -> always taken" (`{ { 0, 1 } }`, ``): the
///   kernel and uBPF load it.
/// - `:14252`, "JMP_JLE_X: dst = src -> always taken" (`{ { 0, 1 } }`, ``): the
///   kernel and uBPF load it.
/// - `:14264`, "JMP_JSGE_X: dst = src -> always taken" (`{ { 0, 1 } }`, ``):
///   the kernel and uBPF load it.
/// - `:14276`, "JMP_JSLE_X: dst = src -> always taken" (`{ { 0, 1 } }`, ``):
///   the kernel and uBPF load it.
/// - `:14288`, "JMP_JNE_X: dst = src -> never taken" (`{ { 0, 0 } }`, ``): the
///   kernel and uBPF load it.
/// - `:14300`, "JMP_JGT_X: dst = src -> never taken" (`{ { 0, 0 } }`, ``): the
///   kernel and uBPF load it.
/// - `:14312`, "JMP_JLT_X: dst = src -> never taken" (`{ { 0, 0 } }`, ``): the
///   kernel and uBPF load it.
/// - `:14324`, "JMP_JSGT_X: dst = src -> never taken" (`{ { 0, 0 } }`, ``): the
///   kernel and uBPF load it.
/// - `:14336`, "JMP_JSLT_X: dst = src -> never taken" (`{ { 0, 0 } }`, ``): the
///   kernel and uBPF load it.
///
/// `bpf_check` walks the comparison of the context pointer for a socket filter
/// of the privileged loader, which compares a pointer with a number or with
/// itself, and uBPF `validate` admits the same instructions. The comparison
/// reads the address the context pointer holds; a comparison of a register with
/// itself reads one local `r1v` on both sides, and a comparison the width of
/// its operands settles reads in the method form of the comparison (`gt`, `le`,
/// `lt`, `ge`).
const _: () = {
    #[inline(never)]
    fn jmp_jset_k_imm_0_never_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        'insn3: {
            if address(r1) & 0 != 0 {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jlt_k_imm_0_never_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        'insn3: {
            if address(r1).lt(&0) {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jge_k_imm_0_always_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        'insn3: {
            if address(r1).ge(&0) {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jgt_k_imm_0xffffffff_never_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        'insn3: {
            if address(r1).gt(&0xffffffffffffffff) {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jle_k_imm_0xffffffff_always_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        'insn3: {
            if address(r1).le(&0xffffffffffffffff) {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jsgt_k_imm_0x7fffffff_never_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        'insn3: {
            if low32(address(r1)).cast_signed().gt(&2147483647) {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jsge_k_imm_0x80000000_always_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        'insn3: {
            if low32(address(r1)).cast_signed().ge(&-2147483648) {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jslt_k_imm_0x80000000_never_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        'insn3: {
            if low32(address(r1)).cast_signed().lt(&-2147483648) {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp32_jsle_k_imm_0x7fffffff_always_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        'insn3: {
            if low32(address(r1)).cast_signed().le(&2147483647) {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jeq_x_dst_src_always_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        let r1v = address(r1);
        'insn3: {
            if r1v == r1v {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jge_x_dst_src_always_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        let r1v = address(r1);
        'insn3: {
            if r1v >= r1v {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jle_x_dst_src_always_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        let r1v = address(r1);
        'insn3: {
            if r1v <= r1v {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jsge_x_dst_src_always_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        let r1v = address(r1).cast_signed();
        'insn3: {
            if r1v >= r1v {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jsle_x_dst_src_always_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        let r1v = address(r1).cast_signed();
        'insn3: {
            if r1v <= r1v {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jne_x_dst_src_never_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        let r1v = address(r1);
        'insn3: {
            if r1v != r1v {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jgt_x_dst_src_never_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        let r1v = address(r1);
        'insn3: {
            if r1v > r1v {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jlt_x_dst_src_never_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        let r1v = address(r1);
        'insn3: {
            if r1v < r1v {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jsgt_x_dst_src_never_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        let r1v = address(r1).cast_signed();
        'insn3: {
            if r1v > r1v {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jslt_x_dst_src_never_taken(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_ref(context).cast::<u8>();
        let mut r0: u64 = 1;
        let r1v = address(r1).cast_signed();
        'insn3: {
            if r1v < r1v {
                break 'insn3;
            }
            r0 = 0;
        }
        r0
    }

    pending!(
        jmp_jset_k_imm_0_never_taken,
        jmp_jlt_k_imm_0_never_taken,
        jmp_jge_k_imm_0_always_taken,
        jmp_jgt_k_imm_0xffffffff_never_taken,
        jmp_jle_k_imm_0xffffffff_always_taken,
        jmp32_jsgt_k_imm_0x7fffffff_never_taken,
        jmp32_jsge_k_imm_0x80000000_always_taken,
        jmp32_jslt_k_imm_0x80000000_never_taken,
        jmp32_jsle_k_imm_0x7fffffff_always_taken,
        jmp_jeq_x_dst_src_always_taken,
        jmp_jge_x_dst_src_always_taken,
        jmp_jle_x_dst_src_always_taken,
        jmp_jsge_x_dst_src_always_taken,
        jmp_jsle_x_dst_src_always_taken,
        jmp_jne_x_dst_src_never_taken,
        jmp_jgt_x_dst_src_never_taken,
        jmp_jlt_x_dst_src_never_taken,
        jmp_jsgt_x_dst_src_never_taken,
        jmp_jslt_x_dst_src_never_taken,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:10229` and `:10259`, the `INTERNAL` programs of `tests[]`
/// "JMP_JGT_K: if (3 > 2) return 1 (jump backwards)" and "JMP_JGT_K: if (2 <
/// 3) return 1 (jump backwards)" (`{ { 0, 1 } }`), which `test_bpf` loads
/// through `bpf_prog_select_runtime` with `bpf_check` uncalled: `goto +2`
/// over `out: w0 = 1; exit` onto `start: w0 = 0`, the `ld_imm64` of 3 (2)
/// into `r1`, and `if r1 > 2 goto out` (`if r1 < 3 goto out`), a jump back
/// onto the two instructions of `out`, then `exit`.
///
/// The backward jump onto `out`, which ends in `exit`, reads as those
/// instructions placed after the jump, so the first `goto +2` lands on
/// `start` with nothing between: `bpf_check` walks the back-edge for the
/// privileged loader, which the constant comparison takes once, and uBPF
/// `validate` admits both programs. The kernel and uBPF load them.
const _: () = {
    #[inline(never)]
    fn jmp_jgt_k_if_3_2_return_1_jump_backwards(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 > 2 {
            let r0 = u64::from(1_u32);
            return r0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jgt_k_if_2_3_return_1_jump_backwards(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 2;
        if r1 < 3 {
            let r0 = u64::from(1_u32);
            return r0;
        }
        r0
    }

    holds!(
        jmp_jgt_k_if_3_2_return_1_jump_backwards,
        jmp_jgt_k_if_2_3_return_1_jump_backwards,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:13719` to `:13809`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_jmp_<op>_imm` writes through `__bpf_fill_jmp_imm(self, op)`
/// (`{ { 0, 1 } }`, `FLAG_NO_DATA`, `NR_PATTERN_RUNS`), which `test_bpf`
/// loads through `bpf_prog_select_runtime` with `bpf_check` uncalled: `r0 =
/// 0`, then for each operand pair of [`fill_pattern`] over 64 destination and
/// 32 source bits (blocks 1 and 5, 14112 pairs) the group of
/// `__bpf_emit_jmp_imm`, `w0 = match` with the answer of
/// `__bpf_match_jmp_cond` on `dst` and `(s32)imm`, `r1 = dst ll` and the tail
/// of [`decided`] on `if r1 <op> imm`; then `r0 = 1; exit`. The huge bodies
/// of the block:
///
/// - `:13719`, "JMP_JSET_K: all immediate value magnitudes", 75703
///   instructions.
/// - `:13728`, "JMP_JEQ_K: all immediate value magnitudes", 84285 instructions.
/// - `:13737`, "JMP_JNE_K: all immediate value magnitudes", 70953 instructions.
/// - `:13746`, "JMP_JGT_K: all immediate value magnitudes", 77799 instructions.
/// - `:13755`, "JMP_JGE_K: all immediate value magnitudes", 77409 instructions.
/// - `:13764`, "JMP_JLT_K: all immediate value magnitudes", 77829 instructions.
/// - `:13773`, "JMP_JLE_K: all immediate value magnitudes", 77439 instructions.
/// - `:13782`, "JMP_JSGT_K: all immediate value magnitudes", 77809
///   instructions.
/// - `:13791`, "JMP_JSGE_K: all immediate value magnitudes", 77419
///   instructions.
/// - `:13800`, "JMP_JSLT_K: all immediate value magnitudes", 77819
///   instructions.
/// - `:13809`, "JMP_JSLE_K: all immediate value magnitudes", 77429
///   instructions.
///
/// uBPF `validate` ends each program at its count (`too many instructions
/// (max 65536)`), and `bpf_check` walks the instructions as constants for a
/// socket filter of the privileged loader, each comparison taking the side its
/// constants decide, below the 1000000 of `BPF_COMPLEXITY_LIMIT_INSNS`: uBPF
/// ends each load and the kernel loads each program, the kernel reading under
/// the name plus `_kernel`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro immediates($($line:literal $name:ident / $kernel:ident: $op:ident;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                ended()
            }

            #[inline(never)]
            fn $kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let _r0: u64 = 0;
                let mut r0: u64;
                fill_pattern!(64, 32, 1, 5, |dst, src| {
                    let imm = low32(src.cast_unsigned()).cast_signed();
                    let k = i64::from(imm).cast_unsigned();
                    let matched = jmp_match(dst, i64::from(imm), $op);
                    r0 = u64::from(u32::from(matched));
                    let r1 = dst.cast_unsigned();
                    decided!(r0, matched, taken!(64 $op r1, k));
                });
                r0 = 1;
                r0
            }
        )+

        breaks!($($name),+ => [EBPF]);
        pending!($($kernel),+ => [LinuxSafe, XDP]);
    }

    immediates! {
        13719 jmp_jset_k_all_immediate_value_magnitudes
            / jmp_jset_k_all_immediate_value_magnitudes_kernel: BPF_JSET;
        13728 jmp_jeq_k_all_immediate_value_magnitudes
            / jmp_jeq_k_all_immediate_value_magnitudes_kernel: BPF_JEQ;
        13737 jmp_jne_k_all_immediate_value_magnitudes
            / jmp_jne_k_all_immediate_value_magnitudes_kernel: BPF_JNE;
        13746 jmp_jgt_k_all_immediate_value_magnitudes
            / jmp_jgt_k_all_immediate_value_magnitudes_kernel: BPF_JGT;
        13755 jmp_jge_k_all_immediate_value_magnitudes
            / jmp_jge_k_all_immediate_value_magnitudes_kernel: BPF_JGE;
        13764 jmp_jlt_k_all_immediate_value_magnitudes
            / jmp_jlt_k_all_immediate_value_magnitudes_kernel: BPF_JLT;
        13773 jmp_jle_k_all_immediate_value_magnitudes
            / jmp_jle_k_all_immediate_value_magnitudes_kernel: BPF_JLE;
        13782 jmp_jsgt_k_all_immediate_value_magnitudes
            / jmp_jsgt_k_all_immediate_value_magnitudes_kernel: BPF_JSGT;
        13791 jmp_jsge_k_all_immediate_value_magnitudes
            / jmp_jsge_k_all_immediate_value_magnitudes_kernel: BPF_JSGE;
        13800 jmp_jslt_k_all_immediate_value_magnitudes
            / jmp_jslt_k_all_immediate_value_magnitudes_kernel: BPF_JSLT;
        13809 jmp_jsle_k_all_immediate_value_magnitudes
            / jmp_jsle_k_all_immediate_value_magnitudes_kernel: BPF_JSLE;
    }
};

/// `lib/test_bpf.c:13919` to `:14009`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_jmp32_<op>_imm` writes through `__bpf_fill_jmp32_imm(self,
/// op)` (`{ { 0, 1 } }`, `FLAG_NO_DATA`, `NR_PATTERN_RUNS`), which `test_bpf`
/// loads through `bpf_prog_select_runtime` with `bpf_check` uncalled: `r0 =
/// 0`, then for each operand pair of [`fill_pattern`] over 64 destination and
/// 32 source bits (blocks 1 and 5, 14112 pairs) the group of
/// `__bpf_emit_jmp32_imm`, `r1 = dst ll` and the tail of [`decided`] on `if
/// w1 <op> imm` with the answer of `__bpf_match_jmp_cond` on `(s32)dst` and
/// `(s32)imm`; then `r0 = 1; exit`. The huge bodies of the block:
///
/// - `:13919`, "JMP32_JSET_K: all immediate value magnitudes", 64127
///   instructions.
/// - `:13928`, "JMP32_JEQ_K: all immediate value magnitudes", 70131
///   instructions.
/// - `:13937`, "JMP32_JNE_K: all immediate value magnitudes", 56883
///   instructions.
/// - `:13946`, "JMP32_JGT_K: all immediate value magnitudes", 65935
///   instructions.
/// - `:13955`, "JMP32_JGE_K: all immediate value magnitudes", 65503
///   instructions.
/// - `:13964`, "JMP32_JLT_K: all immediate value magnitudes", 61511
///   instructions.
/// - `:13973`, "JMP32_JLE_K: all immediate value magnitudes", 61079
///   instructions.
/// - `:13982`, "JMP32_JSGT_K: all immediate value magnitudes", 63785
///   instructions.
/// - `:13991`, "JMP32_JSGE_K: all immediate value magnitudes", 63353
///   instructions.
/// - `:14000`, "JMP32_JSLT_K: all immediate value magnitudes", 63661
///   instructions.
/// - `:14009`, "JMP32_JSLE_K: all immediate value magnitudes", 63229
///   instructions.
///
/// `bpf_check` walks the instructions as constants for a socket filter of the
/// privileged loader, below the 1000000 of `BPF_COMPLEXITY_LIMIT_INSNS`, and
/// uBPF `validate` admits the nine programs below its 65536 instructions:
/// the kernel loads each program, and uBPF loads the nine and ends
/// "JMP32_JEQ_K" and "JMP32_JGT_K" at their count (`too many instructions
/// (max 65536)`), whose kernel readings stand under the name plus `_kernel`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro program($op:ident) {{
        let r0: u64 = 0;
        fill_pattern!(64, 32, 1, 5, |dst, src| {
            let imm = low32(src.cast_unsigned()).cast_signed();
            let k = i64::from(imm).cast_unsigned();
            let narrow = i64::from(low32(dst.cast_unsigned()).cast_signed());
            let matched = jmp_match(narrow, i64::from(imm), $op);
            let r1 = dst.cast_unsigned();
            decided!(r0, matched, taken!(32 $op r1, k));
        });
        let r0: u64 = 1;
        r0
    }}

    #[rustc_macro_transparency = "semiopaque"]
    macro loaded($($line:literal $name:ident: $op:ident;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                program!($op)
            }
        )+

        pending!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro counted($($line:literal $name:ident / $kernel:ident: $op:ident;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                ended()
            }

            #[inline(never)]
            fn $kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                program!($op)
            }
        )+

        breaks!($($name),+ => [EBPF]);
        pending!($($kernel),+ => [LinuxSafe, XDP]);
    }

    loaded! {
        13919 jmp32_jset_k_all_immediate_value_magnitudes: BPF_JSET;
        13937 jmp32_jne_k_all_immediate_value_magnitudes: BPF_JNE;
        13955 jmp32_jge_k_all_immediate_value_magnitudes: BPF_JGE;
        13964 jmp32_jlt_k_all_immediate_value_magnitudes: BPF_JLT;
        13973 jmp32_jle_k_all_immediate_value_magnitudes: BPF_JLE;
        13982 jmp32_jsgt_k_all_immediate_value_magnitudes: BPF_JSGT;
        13991 jmp32_jsge_k_all_immediate_value_magnitudes: BPF_JSGE;
        14000 jmp32_jslt_k_all_immediate_value_magnitudes: BPF_JSLT;
        14009 jmp32_jsle_k_all_immediate_value_magnitudes: BPF_JSLE;
    }

    counted! {
        13928 jmp32_jeq_k_all_immediate_value_magnitudes
            / jmp32_jeq_k_all_immediate_value_magnitudes_kernel: BPF_JEQ;
        13946 jmp32_jgt_k_all_immediate_value_magnitudes
            / jmp32_jgt_k_all_immediate_value_magnitudes_kernel: BPF_JGT;
    }
};

/// `lib/test_bpf.c:13819` to `:14109`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_jmp_<op>_reg` and `bpf_fill_jmp32_<op>_reg` write through
/// `__bpf_fill_jmp_reg(self, op)` and `__bpf_fill_jmp32_reg(self, op)` (`{ {
/// 0, 1 } }`, `FLAG_NO_DATA`, `NR_PATTERN_RUNS`), which `test_bpf` loads
/// through `bpf_prog_select_runtime` with `bpf_check` uncalled: `r0 = 0`,
/// then for each operand pair of [`fill_pattern`] over 64 destination and 64
/// source bits (blocks 1 and 5, 22176 pairs) the group of
/// `__bpf_emit_jmp_reg` (`__bpf_emit_jmp32_reg`), `r1 = dst ll`, `r2 = src
/// ll` and the tail of [`decided`] on `if r1 <op> r2` (`if w1 <op> w2`) with
/// the answer of `__bpf_match_jmp_cond` on the two operands (their low 32
/// bits, sign-extended); then `r0 = 1; exit`. The huge bodies of the block:
///
/// - `:13819`, "JMP_JSET_X: all register value magnitudes", 142069
///   instructions.
/// - `:13828`, "JMP_JEQ_X: all register value magnitudes", 154471 instructions.
/// - `:13837`, "JMP_JNE_X: all register value magnitudes", 133823 instructions.
/// - `:13846`, "JMP_JGT_X: all register value magnitudes", 144529 instructions.
/// - `:13855`, "JMP_JGE_X: all register value magnitudes", 143765 instructions.
/// - `:13864`, "JMP_JLT_X: all register value magnitudes", 144529 instructions.
/// - `:13873`, "JMP_JLE_X: all register value magnitudes", 143765 instructions.
/// - `:13882`, "JMP_JSGT_X: all register value magnitudes", 144529
///   instructions.
/// - `:13891`, "JMP_JSGE_X: all register value magnitudes", 143765
///   instructions.
/// - `:13900`, "JMP_JSLT_X: all register value magnitudes", 144529
///   instructions.
/// - `:13909`, "JMP_JSLE_X: all register value magnitudes", 143765
///   instructions.
/// - `:14019`, "JMP32_JSET_X: all register value magnitudes", 149081
///   instructions.
/// - `:14028`, "JMP32_JEQ_X: all register value magnitudes", 150367
///   instructions.
/// - `:14037`, "JMP32_JNE_X: all register value magnitudes", 137927
///   instructions.
/// - `:14046`, "JMP32_JGT_X: all register value magnitudes", 146581
///   instructions.
/// - `:14055`, "JMP32_JGE_X: all register value magnitudes", 141713
///   instructions.
/// - `:14064`, "JMP32_JLT_X: all register value magnitudes", 146581
///   instructions.
/// - `:14073`, "JMP32_JLE_X: all register value magnitudes", 141713
///   instructions.
/// - `:14082`, "JMP32_JSGT_X: all register value magnitudes", 146581
///   instructions.
/// - `:14091`, "JMP32_JSGE_X: all register value magnitudes", 141713
///   instructions.
/// - `:14100`, "JMP32_JSLT_X: all register value magnitudes", 146581
///   instructions.
/// - `:14109`, "JMP32_JSLE_X: all register value magnitudes", 141713
///   instructions.
///
/// uBPF `validate` ends each program at its count (`too many instructions
/// (max 65536)`), and `bpf_check` walks the instructions as constants for a
/// socket filter of the privileged loader, below the 1000000 of
/// `BPF_COMPLEXITY_LIMIT_INSNS`: uBPF ends each load and the kernel loads each
/// program, the kernel reading under the name plus `_kernel`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro registers($($line:literal $name:ident / $kernel:ident: $width:tt $op:ident;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                ended()
            }

            #[inline(never)]
            fn $kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let r0: u64 = 0;
                fill_pattern!(64, 64, 1, 5, |dst, src| {
                    let matched = if $width == 64 {
                        jmp_match(dst, src, $op)
                    } else {
                        jmp_match(
                            i64::from(low32(dst.cast_unsigned()).cast_signed()),
                            i64::from(low32(src.cast_unsigned()).cast_signed()),
                            $op,
                        )
                    };
                    let r1 = dst.cast_unsigned();
                    let r2 = src.cast_unsigned();
                    decided!(r0, matched, taken!($width $op r1, r2));
                });
                let r0: u64 = 1;
                r0
            }
        )+

        breaks!($($name),+ => [EBPF]);
        pending!($($kernel),+ => [LinuxSafe, XDP]);
    }

    registers! {
        13819 jmp_jset_x_all_register_value_magnitudes
            / jmp_jset_x_all_register_value_magnitudes_kernel: 64 BPF_JSET;
        13828 jmp_jeq_x_all_register_value_magnitudes
            / jmp_jeq_x_all_register_value_magnitudes_kernel: 64 BPF_JEQ;
        13837 jmp_jne_x_all_register_value_magnitudes
            / jmp_jne_x_all_register_value_magnitudes_kernel: 64 BPF_JNE;
        13846 jmp_jgt_x_all_register_value_magnitudes
            / jmp_jgt_x_all_register_value_magnitudes_kernel: 64 BPF_JGT;
        13855 jmp_jge_x_all_register_value_magnitudes
            / jmp_jge_x_all_register_value_magnitudes_kernel: 64 BPF_JGE;
        13864 jmp_jlt_x_all_register_value_magnitudes
            / jmp_jlt_x_all_register_value_magnitudes_kernel: 64 BPF_JLT;
        13873 jmp_jle_x_all_register_value_magnitudes
            / jmp_jle_x_all_register_value_magnitudes_kernel: 64 BPF_JLE;
        13882 jmp_jsgt_x_all_register_value_magnitudes
            / jmp_jsgt_x_all_register_value_magnitudes_kernel: 64 BPF_JSGT;
        13891 jmp_jsge_x_all_register_value_magnitudes
            / jmp_jsge_x_all_register_value_magnitudes_kernel: 64 BPF_JSGE;
        13900 jmp_jslt_x_all_register_value_magnitudes
            / jmp_jslt_x_all_register_value_magnitudes_kernel: 64 BPF_JSLT;
        13909 jmp_jsle_x_all_register_value_magnitudes
            / jmp_jsle_x_all_register_value_magnitudes_kernel: 64 BPF_JSLE;
        14019 jmp32_jset_x_all_register_value_magnitudes
            / jmp32_jset_x_all_register_value_magnitudes_kernel: 32 BPF_JSET;
        14028 jmp32_jeq_x_all_register_value_magnitudes
            / jmp32_jeq_x_all_register_value_magnitudes_kernel: 32 BPF_JEQ;
        14037 jmp32_jne_x_all_register_value_magnitudes
            / jmp32_jne_x_all_register_value_magnitudes_kernel: 32 BPF_JNE;
        14046 jmp32_jgt_x_all_register_value_magnitudes
            / jmp32_jgt_x_all_register_value_magnitudes_kernel: 32 BPF_JGT;
        14055 jmp32_jge_x_all_register_value_magnitudes
            / jmp32_jge_x_all_register_value_magnitudes_kernel: 32 BPF_JGE;
        14064 jmp32_jlt_x_all_register_value_magnitudes
            / jmp32_jlt_x_all_register_value_magnitudes_kernel: 32 BPF_JLT;
        14073 jmp32_jle_x_all_register_value_magnitudes
            / jmp32_jle_x_all_register_value_magnitudes_kernel: 32 BPF_JLE;
        14082 jmp32_jsgt_x_all_register_value_magnitudes
            / jmp32_jsgt_x_all_register_value_magnitudes_kernel: 32 BPF_JSGT;
        14091 jmp32_jsge_x_all_register_value_magnitudes
            / jmp32_jsge_x_all_register_value_magnitudes_kernel: 32 BPF_JSGE;
        14100 jmp32_jslt_x_all_register_value_magnitudes
            / jmp32_jslt_x_all_register_value_magnitudes_kernel: 32 BPF_JSLT;
        14109 jmp32_jsle_x_all_register_value_magnitudes
            / jmp32_jsle_x_all_register_value_magnitudes_kernel: 32 BPF_JSLE;
    }
};

/// `lib/test_bpf.c:14419` to `:14475`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_max_jmp_*` writes through `__bpf_fill_max_jmp(self, jmp,
/// imm, alu32)` (`FLAG_NO_DATA`), which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled: `r1 =
/// 0x0123456789abcdef ll`, `r0 = 1`, `if r0 <jmp> imm goto +32767` onto the
/// last instruction, `r0 = 2; exit`, then 32765 instructions no edge reaches
/// (instructions 6 to 32770, `ops[(i >> 1) % 8]` of `r0` by `r1` over the
/// shifts, the additive and multiplicative operations and the divisions, a
/// 32-bit one at each odd `i` and at every `i` for the 32-bit programs), and
/// the last `exit`, 32772 instructions each, the huge bodies of the block:
///
/// - `:14419`, "Long conditional jump: taken at runtime (32 bits)" (`{ { 0, 1 }
///   }`, `BPF_JEQ` of 1).
/// - `:14427`, "Long conditional jump: not taken at runtime (32 bits)" (`{ { 0,
///   2 } }`, `BPF_JEQ` of 0).
/// - `:14435`, "Long conditional jump: always taken, known at JIT time (32
///   bits)" (`{ { 0, 1 } }`, `BPF_JGE` of 0).
/// - `:14443`, "Long conditional jump: never taken, known at JIT time (32
///   bits)" (`{ { 0, 2 } }`, `BPF_JLT` of 0).
/// - `:14451`, "Long conditional jump: taken at runtime" (`{ { 0, 1 } }`,
///   `BPF_JEQ` of 1).
/// - `:14459`, "Long conditional jump: not taken at runtime" (`{ { 0, 2 } }`,
///   `BPF_JEQ` of 0).
/// - `:14467`, "Long conditional jump: always taken, known at JIT time" (`{ {
///   0, 1 } }`, `BPF_JGE` of 0).
/// - `:14475`, "Long conditional jump: never taken, known at JIT time" (`{ { 0,
///   2 } }`, `BPF_JLT` of 0).
///
/// uBPF `validate` admits each program, its jump inside the 32772
/// instructions and the instructions past the first `exit` in place, and the
/// kernel ends each one before it walks a path (`unreachable insn 6`): the
/// instructions 6 to 32770 stand in the block `unreachable_instruction`
/// guards, between the first `exit` and the last one, and fall into the last
/// one. The block stands where the walk of the constant `r0` passes that
/// place: right before the expression of the first `exit` where the
/// comparison falls through to it, and right before the expression of the
/// last `exit` where the jump lands on it.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro unreached($alu32:literal $r0:ident $r1:ident) {
        let mut i = 6_u32;
        while i < 32771 {
            let alu32 = $alu32 || i & 1 == 1;
            $r0 = match ((i >> 1) % 8, alu32) {
                (0, false) => $r0.wrapping_shl(low32($r1)),
                (0, true) => u64::from(low32($r0).wrapping_shl(low32($r1))),
                (1, false) => $r0.wrapping_shr(low32($r1)),
                (1, true) => u64::from(low32($r0).wrapping_shr(low32($r1))),
                (2, false) => {
                    $r0.cast_signed().wrapping_shr(low32($r1)).cast_unsigned()
                }
                (2, true) => u64::from(
                    low32($r0)
                        .cast_signed()
                        .wrapping_shr(low32($r1))
                        .cast_unsigned(),
                ),
                (3, false) => $r0.wrapping_add($r1),
                (3, true) => u64::from(low32($r0).wrapping_add(low32($r1))),
                (4, false) => $r0.wrapping_sub($r1),
                (4, true) => u64::from(low32($r0).wrapping_sub(low32($r1))),
                (5, false) => $r0.wrapping_mul($r1),
                (5, true) => u64::from(low32($r0).wrapping_mul(low32($r1))),
                (6, false) => div64($r0, $r1),
                (6, true) => u64::from(div32(low32($r0), low32($r1))),
                (_, false) => mod64($r0, $r1),
                (_, true) => u64::from(mod32(low32($r0), low32($r1))),
            };
            i = i.wrapping_add(1);
        }
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro placed {
        (fall $alu32:literal $r0:ident $r1:ident $taken:expr) => {{
            'insn32771: {
                if $taken {
                    break 'insn32771;
                }
                $r0 = 2;
                if unreachable_instruction() {
                    unreached!($alu32 $r0 $r1);
                    break 'insn32771;
                }
                return $r0;
            }
            $r0
        }},
        (taken $alu32:literal $r0:ident $r1:ident $taken:expr) => {{
            'insn32771: {
                if $taken {
                    break 'insn32771;
                }
                $r0 = 2;
                return $r0;
            }
            if unreachable_instruction() {
                unreached!($alu32 $r0 $r1);
            }
            $r0
        }},
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro long($($line:literal $name:ident: $alu32:literal $placement:ident, |$r0:ident| $taken:expr;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let r1: u64 = 0x0123456789abcdef;
                let mut $r0: u64 = 1;
                placed!($placement $alu32 $r0 r1 $taken)
            }
        )+

        pending!($($name),+ => [EBPF]);
        breaks!($($name),+ => [LinuxSafe, XDP]);
    }

    long! {
        14419 long_conditional_jump_taken_at_runtime_32_bits: true taken, |r0| r0 == 1;
        14427 long_conditional_jump_not_taken_at_runtime_32_bits: true fall, |r0| r0 == 0;
        14435 long_conditional_jump_always_taken_known_at_jit_time_32_bits: true taken,
            |r0| r0.ge(&0);
        14443 long_conditional_jump_never_taken_known_at_jit_time_32_bits: true fall,
            |r0| r0.lt(&0);
        14451 long_conditional_jump_taken_at_runtime: false taken, |r0| r0 == 1;
        14459 long_conditional_jump_not_taken_at_runtime: false fall, |r0| r0 == 0;
        14467 long_conditional_jump_always_taken_known_at_jit_time: false taken, |r0| r0.ge(&0);
        14475 long_conditional_jump_never_taken_known_at_jit_time: false fall, |r0| r0.lt(&0);
    }
};

/// `lib/test_bpf.c:14484` to `:14883`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_staggered_*` writes through `__bpf_fill_staggered_jumps(self,
/// &jmp, r1, r2)` (`{ { 0, MAX_STAGGERED_JMP_SIZE + 1 } }`, `FLAG_NO_DATA`,
/// `NR_STAGGERED_JMP_RUNS`), which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled: `r0 = 0`, `r1 = r1`,
/// `r2 = r2`, `goto +16383` onto the middle element, then 10923 elements of
/// three instructions, element `ind` with the offset `off` (`size - 2 * ind`
/// down to 2, then -1, -3 and on, `size` the [`STAGGERED_SIZE`] of 10922):
/// `if r0 != |off| - 1 goto` the last `exit`, `r0 = |off|` and the jump `jmp`
/// by `off` elements, the last element ending in the `exit` in place of its
/// jump; 32773 instructions each, the huge bodies of the block. The jumps run
/// back and forth across each other from the middle outward, so each program
/// reads as a program counter `pc` that steps one element at a time, onto
/// `pc + off` where `jmp` jumps and onto `pc + 1` where it falls through, and
/// returns `size + 1` past the last element:
///
/// - `:14484`, "Staggered jumps: JMP_JA".
/// - `:14493` to `:14583`, "Staggered jumps: JMP_JEQ_K" (`r1 = 1234`),
///   "JMP_JNE_K" (4321), "JMP_JSET_K" (`0x86` against `0x82`), "JMP_JGT_K"
///   (`0x80000000` against 1234), "JMP_JGE_K" (1234), "JMP_JLT_K" (1234 against
///   `0x80000000`), "JMP_JLE_K" (1234), "JMP_JSGT_K" (-1 against -2),
///   "JMP_JSGE_K" (-2 against -2), "JMP_JSLT_K" (-2 against -1) and
///   "JMP_JSLE_K" (-1 against -1).
/// - `:14593` to `:14683`, the same eleven comparisons of `r1` with `r2`
///   ("Staggered jumps: JMP_JEQ_X" to "JMP_JSLE_X").
/// - `:14693` to `:14783`, the same eleven comparisons of `w1` with the
///   immediate ("Staggered jumps: JMP32_JEQ_K" to "JMP32_JSLE_K").
/// - `:14793` to `:14883`, the same eleven comparisons of `w1` with `w2`
///   ("Staggered jumps: JMP32_JEQ_X" to "JMP32_JSLE_X").
///
/// Each comparison takes its jump for the registers the program sets: the
/// kernel walks the back-edges for the privileged loader as constants, and
/// uBPF `validate` admits the instructions, so the kernel and uBPF load each
/// program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro sequence($r0:ident, $taken:expr) {{
        let mut pc: i64 = STAGGERED_SIZE / 2;
        loop {
            let off = if pc < STAGGERED_SIZE / 2 {
                STAGGERED_SIZE.wrapping_sub(pc.wrapping_mul(2))
            } else {
                STAGGERED_SIZE
                    .wrapping_sub(pc.wrapping_mul(2))
                    .wrapping_sub(1)
            };
            let loc = off.unsigned_abs();
            if $r0 != loc.wrapping_sub(1) {
                return $r0;
            }
            $r0 = loc;
            if pc == STAGGERED_SIZE {
                return $r0;
            }
            pc = if $taken {
                pc.wrapping_add(off)
            } else {
                pc.wrapping_add(1)
            };
        }
    }}

    #[inline(never)]
    fn staggered_jumps_jmp_ja(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        sequence!(r0, true)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro immediates($($line:literal $name:ident: $width:tt $op:ident $r1:expr, $imm:expr;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let mut r0: u64 = 0;
                let r1 = i64::from($r1).cast_unsigned();
                let _r2: u64 = 0;
                sequence!(r0, taken!($width $op r1, i64::from($imm).cast_unsigned()))
            }
        )+

        pending!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro registers($($line:literal $name:ident: $width:tt $op:ident $r1:expr, $r2:expr;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let mut r0: u64 = 0;
                let r1 = i64::from($r1).cast_unsigned();
                let r2 = i64::from($r2).cast_unsigned();
                sequence!(r0, taken!($width $op r1, r2))
            }
        )+

        pending!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    pending!(staggered_jumps_jmp_ja => [EBPF, LinuxSafe, XDP]);

    immediates! {
        14493 staggered_jumps_jmp_jeq_k: 64 BPF_JEQ 1234, 1234;
        14502 staggered_jumps_jmp_jne_k: 64 BPF_JNE 4321, 1234;
        14511 staggered_jumps_jmp_jset_k: 64 BPF_JSET 0x86, 0x82;
        14520 staggered_jumps_jmp_jgt_k: 64 BPF_JGT i32::MIN, 1234;
        14529 staggered_jumps_jmp_jge_k: 64 BPF_JGE 1234, 1234;
        14538 staggered_jumps_jmp_jlt_k: 64 BPF_JLT 1234, i32::MIN;
        14547 staggered_jumps_jmp_jle_k: 64 BPF_JLE 1234, 1234;
        14556 staggered_jumps_jmp_jsgt_k: 64 BPF_JSGT -1, -2;
        14565 staggered_jumps_jmp_jsge_k: 64 BPF_JSGE -2, -2;
        14574 staggered_jumps_jmp_jslt_k: 64 BPF_JSLT -2, -1;
        14583 staggered_jumps_jmp_jsle_k: 64 BPF_JSLE -1, -1;
        14693 staggered_jumps_jmp32_jeq_k: 32 BPF_JEQ 1234, 1234;
        14702 staggered_jumps_jmp32_jne_k: 32 BPF_JNE 4321, 1234;
        14711 staggered_jumps_jmp32_jset_k: 32 BPF_JSET 0x86, 0x82;
        14720 staggered_jumps_jmp32_jgt_k: 32 BPF_JGT i32::MIN, 1234;
        14729 staggered_jumps_jmp32_jge_k: 32 BPF_JGE 1234, 1234;
        14738 staggered_jumps_jmp32_jlt_k: 32 BPF_JLT 1234, i32::MIN;
        14747 staggered_jumps_jmp32_jle_k: 32 BPF_JLE 1234, 1234;
        14756 staggered_jumps_jmp32_jsgt_k: 32 BPF_JSGT -1, -2;
        14765 staggered_jumps_jmp32_jsge_k: 32 BPF_JSGE -2, -2;
        14774 staggered_jumps_jmp32_jslt_k: 32 BPF_JSLT -2, -1;
        14783 staggered_jumps_jmp32_jsle_k: 32 BPF_JSLE -1, -1;
    }

    registers! {
        14593 staggered_jumps_jmp_jeq_x: 64 BPF_JEQ 1234, 1234;
        14602 staggered_jumps_jmp_jne_x: 64 BPF_JNE 4321, 1234;
        14611 staggered_jumps_jmp_jset_x: 64 BPF_JSET 0x86, 0x82;
        14620 staggered_jumps_jmp_jgt_x: 64 BPF_JGT i32::MIN, 1234;
        14629 staggered_jumps_jmp_jge_x: 64 BPF_JGE 1234, 1234;
        14638 staggered_jumps_jmp_jlt_x: 64 BPF_JLT 1234, i32::MIN;
        14647 staggered_jumps_jmp_jle_x: 64 BPF_JLE 1234, 1234;
        14656 staggered_jumps_jmp_jsgt_x: 64 BPF_JSGT -1, -2;
        14665 staggered_jumps_jmp_jsge_x: 64 BPF_JSGE -2, -2;
        14674 staggered_jumps_jmp_jslt_x: 64 BPF_JSLT -2, -1;
        14683 staggered_jumps_jmp_jsle_x: 64 BPF_JSLE -1, -1;
        14793 staggered_jumps_jmp32_jeq_x: 32 BPF_JEQ 1234, 1234;
        14802 staggered_jumps_jmp32_jne_x: 32 BPF_JNE 4321, 1234;
        14811 staggered_jumps_jmp32_jset_x: 32 BPF_JSET 0x86, 0x82;
        14820 staggered_jumps_jmp32_jgt_x: 32 BPF_JGT i32::MIN, 1234;
        14829 staggered_jumps_jmp32_jge_x: 32 BPF_JGE 1234, 1234;
        14838 staggered_jumps_jmp32_jlt_x: 32 BPF_JLT 1234, i32::MIN;
        14847 staggered_jumps_jmp32_jle_x: 32 BPF_JLE 1234, 1234;
        14856 staggered_jumps_jmp32_jsgt_x: 32 BPF_JSGT -1, -2;
        14865 staggered_jumps_jmp32_jsge_x: 32 BPF_JSGE -2, -2;
        14874 staggered_jumps_jmp32_jslt_x: 32 BPF_JSLT -2, -1;
        14883 staggered_jumps_jmp32_jsle_x: 32 BPF_JSLE -1, -1;
    }
};
