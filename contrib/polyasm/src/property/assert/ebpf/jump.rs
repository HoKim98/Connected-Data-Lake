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

use super::*;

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
