use core::polyasm::ebpf::{execute, execute_with};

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

/// Scalar and memory operations from `verifier/jump.c:2`.
const _: () = {
    #[inline(never)]
    fn jump_test_1(context: &[u64; 24]) -> u64 {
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

    holds!(jump_test_1      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/jump.c:26`.
const _: () = {
    #[inline(never)]
    fn jump_test_2(context: &[u64; 24]) -> u64 {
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

    holds!(jump_test_2      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/jump.c:91`.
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
    fn jump_test_4(context: &[u64; 24]) -> u64 {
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

    holds!(jump_test_4      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/jump.c:141`.
const _: () = {
    #[allow(unused_comparisons)]
    #[inline(never)]
    fn jump_test_5(context: &[u64; 24]) -> u64 {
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

    holds!(jump_test_5      => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:182`, "jump test 6": `r0 = 1; r1 = 2; goto +2` reaches
/// `if r0 != r1 goto +16`, which jumps over 16 `goto +0` onto `goto -20`, and
/// that jump lands on `r0 = 2; exit`. `.result = ACCEPT, .retval = 2`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jump_test_6() -> u64 {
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

    holds!(jump_test_6      => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:212` and `:241`, "jump test 7" and "jump test 8": `r0 =
/// 1` reaches `if r0 != 2 goto +16` (by immediate in the first program, by
/// `r1 = 2` in the second), which jumps over 16 `r0 = 42` onto `goto -20`, and
/// that jump lands on `r0 = 3; exit`. `.result = ACCEPT, .retval = 3`: the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn jump_test_7() -> u64 {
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
    fn jump_test_8() -> u64 {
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

    holds!(jump_test_7, jump_test_8      => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:271`: the local CALL at slot 21 targets slot 2.
/// The main entry jumps from slot 1 to slot 4 across that function boundary.
/// Slots 5 through 20 retain all sixteen MOV64 instructions with value 42.
const _: () = {
    #[inline(never)]
    fn jump_call_test_9() -> u64 {
        const PROGRAM: [u64; 23] = [
            0x0000_0001_0000_00b7,
            0x0000_0000_0002_0005,
            0x0000_0003_0000_00b7,
            0x0000_0000_0000_0095,
            0x0000_0002_0010_0055,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0xffff_ffec_0000_1085,
            0x0000_0000_0000_0095,
        ];
        execute(&PROGRAM)
    }

    breaks!(jump_call_test_9      => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:302`: local CALLs at slots 1 and 21 target slots 4
/// and 2. The main entry ends with its CALL immediately before the next
/// function boundary; all sixteen MOV64 instructions with value 42 remain.
const _: () = {
    #[inline(never)]
    fn jump_call_test_10() -> u64 {
        const PROGRAM: [u64; 23] = [
            0x0000_0001_0000_00b7,
            0x0000_0002_0000_1085,
            0x0000_0003_0000_00b7,
            0x0000_0000_0000_0095,
            0x0000_0002_0010_0055,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0x0000_002a_0000_00b7,
            0xffff_ffec_0000_1085,
            0x0000_0000_0000_0095,
        ];
        execute(&PROGRAM)
    }

    breaks!(jump_call_test_10      => [LinuxSafe, XDP]);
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
    fn jump_call_test_11() -> u64 {
        let _r0: u64 = 1;
        let _r0 = subprog_6();
        3
    }

    holds!(jump_call_test_11      => [LinuxSafe, XDP]);
};

/// `verifier/jump.c:377`: two negations of zero and OR with 32767 feed
/// signed comparisons. Adding -32767 yields zero; the final comparison
/// skips the actual read of unwritten R4 and returns 2.
const _: () = {
    #[inline(never)]
    fn jump_dead_code_elimination() -> u64 {
        const PROGRAM: [u64; 14] = [
            0x0000_0001_0000_00b7,
            0x0000_0000_0000_03b7,
            0x0000_0000_0000_0387,
            0x0000_0000_0000_0387,
            0x0000_7fff_0000_0347,
            0x0000_0000_0001_0375,
            0x0000_0000_0000_0095,
            0x0000_8000_0001_03d5,
            0x0000_0000_0000_0095,
            0xffff_8001_0000_0307,
            0x0000_0002_0000_00b7,
            0x0000_0000_0001_03b5,
            0x0000_0000_0000_40bf,
            0x0000_0000_0000_0095,
        ];
        execute(&PROGRAM)
    }

    holds!(jump_dead_code_elimination      => [LinuxSafe, XDP]);
};

/// `verifier/jmp32.c:2`, "jset32: BPF_K": `if w7 & -2` leaves for the
/// `exit` of `r0 = 0`, and `if w7 & 1` jumps over it to `r0 = 2`, the high
/// half of the packet word staying out of both comparisons.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT`, `.retvals` 0, 2, 2 for the
/// packet words `1ULL << 63`, `1`, `1ULL << 63 | 1`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn jset32_bpf_k(packet: &[u8]) -> u64 {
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

    holds!(jset32_bpf_k      => [LinuxSafe, XDP]);
};

/// `verifier/jmp32.c:33`, "jset32: BPF_X": the register form of "jset32:
/// BPF_K" with `r8 = 0x8000000000000000` and `r8 = 0x8000000000000001`.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT`, `.retvals` 0, 2, 2: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jset32_bpf_x(packet: &[u8]) -> u64 {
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

    holds!(jset32_bpf_x      => [LinuxSafe, XDP]);
};

/// `verifier/jmp32.c:65`, "jset32: ignores upper bits": `r7 & r8` of the
/// two `0x8000000000000000` jumps over the `exit`, and `w7 & w8` answers 0,
/// so the program reaches `r0 = 2`. `.result = ACCEPT, .retval = 2`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jset32_ignores_upper_bits() -> u64 {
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

    holds!(jset32_ignores_upper_bits      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/jmp32.c:80`.
const _: () = {
    #[inline(never)]
    fn jset32_min_max_deduction(random: u64) -> u64 {
        const PROGRAM: [u64; 9] = [
            0x0000_0000_0000_07bf,
            0x0000_0021_0000_0767,
            0x0000_0021_0000_0777,
            0x0000_0000_0000_00b7,
            0x0000_0010_0001_0746,
            0x0000_0000_0000_0095,
            0x0000_0010_0001_0736,
            0x0000_0000_0000_9871,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 9, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn jeq32_min_max_deduction(random: u64) -> u64 {
        const PROGRAM: [u64; 9] = [
            0x0000_0000_0000_07bf,
            0x0000_0021_0000_0767,
            0x0000_0021_0000_0777,
            0x0000_0000_0000_00b7,
            0x0000_0010_0001_0716,
            0x0000_0000_0000_0095,
            0x0000_000f_0001_0776,
            0x0000_0000_0000_9871,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 9, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn jne32_min_max_deduction(random: u64) -> u64 {
        const PROGRAM: [u64; 9] = [
            0x0000_0000_0000_07bf,
            0x0000_0021_0000_0767,
            0x0000_0021_0000_0777,
            0x0000_0000_0000_00b7,
            0x0000_0010_0001_0756,
            0x0000_0010_0001_0755,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_9871,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 9, 0>(&PROGRAM, random, &[])
    }

    holds!(
        jset32_min_max_deduction,
        jeq32_min_max_deduction     => [LinuxSafe, XDP]
    );
    holds!(jne32_min_max_deduction      => [LinuxSafe, XDP]);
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
                packet: &[u8],) -> u64 {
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

/// Scalar and memory operations from `verifier/jmp32.c:275`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro deduction($(
        $line:literal $name:ident: $length:literal [$($word:literal),+ $(,)?];
    )+) {
        $(
            #[inline(never)]
            fn $name(random: u64) -> u64 {
                const PROGRAM: [u64; $length] = [$($word),+];
                execute_with::<0, $length, 0>(&PROGRAM, random, &[])
            }
        )+
    }

    deduction! {
        275 jge32_min_max_deduction: 11 [
            0x0000_0000_0000_07bf,
            0x0000_0021_0000_0767,
            0x0000_0021_0000_0777,
            0x0000_0002_0000_00b4,
            0x7fff_fff0_0000_0818,
            0x0000_0001_0000_0000,
            0x0000_0000_0001_873e,
            0x0000_0000_0000_0095,
            0x7fff_fff0_0001_0736,
            0x0000_0000_0000_0079,
            0x0000_0000_0000_0095,
        ];
        345 jgt32_min_max_deduction: 11 [
            0x0000_0000_0000_07bf,
            0x0000_0021_0000_0767,
            0x0000_0021_0000_0777,
            0x0000_0002_0000_00b4,
            0x7fff_fff0_0000_0818,
            0x0000_0001_0000_0000,
            0x0000_0000_0001_872e,
            0x0000_0000_0000_0095,
            0x7fff_fff0_0001_0725,
            0x0000_0000_0000_0079,
            0x0000_0000_0000_0095,
        ];
        415 jle32_min_max_deduction: 11 [
            0x0000_0000_0000_07bf,
            0x0000_0021_0000_0767,
            0x0000_0021_0000_0777,
            0x0000_0002_0000_00b4,
            0x7fff_fff0_0000_0818,
            0x0000_0001_0000_0000,
            0x0000_0000_0001_87be,
            0x0000_0000_0000_0095,
            0x7fff_fff0_0001_07b6,
            0x0000_0000_0000_0079,
            0x0000_0000_0000_0095,
        ];
        485 jlt32_min_max_deduction: 11 [
            0x0000_0000_0000_07bf,
            0x0000_0021_0000_0767,
            0x0000_0021_0000_0777,
            0x0000_0002_0000_00b4,
            0x7fff_fff0_0000_0818,
            0x0000_0001_0000_0000,
            0x0000_0000_0001_87ae,
            0x0000_0000_0000_0095,
            0x7fff_fff0_0001_07c5,
            0x0000_0000_0000_0079,
            0x0000_0000_0000_0095,
        ];
        555 jsge32_min_max_deduction: 11 [
            0x0000_0000_0000_07bf,
            0x0000_0021_0000_0767,
            0x0000_0021_0000_0777,
            0x0000_0002_0000_00b4,
            0x7fff_fff0_0000_0818,
            0x0000_0001_0000_0000,
            0x0000_0000_0001_877e,
            0x0000_0000_0000_0095,
            0x7fff_fff0_0001_0775,
            0x0000_0000_0000_0079,
            0x0000_0000_0000_0095,
        ];
        625 jsgt32_min_max_deduction: 12 [
            0x0000_0000_0000_07bf,
            0x8000_0000_0000_0747,
            0x0000_0020_0000_0767,
            0x0000_0020_0000_07c7,
            0x0000_0002_0000_00b4,
            0xffff_fffe_0000_0818,
            0x0000_0001_0000_0000,
            0x0000_0000_0001_876e,
            0x0000_0000_0000_0095,
            0xffff_fffe_0001_0765,
            0x0000_0000_0000_0079,
            0x0000_0000_0000_0095,
        ];
        695 jsle32_min_max_deduction: 11 [
            0x0000_0000_0000_07bf,
            0x0000_0021_0000_0767,
            0x0000_0021_0000_0777,
            0x0000_0002_0000_00b4,
            0x7fff_fff0_0000_0818,
            0x0000_0001_0000_0000,
            0x0000_0000_0001_87de,
            0x0000_0000_0000_0095,
            0x7fff_fff0_0001_07d5,
            0x0000_0000_0000_0079,
            0x0000_0000_0000_0095,
        ];
        765 jslt32_min_max_deduction: 12 [
            0x0000_0000_0000_07bf,
            0x8000_0000_0000_0747,
            0x0000_0020_0000_0767,
            0x0000_0020_0000_07c7,
            0x0000_0002_0000_00b4,
            0xffff_ffff_0000_0818,
            0x0000_0001_0000_0000,
            0x0000_0000_0001_87ce,
            0x0000_0000_0000_0095,
            0xffff_ffff_0001_07c6,
            0x0000_0000_0000_0079,
            0x0000_0000_0000_0095,
        ];
    }

    holds!(
        jge32_min_max_deduction,
        jgt32_min_max_deduction,
        jle32_min_max_deduction,
        jslt32_min_max_deduction     => [LinuxSafe, XDP]
    );
    holds!(
        jlt32_min_max_deduction,
        jsge32_min_max_deduction,
        jsgt32_min_max_deduction,
        jsle32_min_max_deduction     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `verifier/jmp32.c:782`.
const _: () = {
    #[inline(never)]
    fn jgt32_range_bound_deduction_reg_op_imm(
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
        jle32_range_bound_deduction_reg1_op_reg2_reg2_unknown     => [LinuxSafe, XDP]
    );
};

/// `verifier/jmp32.c:865`: two negations of zero and OR32 with 563
/// produce W2=563. JNE32 takes the branch returning 1; the other physical
/// path retains its signed comparison and actual read of unwritten R4.
const _: () = {
    #[inline(never)]
    fn jeq32_jne32_bounds_checking() -> u64 {
        const PROGRAM: [u64; 13] = [
            0x0000_0233_0000_06b7,
            0x0000_0000_0000_02b7,
            0x0000_0000_0000_0287,
            0x0000_0000_0000_0287,
            0x0000_0000_0000_624c,
            0x0000_0008_0005_0256,
            0x0000_01f4_0002_0275,
            0x0000_0002_0000_00b7,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_40bf,
            0x0000_0000_0000_0095,
            0x0000_0001_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute(&PROGRAM)
    }

    holds!(jeq32_jne32_bounds_checking      => [LinuxSafe, XDP]);
};

/// `verifier/jset.c:2`, "jset: functional": the packet word in `r7` passes
/// `r7 & 0x8000000000000001`, fails `r7 & 0x4000000000000000`, passes `r7 &
/// -1` and passes `r7 & 0x80000000`, whose immediate sign-extends to
/// `0xffffffff80000000`; every other side leaves for the `exit` of `r0 = 0`.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT`, `.retvals` 2, 2, 2, 2, 2,
/// 0, 0 over seven packet words: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jset_functional(packet: &[u8]) -> u64 {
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

    holds!(jset_functional      => [LinuxSafe, XDP]);
};

/// `verifier/jset.c:59`, "jset: sign-extend": `r7 & 0x80000000` reads the
/// sign-extended `0xffffffff80000000`, so the packet bytes `{ 1, 0, 0, 0, 0,
/// 0, 0, 1 }` pass it. `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT,
/// .retval = 2`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jset_sign_extend(packet: &[u8]) -> u64 {
        let r0: u64 = 0;
        let r7 = direct_packet_r7!(packet, r0);
        if r7 & i64::from(0x80000000_u32.cast_signed()).cast_unsigned() == 0 {
            return r0;
        }
        2
    }

    holds!(jset_sign_extend      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/jset.c:77`.
const _: () = {
    #[inline(never)]
    fn jset_known_const_compare() -> u64 {
        const PROGRAM: [u64; 4] = [
            0x0000_0001_0000_00b7,
            0x0000_0001_0001_0045,
            0x0000_0000_0000_9871,
            0x0000_0000_0000_0095,
        ];
        execute(&PROGRAM)
    }

    holds!(jset_known_const_compare      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/jset.c:90`.
const _: () = {
    #[inline(never)]
    fn jset_known_const_compare_bad() -> u64 {
        const PROGRAM: [u64; 4] = [
            0x0000_0000_0000_00b7,
            0x0000_0001_0001_0045,
            0x0000_0000_0000_9871,
            0x0000_0000_0000_0095,
        ];
        execute(&PROGRAM)
    }

    breaks!(
        jset_known_const_compare_bad     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `verifier/jset.c:104`.
const _: () = {
    #[inline(never)]
    fn jset_unknown_const_compare_taken(random: u64) -> u64 {
        const PROGRAM: [u64; 4] = [
            0x0000_0001_0001_0045,
            0x0000_0000_0001_0005,
            0x0000_0000_0000_9871,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 4, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn jset_unknown_const_compare_not_taken(random: u64) -> u64 {
        const PROGRAM: [u64; 3] = [
            0x0000_0001_0001_0045,
            0x0000_0000_0000_9871,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 3, 0>(&PROGRAM, random, &[])
    }

    breaks!(
        jset_unknown_const_compare_taken,
        jset_unknown_const_compare_not_taken     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `verifier/jset.c:133`.
const _: () = {
    #[inline(never)]
    fn jset_half_known_const_compare(random: u64) -> u64 {
        const PROGRAM: [u64; 5] = [
            0x0000_0002_0000_0047,
            0x0000_0003_0001_0045,
            0x0000_0000_0000_9871,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 5, 0>(&PROGRAM, random, &[])
    }

    holds!(jset_half_known_const_compare      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/jset.c:147`.
const _: () = {
    #[inline(never)]
    fn jset_range(random: u64) -> u64 {
        const PROGRAM: [u64; 12] = [
            0x0000_0000_0000_01bf,
            0x0000_0000_0000_00b7,
            0x0000_00ff_0000_0157,
            0x0000_00f0_0003_0145,
            0x0000_0010_0001_01a5,
            0x0000_0000_0000_9871,
            0x0000_0000_0000_0095,
            0x0000_0010_0001_0145,
            0x0000_0000_0000_0095,
            0x0000_0010_0001_0135,
            0x0000_0000_0000_9871,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 12, 0>(&PROGRAM, random, &[])
    }

    holds!(jset_range      => [LinuxSafe, XDP]);
};

/// `verifier/jit.c:177`, "jit: jsgt, jslt": `r1 = 0x80000000` (the 64-bit
/// immediate load keeps it positive) passes `r1 s> r2` and `r2 s< r1` over
/// `r2 = 0`, each other side returning 1. `.result = ACCEPT, .retval = 2`:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jit_jsgt_jslt() -> u64 {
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

    holds!(jit_jsgt_jslt      => [LinuxSafe, XDP]);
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
        random: u64,
    ) -> u64 {
        let r0 = random;
        'insn4098: {
            jeq!(r0, 'insn4098, 1; 1024 512 256 128 64 32 16 8 4 2 1);
        }
        2
    }

    #[inline(never)]
    fn jit_torturous_jumps_in_subprog(random_1: u64, random_2: u64) -> u64 {
        let _r0 =
            jit_torturous_jumps_imm8_nop_jmp_and_pure_jump_padding(random_1);
        let _r0 =
            jit_torturous_jumps_imm32_nop_jmp_and_jmp_cond_padding(random_2);
        let mut _frame = [0_u8; 32];
        let r10 = _frame.len();
        _frame[r10 - 32] = 0;
        3
    }

    holds!(
        jit_torturous_jumps_imm8_nop_jmp_and_pure_jump_padding,
        jit_torturous_jumps_imm32_nop_jmp_and_jmp_cond_padding,
        jit_torturous_jumps_in_subprog     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_gotol.c:12`.
const _: () = {
    #[inline(never)]
    fn gotol_small_imm(time: u64) -> u64 {
        let mut r0 = time;
        if r0 == 0 {
            r0 = 2;
        } else {
            r0 = 1;
        }
        r0
    }

    holds!(gotol_small_imm     => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_gotol.c:35`.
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
    fn gotol_large_imm() -> u64 {
        let mut r0: u64 = 0;
        // 40000 = 5 * 5 * 5 * 5 * 2 * 2 * 2 * 2 * 2 * 2 copies
        five! { five! { five! { five! {
        twice! { twice! { twice! { twice! { twice! { twice! {
            r0 = r0.wrapping_add(1);
        } } } } } }
        } } } }
        r0
    }

    holds!(gotol_large_imm      => [LinuxSafe, XDP]);
};

/// `progs/verifier_gotol.c:56`, `dummy_test` ("cpuv4 is not supported by
/// compiler or jit, use a dummy test"): the program of the `#else`
/// branch returns 0. `__success`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn dummy_test() -> u64 {
        0
    }

    holds!(dummy_test      => [LinuxSafe, XDP]);
};

/// `progs/verifier_or_jmp32_k.c:13`: DIV64, AND32 and OR32 produce
/// 0x7fffffff. The original subtractions and backward branches reach R0=5
/// and store its eight-byte value through the scalar address R0-8.
const _: () = {
    #[inline(never)]
    fn or_jmp32_k() -> u64 {
        const PROGRAM: [u64; 21] = [
            0xffff_ffff_0000_00b7,
            0x0000_0001_0000_0037,
            0x0000_0000_0000_01b7,
            0xffff_ffff_0000_01b4,
            0x0000_0001_0000_0174,
            0x0000_0000_0000_105c,
            0x0000_0002_0000_0044,
            0x7fff_fffd_0009_0056,
            0x0000_0001_0000_00b7,
            0x0000_0000_0000_0095,
            0x0000_0005_0000_00b7,
            0x0000_0000_fff8_007b,
            0x0000_0000_0000_0095,
            0x0000_000e_0000_0014,
            0x0000_0001_fffb_0016,
            0x0000_0004_0000_00b7,
            0x0000_0000_0000_0095,
            0x7fff_fff0_0000_0014,
            0x0000_000e_fffa_0076,
            0x0000_0003_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute(&PROGRAM)
    }

    breaks!(or_jmp32_k      => [LinuxSafe, XDP]);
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

    holds!(btf_jit_convergence_je_jmp      => [LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9814` to `:9840`: JMP_EXIT retains its trailing
/// MOV32 after EXIT. The JA and JA32 arrays retain the skipped EXIT and
/// return 1; JA32 encodes displacement 1 in its immediate field.
const _: () = {
    #[inline(never)]
    fn jmp_exit() -> u64 {
        const PROGRAM: [u64; 3] = [
            0x0000_4711_0000_00b4,
            0x0000_0000_0000_0095,
            0x0000_4712_0000_00b4,
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn jmp_ja_unconditional_jump_if_true_return_1() -> u64 {
        const PROGRAM: [u64; 5] = [
            0x0000_0000_0000_00b4,
            0x0000_0000_0001_0005,
            0x0000_0000_0000_0095,
            0x0000_0001_0000_00b4,
            0x0000_0000_0000_0095,
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn jmp32_ja_unconditional_jump_if_true_return_1() -> u64 {
        const PROGRAM: [u64; 5] = [
            0x0000_0000_0000_00b4,
            0x0000_0001_0000_0006,
            0x0000_0000_0000_0095,
            0x0000_0001_0000_00b4,
            0x0000_0000_0000_0095,
        ];
        execute(&PROGRAM)
    }

    holds!(
        jmp_exit,
        jmp_ja_unconditional_jump_if_true_return_1,
        jmp32_ja_unconditional_jump_if_true_return_1     => [EBPF]
    );
    breaks!(
        jmp_exit,
        jmp_ja_unconditional_jump_if_true_return_1,
        jmp32_ja_unconditional_jump_if_true_return_1     => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:14186` to `:14240`: JEQ64 skips zero through four
/// ADD32 instructions and reaches EXIT with R0=0. Every physical array
/// retains its trailing MOV32 of -1 after EXIT.
const _: () = {
    #[inline(never)]
    fn short_relative_jump_offset_0() -> u64 {
        const PROGRAM: [u64; 4] = [
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0015,
            0x0000_0000_0000_0095,
            0xffff_ffff_0000_00b4,
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn short_relative_jump_offset_1() -> u64 {
        const PROGRAM: [u64; 5] = [
            0x0000_0000_0000_00b7,
            0x0000_0000_0001_0015,
            0x0000_0001_0000_0004,
            0x0000_0000_0000_0095,
            0xffff_ffff_0000_00b4,
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn short_relative_jump_offset_2() -> u64 {
        const PROGRAM: [u64; 6] = [
            0x0000_0000_0000_00b7,
            0x0000_0000_0002_0015,
            0x0000_0001_0000_0004,
            0x0000_0001_0000_0004,
            0x0000_0000_0000_0095,
            0xffff_ffff_0000_00b4,
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn short_relative_jump_offset_3() -> u64 {
        const PROGRAM: [u64; 7] = [
            0x0000_0000_0000_00b7,
            0x0000_0000_0003_0015,
            0x0000_0001_0000_0004,
            0x0000_0001_0000_0004,
            0x0000_0001_0000_0004,
            0x0000_0000_0000_0095,
            0xffff_ffff_0000_00b4,
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn short_relative_jump_offset_4() -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_0000_0000_00b7,
            0x0000_0000_0004_0015,
            0x0000_0001_0000_0004,
            0x0000_0001_0000_0004,
            0x0000_0001_0000_0004,
            0x0000_0001_0000_0004,
            0x0000_0000_0000_0095,
            0xffff_ffff_0000_00b4,
        ];
        execute(&PROGRAM)
    }

    holds!(
        short_relative_jump_offset_0,
        short_relative_jump_offset_1,
        short_relative_jump_offset_2,
        short_relative_jump_offset_3,
        short_relative_jump_offset_4     => [EBPF]
    );
    breaks!(
        short_relative_jump_offset_0,
        short_relative_jump_offset_1,
        short_relative_jump_offset_2,
        short_relative_jump_offset_3,
        short_relative_jump_offset_4     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:9398`.
const _: () = {
    #[inline(never)]
    fn jmp32_jeq_k_small_immediate() -> u64 {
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
    fn jmp32_jeq_k_large_immediate() -> u64 {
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
    fn jmp32_jeq_k_negative_immediate() -> u64 {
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
        jmp32_jeq_k_negative_immediate     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:9438`.
const _: () = {
    #[inline(never)]
    fn jmp32_jeq_x() -> u64 {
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

    holds!(jmp32_jeq_x      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9454`.
const _: () = {
    #[inline(never)]
    fn jmp32_jne_k_small_immediate() -> u64 {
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
    fn jmp32_jne_k_large_immediate() -> u64 {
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
    fn jmp32_jne_k_negative_immediate() -> u64 {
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
        jmp32_jne_k_negative_immediate     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:9494`.
const _: () = {
    #[inline(never)]
    fn jmp32_jne_x() -> u64 {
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

    holds!(jmp32_jne_x      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9510`.
const _: () = {
    #[inline(never)]
    fn jmp32_jset_k_small_immediate() -> u64 {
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
    fn jmp32_jset_k_large_immediate() -> u64 {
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
    fn jmp32_jset_k_negative_immediate() -> u64 {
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
        jmp32_jset_k_negative_immediate     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:9549`.
const _: () = {
    #[inline(never)]
    fn jmp32_jset_x() -> u64 {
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

    holds!(jmp32_jset_x      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9565`.
const _: () = {
    #[inline(never)]
    fn jmp32_jgt_k_small_immediate() -> u64 {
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
    fn jmp32_jgt_k_large_immediate() -> u64 {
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
        jmp32_jgt_k_large_immediate     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:9592`.
const _: () = {
    #[inline(never)]
    fn jmp32_jgt_x() -> u64 {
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

    holds!(jmp32_jgt_x      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9608`.
const _: () = {
    #[inline(never)]
    fn jmp32_jge_k_small_immediate() -> u64 {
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
    fn jmp32_jge_k_large_immediate() -> u64 {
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
        jmp32_jge_k_large_immediate     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:9635`.
const _: () = {
    #[inline(never)]
    fn jmp32_jge_x() -> u64 {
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

    holds!(jmp32_jge_x      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9651`.
const _: () = {
    #[inline(never)]
    fn jmp32_jlt_k_small_immediate() -> u64 {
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
    fn jmp32_jlt_k_large_immediate() -> u64 {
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
        jmp32_jlt_k_large_immediate     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:9678`.
const _: () = {
    #[inline(never)]
    fn jmp32_jlt_x() -> u64 {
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

    holds!(jmp32_jlt_x      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9694`.
const _: () = {
    #[inline(never)]
    fn jmp32_jle_k_small_immediate() -> u64 {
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
    fn jmp32_jle_k_large_immediate() -> u64 {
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
        jmp32_jle_k_large_immediate     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:9721`.
const _: () = {
    #[inline(never)]
    fn jmp32_jle_x() -> u64 {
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

    holds!(jmp32_jle_x      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9737`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsgt_k_small_immediate() -> u64 {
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
    fn jmp32_jsgt_k_large_immediate() -> u64 {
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
        jmp32_jsgt_k_large_immediate     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:9764`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsgt_x() -> u64 {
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

    holds!(jmp32_jsgt_x      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9780`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsge_k_small_immediate() -> u64 {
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
    fn jmp32_jsge_k_large_immediate() -> u64 {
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
        jmp32_jsge_k_large_immediate     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:9807`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsge_x() -> u64 {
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

    holds!(jmp32_jsge_x      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9823`.
const _: () = {
    #[inline(never)]
    fn jmp32_jslt_k_small_immediate() -> u64 {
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
    fn jmp32_jslt_k_large_immediate() -> u64 {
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
        jmp32_jslt_k_large_immediate     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:9850`.
const _: () = {
    #[inline(never)]
    fn jmp32_jslt_x() -> u64 {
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

    holds!(jmp32_jslt_x      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9866`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsle_k_small_immediate() -> u64 {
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
    fn jmp32_jsle_k_large_immediate() -> u64 {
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
        jmp32_jsle_k_large_immediate     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:9893`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsle_x() -> u64 {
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

    holds!(jmp32_jsle_x      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9949`.
const _: () = {
    #[inline(never)]
    fn jmp_jslt_k_signed_jump_if_2_1_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xfffffffffffffffe;
        if r1.cast_signed() >= -1 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jslt_k_signed_jump_if_1_1_return_0() -> u64 {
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
        jmp_jslt_k_signed_jump_if_1_1_return_0     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:9978`.
const _: () = {
    #[inline(never)]
    fn jmp_jsgt_k_signed_jump_if_1_2_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        if r1.cast_signed() <= -2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsgt_k_signed_jump_if_1_1_return_0() -> u64 {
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
        jmp_jsgt_k_signed_jump_if_1_1_return_0     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10007`.
const _: () = {
    #[inline(never)]
    fn jmp_jsle_k_signed_jump_if_2_1_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xfffffffffffffffe;
        if r1.cast_signed() > -1 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsle_k_signed_jump_if_1_1_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        if r1.cast_signed() > -1 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsle_k_signed_jump_value_walk_1() -> u64 {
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
    fn jmp_jsle_k_signed_jump_value_walk_2() -> u64 {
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
        jmp_jsle_k_signed_jump_value_walk_2     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10074`.
const _: () = {
    #[inline(never)]
    fn jmp_jsge_k_signed_jump_if_1_2_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        if r1.cast_signed() < -2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsge_k_signed_jump_if_1_1_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 0xffffffffffffffff;
        if r1.cast_signed() < -1 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jsge_k_signed_jump_value_walk_1() -> u64 {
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
    fn jmp_jsge_k_signed_jump_value_walk_2() -> u64 {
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
        jmp_jsge_k_signed_jump_value_walk_2     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10141`.
const _: () = {
    #[inline(never)]
    fn jmp_jgt_k_if_3_2_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 <= 2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jgt_k_unsigned_jump_if_neg_1_gt_1_return_1() -> u64 {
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
        jmp_jgt_k_unsigned_jump_if_neg_1_gt_1_return_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10170`.
const _: () = {
    #[inline(never)]
    fn jmp_jlt_k_if_2_3_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 2;
        if r1 >= 3 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jlt_k_if_2_3_return_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:10184`.
const _: () = {
    #[inline(never)]
    fn jmp_jgt_k_unsigned_jump_if_1_lt_neg_1_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 1;
        if r1 >= 0xffffffffffffffff {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jgt_k_unsigned_jump_if_1_lt_neg_1_return_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:10199`.
const _: () = {
    #[inline(never)]
    fn jmp_jge_k_if_3_2_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 < 2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jge_k_if_3_2_return_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:10214`.
const _: () = {
    #[inline(never)]
    fn jmp_jle_k_if_2_3_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 2;
        if r1 > 3 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jle_k_if_2_3_return_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:10244`.
const _: () = {
    #[inline(never)]
    fn jmp_jge_k_if_3_3_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 < 3 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jge_k_if_3_3_return_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:10274`.
const _: () = {
    #[inline(never)]
    fn jmp_jle_k_if_3_3_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 > 3 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jle_k_if_3_3_return_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:10289`.
const _: () = {
    #[inline(never)]
    fn jmp_jne_k_if_3_2_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 == 2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jne_k_if_3_2_return_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:10304`.
const _: () = {
    #[inline(never)]
    fn jmp_jeq_k_if_3_3_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 != 3 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jeq_k_if_3_3_return_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:10319`.
const _: () = {
    #[inline(never)]
    fn jmp_jset_k_if_0x3_0x2_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 & 2 == 0 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn jmp_jset_k_if_0x3_0xffffffff_return_1() -> u64 {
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
        jmp_jset_k_if_0x3_0xffffffff_return_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10348`.
const _: () = {
    #[inline(never)]
    fn jmp_jsgt_x_signed_jump_if_1_2_return_1() -> u64 {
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
    fn jmp_jsgt_x_signed_jump_if_1_1_return_0() -> u64 {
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
        jmp_jsgt_x_signed_jump_if_1_1_return_0     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10379`.
const _: () = {
    #[inline(never)]
    fn jmp_jslt_x_signed_jump_if_2_1_return_1() -> u64 {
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
    fn jmp_jslt_x_signed_jump_if_1_1_return_0() -> u64 {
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
        jmp_jslt_x_signed_jump_if_1_1_return_0     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10410`.
const _: () = {
    #[inline(never)]
    fn jmp_jsge_x_signed_jump_if_1_2_return_1() -> u64 {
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
    fn jmp_jsge_x_signed_jump_if_1_1_return_1() -> u64 {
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
        jmp_jsge_x_signed_jump_if_1_1_return_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10441`.
const _: () = {
    #[inline(never)]
    fn jmp_jsle_x_signed_jump_if_2_1_return_1() -> u64 {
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
    fn jmp_jsle_x_signed_jump_if_1_1_return_1() -> u64 {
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
        jmp_jsle_x_signed_jump_if_1_1_return_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10472`.
const _: () = {
    #[inline(never)]
    fn jmp_jgt_x_if_3_2_return_1() -> u64 {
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
    fn jmp_jgt_x_unsigned_jump_if_1_1_return_1() -> u64 {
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
        jmp_jgt_x_unsigned_jump_if_1_1_return_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10503`.
const _: () = {
    #[inline(never)]
    fn jmp_jlt_x_if_2_3_return_1() -> u64 {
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
    fn jmp_jlt_x_unsigned_jump_if_1_1_return_1() -> u64 {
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
        jmp_jlt_x_unsigned_jump_if_1_1_return_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10534`.
const _: () = {
    #[inline(never)]
    fn jmp_jge_x_if_3_2_return_1() -> u64 {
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
    fn jmp_jge_x_if_3_3_return_1() -> u64 {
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
        jmp_jge_x_if_3_3_return_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10565`.
const _: () = {
    #[inline(never)]
    fn jmp_jle_x_if_2_3_return_1() -> u64 {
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
    fn jmp_jle_x_if_3_3_return_1() -> u64 {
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
        jmp_jle_x_if_3_3_return_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10595`.
const _: () = {
    #[inline(never)]
    fn jmp_jge_x_ldimm64_test_1() -> u64 {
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
    fn jmp_jge_x_ldimm64_test_2() -> u64 {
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
    fn jmp_jge_x_ldimm64_test_3() -> u64 {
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
        jmp_jge_x_ldimm64_test_3     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10640`.
const _: () = {
    #[inline(never)]
    fn jmp_jle_x_ldimm64_test_1() -> u64 {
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
    fn jmp_jle_x_ldimm64_test_2() -> u64 {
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
    fn jmp_jle_x_ldimm64_test_3() -> u64 {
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
        jmp_jle_x_ldimm64_test_3     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10685`.
const _: () = {
    #[inline(never)]
    fn jmp_jne_x_if_3_2_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 2;
        if r1 == r2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jne_x_if_3_2_return_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:10701`.
const _: () = {
    #[inline(never)]
    fn jmp_jeq_x_if_3_3_return_1() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        let r2: u64 = 3;
        if r1 != r2 {
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(jmp_jeq_x_if_3_3_return_1      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:10717`.
const _: () = {
    #[inline(never)]
    fn jmp_jset_x_if_0x3_0x2_return_1() -> u64 {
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
    fn jmp_jset_x_if_0x3_0xffffffff_return_1() -> u64 {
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
        jmp_jset_x_if_0x3_0xffffffff_return_1     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:11857`.
const _: () = {
    #[inline(never)]
    fn jne_signed_compare_test_1() -> u64 {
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
    fn jne_signed_compare_test_2() -> u64 {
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
    fn jne_signed_compare_test_3() -> u64 {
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
    fn jne_signed_compare_test_4() -> u64 {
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
    fn jne_signed_compare_test_5() -> u64 {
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
    fn jne_signed_compare_test_6() -> u64 {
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
        jne_signed_compare_test_6     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:12308`.
const _: () = {
    #[inline(never)]
    fn jmp32_jeq_k_operand_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jeq_k_operand_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12309`.
const _: () = {
    #[inline(never)]
    fn jmp32_jne_k_operand_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jne_k_operand_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12310`.
const _: () = {
    #[inline(never)]
    fn jmp32_jset_k_operand_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jset_k_operand_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12311`.
const _: () = {
    #[inline(never)]
    fn jmp32_jgt_k_operand_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jgt_k_operand_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12312`.
const _: () = {
    #[inline(never)]
    fn jmp32_jge_k_operand_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jge_k_operand_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12313`.
const _: () = {
    #[inline(never)]
    fn jmp32_jlt_k_operand_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jlt_k_operand_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12314`.
const _: () = {
    #[inline(never)]
    fn jmp32_jle_k_operand_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jle_k_operand_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12315`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsgt_k_operand_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jsgt_k_operand_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12316`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsge_k_operand_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jsge_k_operand_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12317`.
const _: () = {
    #[inline(never)]
    fn jmp32_jslt_k_operand_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jslt_k_operand_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12318`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsle_k_operand_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jsle_k_operand_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12343`.
const _: () = {
    #[inline(never)]
    fn jmp32_jeq_x_operands_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jeq_x_operands_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12344`.
const _: () = {
    #[inline(never)]
    fn jmp32_jne_x_operands_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jne_x_operands_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12345`.
const _: () = {
    #[inline(never)]
    fn jmp32_jset_x_operands_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jset_x_operands_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12346`.
const _: () = {
    #[inline(never)]
    fn jmp32_jgt_x_operands_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jgt_x_operands_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12347`.
const _: () = {
    #[inline(never)]
    fn jmp32_jge_x_operands_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jge_x_operands_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12348`.
const _: () = {
    #[inline(never)]
    fn jmp32_jlt_x_operands_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jlt_x_operands_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12349`.
const _: () = {
    #[inline(never)]
    fn jmp32_jle_x_operands_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jle_x_operands_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12350`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsgt_x_operands_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jsgt_x_operands_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12351`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsge_x_operands_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jsge_x_operands_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12352`.
const _: () = {
    #[inline(never)]
    fn jmp32_jslt_x_operands_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jslt_x_operands_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12353`.
const _: () = {
    #[inline(never)]
    fn jmp32_jsle_x_operands_preserved_in_zext() -> u64 {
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

    holds!(jmp32_jsle_x_operands_preserved_in_zext      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:14120`.
const _: () = {
    #[inline(never)]
    fn jmp_jset_k_imm_0_never_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jlt_k_imm_0_never_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jge_k_imm_0_always_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jgt_k_imm_0xffffffff_never_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jle_k_imm_0xffffffff_always_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp32_jsgt_k_imm_0x7fffffff_never_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp32_jsge_k_imm_0x80000000_always_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp32_jslt_k_imm_0x80000000_never_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp32_jsle_k_imm_0x7fffffff_always_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jeq_x_dst_src_always_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jge_x_dst_src_always_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jle_x_dst_src_always_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jsge_x_dst_src_always_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jsle_x_dst_src_always_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jne_x_dst_src_never_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jgt_x_dst_src_never_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jlt_x_dst_src_never_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jsgt_x_dst_src_never_taken(context: &[u64; 24]) -> u64 {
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
    fn jmp_jslt_x_dst_src_never_taken(context: &[u64; 24]) -> u64 {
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

    holds!(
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
        jmp_jslt_x_dst_src_never_taken     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:10229`.
const _: () = {
    #[inline(never)]
    fn jmp_jgt_k_if_3_2_return_1_jump_backwards() -> u64 {
        let r0 = u64::from(0_u32);
        let r1: u64 = 3;
        if r1 > 2 {
            let r0 = u64::from(1_u32);
            return r0;
        }
        r0
    }

    #[inline(never)]
    fn jmp_jgt_k_if_2_3_return_1_jump_backwards() -> u64 {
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
        jmp_jgt_k_if_2_3_return_1_jump_backwards     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:13919`.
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
            fn $name() -> u64 {
                program!($op)
            }
        )+

        holds!($($name),+ => [EBPF, LinuxSafe, XDP]);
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
            fn $name() -> u64 {
                let r1: u64 = 0x0123456789abcdef;
                let mut $r0: u64 = 1;
                placed!($placement $alu32 $r0 r1 $taken)
            }
        )+

        holds!($($name),+ => [EBPF]);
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

/// Encoded staggered jumps from Linux lib/test_bpf.c:
/// __bpf_fill_staggered_jumps and its 45 Staggered jumps entries.
/// The four-instruction preamble and 10923 three-instruction groups occupy
/// 32773 slots. The final group's third slot is EXIT. Every successful path
/// visits each group once, executes 32773 slots, and returns 10923.
const _: () = {
    use core::polyasm::ebpf::{execute, instruction};

    const STAGGERED_LEN: usize = 4 + 3 * (STAGGERED_SIZE as usize + 1);

    const BPF_JEQ: u8 = 0x10;
    const BPF_JGT: u8 = 0x20;
    const BPF_JGE: u8 = 0x30;
    const BPF_JSET: u8 = 0x40;
    const BPF_JNE: u8 = 0x50;
    const BPF_JSGT: u8 = 0x60;
    const BPF_JSGE: u8 = 0x70;
    const BPF_JLT: u8 = 0xa0;
    const BPF_JLE: u8 = 0xb0;
    const BPF_JSLT: u8 = 0xc0;
    const BPF_JSLE: u8 = 0xd0;

    const fn staggered(jump: u64, r1: i32, r2: i32) -> [u64; STAGGERED_LEN] {
        let mut program = [0; STAGGERED_LEN];
        program[0] = instruction(0xb7, 0, 0, 0, 0);
        program[1] = instruction(0xb7, 1, 0, 0, r1);
        program[2] = instruction(0xb7, 2, 0, 0, r2);
        program[3] =
            instruction(0x05, 0, 0, (3 * STAGGERED_SIZE / 2) as i16, 0);

        let mut ind = 0;
        let mut off = STAGGERED_SIZE;
        while ind <= STAGGERED_SIZE {
            if off == 0 {
                off -= 1;
            }
            let loc = off.abs() as i32;
            let base = (4 + 3 * ind) as usize;
            program[base] = instruction(
                0x55,
                0,
                0,
                (3 * (STAGGERED_SIZE - ind) + 1) as i16,
                loc - 1,
            );
            program[base + 1] = instruction(0xb7, 0, 0, 0, loc);
            // Copy the selected branch and replace only its relative offset.
            program[base + 2] = (jump & !(0xffff_u64 << 16))
                | (((3 * (off - 1)) as i16 as u16 as u64) << 16);
            ind += 1;
            off -= 2;
        }

        program[STAGGERED_LEN - 1] = instruction(0x95, 0, 0, 0, 0);
        program
    }

    #[inline(never)]
    fn staggered_jumps_jmp_ja() -> u64 {
        const PROGRAM: [u64; STAGGERED_LEN] =
            staggered(instruction(0x05, 0, 0, 0, 0), 0, 0);
        let result = execute(&PROGRAM);
        assert!(result == (STAGGERED_SIZE + 1) as u64);
        result
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro immediates($($line:literal $name:ident: $width:tt $op:ident $r1:expr, $imm:expr;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                const PROGRAM: [u64; STAGGERED_LEN] = staggered(
                    instruction(
                        $op | if $width == 32 { 0x06 } else { 0x05 },
                        1,
                        0,
                        0,
                        $imm,
                    ),
                    $r1,
                    0,
                );
                let result = execute(&PROGRAM);
                assert!(result == (STAGGERED_SIZE + 1) as u64);
                result
            }
        )+

        holds!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro registers($($line:literal $name:ident: $width:tt $op:ident $r1:expr, $r2:expr;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                const PROGRAM: [u64; STAGGERED_LEN] = staggered(
                    instruction(
                        $op | 0x08 | if $width == 32 { 0x06 } else { 0x05 },
                        1,
                        2,
                        0,
                        0,
                    ),
                    $r1,
                    $r2,
                );
                let result = execute(&PROGRAM);
                assert!(result == (STAGGERED_SIZE + 1) as u64);
                result
            }
        )+

        holds!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    holds!(staggered_jumps_jmp_ja      => [EBPF, LinuxSafe, XDP]);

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
